//! Shared pure-Rust POSIX [`StorageProvider`] for macOS (`$HOME`) and Android (`/sdcard`).
//!
//! Enforces `cc_protocol::paths` relative validation, OS `canonicalize` symlink-escape
//! checks, case-insensitive sensitive-path filtering, `data_dir` blocking, bounded range
//! reads, and resumable `.ccpart` atomic rename-on-finalize.

use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

use cc_protocol::paths::{
    check_sensitive_segments, validate_file_name, validate_relative_path,
    verify_canonical_within_root,
};
use cc_protocol::permissions::StorageMode;

use crate::storage_fs_io::{FsChunkReader, copy_recursive, open_part_file};
use crate::traits::{
    ChunkReader, ChunkWriter, LocalEntry, LocalRoot, PlatformError, PlatformResult,
    StorageCopyRequest, StorageMutation, StorageProvider,
};

/// Maximum bytes served per `read_range` preview request (`256 KiB`).
pub const MAX_RANGE_READ_BYTES: u32 = 256 * 1024;

/// Default user-visible download directory for this OS.
#[must_use]
pub fn default_download_dir() -> PathBuf {
    #[cfg(target_os = "android")]
    {
        PathBuf::from("/sdcard/Download/CrossConnect")
    }
    #[cfg(not(target_os = "android"))]
    {
        let home = std::env::var_os("HOME").map_or_else(|| PathBuf::from("."), PathBuf::from);
        home.join("Downloads").join("CrossConnect")
    }
}

/// POSIX filesystem implementation of [`StorageProvider`].
#[derive(Debug, Clone)]
pub struct FsStorageProvider {
    blocked_data_dir: PathBuf,
}

impl FsStorageProvider {
    /// Creates a provider that unconditionally denies access to `blocked_data_dir`.
    #[must_use]
    pub fn new(blocked_data_dir: PathBuf) -> Self {
        let canonical = fs::canonicalize(&blocked_data_dir).unwrap_or(blocked_data_dir);
        Self {
            blocked_data_dir: canonical,
        }
    }

    /// Resolves and security-checks an existing path inside `root`.
    pub fn resolve_existing(&self, root: &LocalRoot, rel: &str) -> PlatformResult<PathBuf> {
        let canonical_root = canonicalize_root(&root.abs_path)?;
        let segments = validate_relative_path(rel).map_err(map_path_err)?;
        let mut candidate = canonical_root.clone();
        for seg in segments {
            candidate.push(seg);
        }
        let resolved = fs::canonicalize(&candidate).map_err(|err| {
            if err.kind() == std::io::ErrorKind::NotFound {
                PlatformError::Unavailable("path not found".to_owned())
            } else {
                PlatformError::Io(err.to_string())
            }
        })?;
        verify_canonical_within_root(&canonical_root, &resolved, Some(&self.blocked_data_dir))
            .map_err(map_path_err)?;
        Ok(resolved)
    }

    /// Resolves and security-checks a new or overwrite destination path inside `root`.
    pub fn resolve_dest(&self, root: &LocalRoot, rel: &str) -> PlatformResult<PathBuf> {
        let canonical_root = canonicalize_root(&root.abs_path)?;
        let segments = validate_relative_path(rel).map_err(map_path_err)?;
        let Some((leaf, parent_segs)) = segments.split_last() else {
            return Err(PlatformError::PermissionDenied("destination path required"));
        };
        validate_file_name(leaf).map_err(map_path_err)?;
        let mut parent = canonical_root.clone();
        for seg in parent_segs {
            parent.push(seg);
        }
        let canonical_parent = fs::canonicalize(&parent).map_err(|err| {
            if err.kind() == std::io::ErrorKind::NotFound {
                PlatformError::Unavailable("destination parent directory not found".to_owned())
            } else {
                PlatformError::Io(err.to_string())
            }
        })?;
        verify_canonical_within_root(
            &canonical_root,
            &canonical_parent,
            Some(&self.blocked_data_dir),
        )
        .map_err(map_path_err)?;
        let target = canonical_parent.join(leaf);
        verify_canonical_within_root(&canonical_root, &target, Some(&self.blocked_data_dir))
            .map_err(map_path_err)?;
        Ok(target)
    }

    /// Lists directory entries without enumerating sensitive paths or `.ccpart` temp files.
    pub fn list_dir_checked(
        &self,
        root: &LocalRoot,
        rel: &str,
        mode: StorageMode,
    ) -> PlatformResult<Vec<LocalEntry>> {
        if mode < StorageMode::ReadOnly {
            return Err(PlatformError::PermissionDenied("storage mode is off"));
        }
        let canonical_root = canonicalize_root(&root.abs_path)?;
        let dir_path = self.resolve_existing(root, rel)?;
        let dir_meta = fs::metadata(&dir_path).map_err(|e| PlatformError::Io(e.to_string()))?;
        if !dir_meta.is_dir() {
            return Err(PlatformError::Io("target is not a directory".to_owned()));
        }
        let base_prefix = validate_relative_path(rel).map_err(map_path_err)?;
        let read_dir = fs::read_dir(&dir_path).map_err(|e| PlatformError::Io(e.to_string()))?;
        let mut entries = Vec::new();
        for item in read_dir {
            let Ok(entry) = item else { continue };
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.ends_with(".ccpart") {
                continue;
            }
            let mut segs = base_prefix.clone();
            segs.push(name.clone());
            if check_sensitive_segments(&segs).is_err() {
                continue;
            }
            let raw_path = entry.path();
            let Ok(resolved) = fs::canonicalize(&raw_path) else {
                continue;
            };
            if verify_canonical_within_root(
                &canonical_root,
                &resolved,
                Some(&self.blocked_data_dir),
            )
            .is_err()
            {
                continue;
            }
            let Ok(meta) = fs::metadata(&resolved) else {
                continue;
            };
            entries.push(LocalEntry {
                name,
                relative_path: segs.join("/"),
                is_dir: meta.is_dir(),
                size_bytes: if meta.is_dir() { 0 } else { meta.len() },
                modified_at_ms: modified_ms(&meta),
            });
        }
        entries.sort_by(|a, b| {
            b.is_dir
                .cmp(&a.is_dir)
                .then_with(|| {
                    a.name
                        .to_ascii_lowercase()
                        .cmp(&b.name.to_ascii_lowercase())
                })
                .then_with(|| a.name.cmp(&b.name))
        });
        Ok(entries)
    }
}

impl StorageProvider for FsStorageProvider {
    fn default_roots(&self) -> PlatformResult<Vec<LocalRoot>> {
        #[cfg(target_os = "android")]
        let (label, candidate) = ("Internal Storage", PathBuf::from("/sdcard"));
        #[cfg(not(target_os = "android"))]
        let (label, candidate) = {
            let home = std::env::var_os("HOME")
                .map(PathBuf::from)
                .ok_or_else(|| PlatformError::Unavailable("HOME not set".to_owned()))?;
            ("Home", home)
        };
        let abs = fs::canonicalize(&candidate)
            .unwrap_or(candidate)
            .to_string_lossy()
            .into_owned();
        Ok(vec![LocalRoot {
            root_id: "home".to_owned(),
            label: label.to_owned(),
            abs_path: abs,
        }])
    }

    fn list_dir(
        &self,
        root: &LocalRoot,
        rel: &str,
        mode: StorageMode,
    ) -> PlatformResult<Vec<LocalEntry>> {
        self.list_dir_checked(root, rel, mode)
    }

    fn stat(&self, root: &LocalRoot, rel: &str) -> PlatformResult<LocalEntry> {
        let resolved = self.resolve_existing(root, rel)?;
        let meta = fs::metadata(&resolved).map_err(|e| PlatformError::Io(e.to_string()))?;
        let segs = validate_relative_path(rel).map_err(map_path_err)?;
        let name = segs.last().cloned().unwrap_or_else(|| root.label.clone());
        Ok(LocalEntry {
            name,
            relative_path: segs.join("/"),
            is_dir: meta.is_dir(),
            size_bytes: if meta.is_dir() { 0 } else { meta.len() },
            modified_at_ms: modified_ms(&meta),
        })
    }

    fn read_range(
        &self,
        root: &LocalRoot,
        rel: &str,
        offset: u64,
        len: u32,
    ) -> PlatformResult<Vec<u8>> {
        if len > MAX_RANGE_READ_BYTES {
            return Err(PlatformError::Io("range length exceeds 256 KiB".to_owned()));
        }
        let resolved = self.resolve_existing(root, rel)?;
        let mut file = File::open(&resolved).map_err(|e| PlatformError::Io(e.to_string()))?;
        let total = file
            .metadata()
            .map_err(|e| PlatformError::Io(e.to_string()))?
            .len();
        if offset >= total || len == 0 {
            return Ok(Vec::new());
        }
        file.seek(SeekFrom::Start(offset))
            .map_err(|e| PlatformError::Io(e.to_string()))?;
        let to_read = usize::try_from((total - offset).min(u64::from(len)))
            .map_err(|_| PlatformError::Io("range size overflow".to_owned()))?;
        let mut buf = vec![0u8; to_read];
        file.read_exact(&mut buf)
            .map_err(|e| PlatformError::Io(e.to_string()))?;
        Ok(buf)
    }

    fn open_reader(
        &self,
        root: &LocalRoot,
        rel: &str,
        offset: u64,
    ) -> PlatformResult<Box<dyn ChunkReader>> {
        let resolved = self.resolve_existing(root, rel)?;
        let mut file = File::open(&resolved).map_err(|e| PlatformError::Io(e.to_string()))?;
        let total = file
            .metadata()
            .map_err(|e| PlatformError::Io(e.to_string()))?
            .len();
        if offset > total {
            return Err(PlatformError::Io("offset exceeds file size".to_owned()));
        }
        file.seek(SeekFrom::Start(offset))
            .map_err(|e| PlatformError::Io(e.to_string()))?;
        Ok(Box::new(FsChunkReader::new(file)))
    }

    fn open_writer(
        &self,
        root: &LocalRoot,
        rel: &str,
        offset: u64,
    ) -> PlatformResult<Box<dyn ChunkWriter>> {
        let target = self.resolve_dest(root, rel)?;
        open_part_file(&target, None, offset, None)
    }

    fn open_writer_part(
        &self,
        part_path: &Path,
        final_path: &Path,
        offset: u64,
        expected_sha256: Option<[u8; 32]>,
    ) -> PlatformResult<Box<dyn ChunkWriter>> {
        let parent = final_path
            .parent()
            .ok_or_else(|| PlatformError::Io("final path has no parent".to_owned()))?;
        let canonical_parent =
            fs::canonicalize(parent).map_err(|e| PlatformError::Io(e.to_string()))?;
        for check in [final_path, part_path] {
            let leaf = check
                .file_name()
                .ok_or_else(|| PlatformError::Io("path missing filename".to_owned()))?;
            verify_canonical_within_root(
                &canonical_parent,
                &canonical_parent.join(leaf),
                Some(&self.blocked_data_dir),
            )
            .map_err(map_path_err)?;
        }
        open_part_file(part_path, Some(final_path), offset, expected_sha256)
    }

    fn copy_entry(&self, req: StorageCopyRequest<'_>, mode: StorageMode) -> PlatformResult<()> {
        require_write(mode)?;
        let src = self.resolve_existing(req.root, req.src_rel)?;
        let dst = self.resolve_dest(req.root, req.dst_rel)?;
        copy_recursive(&src, &dst, &self.blocked_data_dir)
    }

    fn mutate(&self, op: StorageMutation, mode: StorageMode) -> PlatformResult<()> {
        require_write(mode)?;
        match op {
            StorageMutation::Mkdir {
                root,
                relative_path,
            } => {
                let target = self.resolve_dest(&root, &relative_path)?;
                fs::create_dir(&target).map_err(|e| PlatformError::Io(e.to_string()))
            }
            StorageMutation::Move {
                root,
                src_rel,
                dst_rel,
            } => {
                let src = self.resolve_existing(&root, &src_rel)?;
                let dst = self.resolve_dest(&root, &dst_rel)?;
                fs::rename(&src, &dst).map_err(|e| PlatformError::Io(e.to_string()))
            }
            StorageMutation::Delete {
                root,
                relative_path,
                recursive,
            } => {
                let canonical_root = canonicalize_root(&root.abs_path)?;
                let segs = validate_relative_path(&relative_path).map_err(map_path_err)?;
                if segs.is_empty() {
                    return Err(PlatformError::PermissionDenied("cannot delete root folder"));
                }
                let mut raw = canonical_root.clone();
                for seg in segs {
                    raw.push(seg);
                }
                let sym_meta =
                    fs::symlink_metadata(&raw).map_err(|e| PlatformError::Io(e.to_string()))?;
                if sym_meta.file_type().is_symlink() {
                    // Never follow a symlink when deleting.
                    return fs::remove_file(&raw).map_err(|e| PlatformError::Io(e.to_string()));
                }
                let resolved = self.resolve_existing(&root, &relative_path)?;
                if sym_meta.is_dir() {
                    if recursive {
                        fs::remove_dir_all(&resolved)
                    } else {
                        fs::remove_dir(&resolved)
                    }
                } else {
                    fs::remove_file(&resolved)
                }
                .map_err(|e| PlatformError::Io(e.to_string()))
            }
        }
    }
}

fn canonicalize_root(abs: &str) -> PlatformResult<PathBuf> {
    fs::canonicalize(abs).map_err(|e| PlatformError::Unavailable(format!("root unavailable: {e}")))
}

const fn require_write(mode: StorageMode) -> PlatformResult<()> {
    if matches!(mode, StorageMode::ReadWrite) {
        Ok(())
    } else {
        Err(PlatformError::PermissionDenied("read-only storage mode"))
    }
}

fn map_path_err(err: cc_protocol::paths::PathError) -> PlatformError {
    let _ = err;
    PlatformError::PermissionDenied("path blocked by security policy")
}

fn modified_ms(meta: &fs::Metadata) -> i64 {
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .and_then(|d| i64::try_from(d.as_millis()).ok())
        .unwrap_or(0)
}
