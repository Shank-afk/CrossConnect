//! Chunked POSIX reader/writer (`.ccpart` atomic finalize + SHA-256) and recursive copy.

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use crate::traits::{ChunkReader, ChunkWriter, PlatformError, PlatformResult};

pub(crate) struct FsChunkReader {
    file: File,
}

impl FsChunkReader {
    pub(crate) const fn new(file: File) -> Self {
        Self { file }
    }
}

impl ChunkReader for FsChunkReader {
    fn read_chunk(&mut self, buf: &mut [u8]) -> PlatformResult<usize> {
        self.file
            .read(buf)
            .map_err(|e| PlatformError::Io(e.to_string()))
    }
}

struct FsChunkWriter {
    file: File,
    part_path: PathBuf,
    final_path: Option<PathBuf>,
    written: u64,
    hasher: Option<Sha256>,
    expected_sha256: Option<[u8; 32]>,
}

impl ChunkWriter for FsChunkWriter {
    fn write_chunk(&mut self, data: &[u8]) -> PlatformResult<()> {
        self.file
            .write_all(data)
            .map_err(|e| PlatformError::Io(e.to_string()))?;
        if let Some(h) = &mut self.hasher {
            h.update(data);
        }
        self.written = self
            .written
            .saturating_add(u64::try_from(data.len()).unwrap_or(0));
        Ok(())
    }

    fn flush_partial(&mut self) -> PlatformResult<u64> {
        self.file
            .sync_data()
            .map_err(|e| PlatformError::Io(e.to_string()))?;
        Ok(self.written)
    }

    fn finalize(self: Box<Self>) -> PlatformResult<()> {
        let Self {
            file,
            part_path,
            final_path,
            hasher,
            expected_sha256,
            ..
        } = *self;
        file.sync_data()
            .map_err(|e| PlatformError::Io(e.to_string()))?;
        drop(file);
        if let (Some(h), Some(expected)) = (hasher, expected_sha256) {
            let digest = h.finalize();
            if digest.as_slice() != expected.as_slice() {
                let _ = fs::remove_file(&part_path);
                return Err(PlatformError::Io(
                    "sha256 integrity check failed".to_owned(),
                ));
            }
        }
        if let Some(dest) = final_path {
            fs::rename(&part_path, &dest).map_err(|e| PlatformError::Io(e.to_string()))?;
        }
        Ok(())
    }
}

pub(crate) fn open_part_file(
    part_path: &Path,
    final_path: Option<&Path>,
    offset: u64,
    expected_sha256: Option<[u8; 32]>,
) -> PlatformResult<Box<dyn ChunkWriter>> {
    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create(true);
    if offset == 0 {
        opts.truncate(true);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        #[cfg(any(target_os = "macos", target_os = "ios"))]
        const O_NOFOLLOW_FLAG: i32 = 0x0100;
        #[cfg(all(
            any(target_os = "linux", target_os = "android"),
            any(target_arch = "aarch64", target_arch = "arm")
        ))]
        const O_NOFOLLOW_FLAG: i32 = 0x0000_8000;
        #[cfg(all(
            any(target_os = "linux", target_os = "android"),
            not(any(target_arch = "aarch64", target_arch = "arm"))
        ))]
        const O_NOFOLLOW_FLAG: i32 = 0x0002_0000;
        #[cfg(not(any(
            target_os = "macos",
            target_os = "ios",
            target_os = "linux",
            target_os = "android"
        )))]
        const O_NOFOLLOW_FLAG: i32 = 0x0002_0000;
        opts.mode(0o600).custom_flags(O_NOFOLLOW_FLAG);
    }
    let mut file = opts
        .open(part_path)
        .map_err(|e| PlatformError::Io(e.to_string()))?;
    let current_len = file
        .metadata()
        .map_err(|e| PlatformError::Io(e.to_string()))?
        .len();
    if offset > current_len {
        return Err(PlatformError::Io(
            "resume offset exceeds part file".to_owned(),
        ));
    }
    if offset < current_len {
        file.set_len(offset)
            .map_err(|e| PlatformError::Io(e.to_string()))?;
    }
    let hasher = if expected_sha256.is_some() {
        let mut h = Sha256::new();
        if offset > 0 {
            file.seek(SeekFrom::Start(0))
                .map_err(|e| PlatformError::Io(e.to_string()))?;
            let mut remaining = offset;
            let mut buf = [0u8; 32 * 1024];
            while remaining > 0 {
                let want = usize::try_from(remaining.min(buf.len() as u64)).unwrap_or(buf.len());
                let n = file
                    .read(&mut buf[..want])
                    .map_err(|e| PlatformError::Io(e.to_string()))?;
                if n == 0 {
                    return Err(PlatformError::Io(
                        "unexpected EOF hashing part file".to_owned(),
                    ));
                }
                h.update(&buf[..n]);
                remaining -= n as u64;
            }
        }
        Some(h)
    } else {
        None
    };
    file.seek(SeekFrom::Start(offset))
        .map_err(|e| PlatformError::Io(e.to_string()))?;
    Ok(Box::new(FsChunkWriter {
        file,
        part_path: part_path.to_path_buf(),
        final_path: final_path.map(Path::to_path_buf),
        written: offset,
        hasher,
        expected_sha256,
    }))
}

pub(crate) fn copy_recursive(
    src: &Path,
    dst: &Path,
    blocked_data_dir: &Path,
) -> PlatformResult<()> {
    let meta = fs::symlink_metadata(src).map_err(|e| PlatformError::Io(e.to_string()))?;
    if meta.file_type().is_symlink() {
        return Err(PlatformError::PermissionDenied("symlinks cannot be copied"));
    }
    if meta.is_dir() {
        fs::create_dir(dst).map_err(|e| PlatformError::Io(e.to_string()))?;
        for entry in fs::read_dir(src).map_err(|e| PlatformError::Io(e.to_string()))? {
            let entry = entry.map_err(|e| PlatformError::Io(e.to_string()))?;
            let child_name = entry.file_name().to_string_lossy().into_owned();
            if cc_protocol::paths::check_sensitive_segments(&[child_name]).is_err() {
                continue;
            }
            let child_src = entry.path();
            if let Ok(canon) = fs::canonicalize(&child_src)
                && canon.starts_with(blocked_data_dir)
            {
                continue;
            }
            copy_recursive(&child_src, &dst.join(entry.file_name()), blocked_data_dir)?;
        }
        Ok(())
    } else {
        fs::copy(src, dst)
            .map(|_| ())
            .map_err(|e| PlatformError::Io(e.to_string()))
    }
}
