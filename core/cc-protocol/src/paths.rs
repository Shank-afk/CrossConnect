//! Pure path validation, canonical-root containment, sensitive-path blocklist, and sanitization.

use std::path::{Component, Path};

/// Maximum UTF-8 byte length for sanitized filenames on POSIX/Android filesystems.
pub const MAX_FILENAME_BYTES: usize = 255;

/// Default maximum UTF-8 byte length for mDNS display names (`docs/ARCHITECTURE.md` §3.1).
pub const MAX_MDNS_DISPLAY_NAME_BYTES: usize = 48;

/// Single-segment blocked path entries matched case-insensitively.
const BLOCKED_SEGMENTS: &[&str] = &[".ssh", ".gnupg", ".aws", ".kube", ".env"];

/// Filename prefixes blocked case-insensitively (e.g. `.env.local`, SQLite WAL/SHM).
const BLOCKED_PREFIXES: &[&str] = &[".env.", "crossconnect.sqlite"];

/// Filename suffixes blocked case-insensitively.
const BLOCKED_SUFFIXES: &[&str] = &[".pem", ".key"];

/// Contiguous multi-segment path sequences blocked case-insensitively.
const BLOCKED_SEQUENCES: &[&[&str]] = &[
    &[".config", "gcloud"],
    &["library", "keychains"],
    &[".local", "share", "keyrings"],
    &["appdata", "local", "google", "chrome", "user data"],
    &["android", "data"],
    &["android", "obb"],
];

/// Errors returned when validating storage paths or filenames.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PathError {
    /// Path or filename contained a NUL byte.
    #[error("path contains NUL byte")]
    ContainsNul,

    /// Path attempted traversal (`..`), absolute root, drive letter, or backslash separator.
    #[error("path traversal or absolute escape rejected: {0}")]
    TraversalRejected(&'static str),

    /// Filename was empty, `.` / `..`, or contained path separators or control/bidi characters.
    #[error("invalid filename: {0}")]
    InvalidFileName(&'static str),

    /// Path matched a default sensitive credential/keystore/DB location.
    #[error("sensitive path blocked by policy: {0}")]
    SensitivePathBlocked(String),

    /// Canonical candidate path escaped the allowed root or entered CrossConnect `data_dir`.
    #[error("canonical path escaped allowed root")]
    OutsideAllowedRoot,
}

/// Validates a forward-slash relative path (empty `""` represents root itself).
///
/// Rejects NUL bytes, leading `/`, backslashes, drive prefixes (`C:`), `..`
/// segments, control/bidi characters, and case-insensitive sensitive paths.
pub fn validate_relative_path(rel: &str) -> Result<Vec<String>, PathError> {
    if rel.contains('\0') {
        return Err(PathError::ContainsNul);
    }
    if rel.is_empty() || rel == "." {
        return Ok(Vec::new());
    }
    if rel.starts_with('/') {
        return Err(PathError::TraversalRejected("leading slash"));
    }
    if rel.contains('\\') {
        return Err(PathError::TraversalRejected("backslash separator"));
    }
    if has_windows_drive_prefix(rel) {
        return Err(PathError::TraversalRejected("windows drive prefix"));
    }
    let mut segments = Vec::new();
    for raw in rel.split('/') {
        if raw.is_empty() || raw == "." {
            continue;
        }
        if raw == ".." {
            return Err(PathError::TraversalRejected("parent traversal segment"));
        }
        if raw.chars().any(is_forbidden_filename_char) {
            return Err(PathError::InvalidFileName("control or bidi character"));
        }
        segments.push(raw.to_owned());
    }
    check_sensitive_segments(&segments)?;
    Ok(segments)
}

/// Validates a single non-empty filename segment and checks the sensitive-path blocklist.
pub fn validate_file_name(name: &str) -> Result<(), PathError> {
    if name.contains('\0') {
        return Err(PathError::ContainsNul);
    }
    if name.is_empty() || name == "." || name == ".." {
        return Err(PathError::InvalidFileName("empty or dot segment"));
    }
    if name.contains('/') || name.contains('\\') {
        return Err(PathError::InvalidFileName("contains path separator"));
    }
    if has_windows_drive_prefix(name) {
        return Err(PathError::TraversalRejected("windows drive prefix"));
    }
    if name.chars().any(is_forbidden_filename_char) {
        return Err(PathError::InvalidFileName("control or bidi character"));
    }
    if name.len() > MAX_FILENAME_BYTES {
        return Err(PathError::InvalidFileName("exceeds 255 UTF-8 bytes"));
    }
    check_sensitive_segments(&[name.to_owned()])
}

/// Checks normalized segments against the case-insensitive sensitive-path blocklist.
///
/// Strips trailing ASCII dots and spaces when matching so Windows Win32 path
/// normalization (e.g. `id.key.`, `cert.pem `, `.ssh.`) cannot bypass the blocklist.
pub fn check_sensitive_segments(segments: &[String]) -> Result<(), PathError> {
    let lowered = normalize_segments(segments);
    check_sensitive_prefixes_and_suffixes(&lowered)?;
    check_sensitive_dirs(&lowered)
}

fn normalize_segments(segments: &[String]) -> Vec<String> {
    segments
        .iter()
        .map(|s| {
            s.to_ascii_lowercase()
                .trim_end_matches(['.', ' '])
                .to_owned()
        })
        .collect()
}

fn check_sensitive_prefixes_and_suffixes(lowered: &[String]) -> Result<(), PathError> {
    for seg in lowered {
        if BLOCKED_PREFIXES.iter().any(|p| seg.starts_with(p)) {
            return Err(PathError::SensitivePathBlocked(seg.clone()));
        }
        if BLOCKED_SUFFIXES.iter().any(|s| seg.ends_with(s)) {
            return Err(PathError::SensitivePathBlocked(seg.clone()));
        }
    }
    Ok(())
}

fn check_sensitive_dirs(lowered: &[String]) -> Result<(), PathError> {
    for seg in lowered {
        if BLOCKED_SEGMENTS.contains(&seg.as_str()) {
            return Err(PathError::SensitivePathBlocked(seg.clone()));
        }
    }
    for seq in BLOCKED_SEQUENCES {
        if lowered.len() >= seq.len()
            && lowered
                .windows(seq.len())
                .any(|w| w.iter().zip(*seq).all(|(a, b)| a == b))
        {
            return Err(PathError::SensitivePathBlocked(seq.join("/")));
        }
    }
    Ok(())
}

/// Pure containment check over OS-canonicalized paths (zero filesystem syscalls).
///
/// Callers in `cc-platform` / `cc-core` must resolve symlinks with OS
/// canonicalization first (or canonicalize the parent + validate basename for
/// new destination files). Also re-runs the case-insensitive sensitive blocklist
/// on the full resolved directory chain (so roots like `Library`, `Android`, or
/// `.ssh` cannot bypass multi-segment rules) and compares `blocked_data_dir`
/// ASCII case-insensitively to stay fail-closed on APFS/NTFS.
pub fn verify_canonical_within_root(
    canonical_root: &Path,
    canonical_candidate: &Path,
    blocked_data_dir: Option<&Path>,
) -> Result<(), PathError> {
    if path_contains_nul(canonical_root) || path_contains_nul(canonical_candidate) {
        return Err(PathError::ContainsNul);
    }
    if canonical_root
        .components()
        .any(|c| matches!(c, Component::ParentDir))
        || canonical_candidate
            .components()
            .any(|c| matches!(c, Component::ParentDir))
    {
        return Err(PathError::TraversalRejected("non-canonical parent segment"));
    }
    if !canonical_candidate.starts_with(canonical_root) {
        return Err(PathError::OutsideAllowedRoot);
    }
    if let Some(data_dir) = blocked_data_dir {
        if path_contains_nul(data_dir) {
            return Err(PathError::ContainsNul);
        }
        if data_dir
            .components()
            .any(|c| matches!(c, Component::ParentDir))
        {
            return Err(PathError::TraversalRejected("non-canonical parent segment"));
        }
        if path_starts_with_ascii_ci(canonical_candidate, data_dir) {
            return Err(PathError::SensitivePathBlocked(
                "crossconnect data_dir".to_owned(),
            ));
        }
    }
    let full_segments = normal_segments(canonical_candidate);
    check_sensitive_dirs(&normalize_segments(&full_segments))?;
    let rel = canonical_candidate
        .strip_prefix(canonical_root)
        .map_err(|_| PathError::OutsideAllowedRoot)?;
    let rel_segments = normal_segments(rel);
    if rel_segments.is_empty() {
        if let Some(name) = canonical_candidate.file_name() {
            let name_seg = vec![name.to_string_lossy().into_owned()];
            check_sensitive_prefixes_and_suffixes(&normalize_segments(&name_seg))?;
        }
        Ok(())
    } else {
        check_sensitive_prefixes_and_suffixes(&normalize_segments(&rel_segments))
    }
}

fn normal_segments(path: &Path) -> Vec<String> {
    path.components()
        .filter_map(|c| match c {
            Component::Normal(os) => Some(os.to_string_lossy().into_owned()),
            _ => None,
        })
        .collect()
}

fn path_contains_nul(path: &Path) -> bool {
    path.as_os_str().as_encoded_bytes().contains(&0)
}

fn path_starts_with_ascii_ci(candidate: &Path, prefix: &Path) -> bool {
    let mut cand_it = candidate.components();
    for pref_comp in prefix.components() {
        let Some(cand_comp) = cand_it.next() else {
            return false;
        };
        let matched = match (cand_comp, pref_comp) {
            (Component::Normal(a), Component::Normal(b)) => a
                .to_string_lossy()
                .eq_ignore_ascii_case(&b.to_string_lossy()),
            (a, b) => a == b,
        };
        if !matched {
            return false;
        }
    }
    true
}

/// Sanitizes an untrusted filename by stripping control/bidi chars and separators.
#[must_use]
pub fn sanitize_file_name(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(MAX_FILENAME_BYTES));
    for ch in raw.chars() {
        if is_forbidden_filename_char(ch) {
            continue;
        }
        let mapped = if ch == '/' || ch == '\\' { '_' } else { ch };
        if out.len() + mapped.len_utf8() > MAX_FILENAME_BYTES {
            break;
        }
        out.push(mapped);
    }
    let trimmed = out.trim();
    if trimmed.is_empty() || trimmed == "." || trimmed == ".." {
        "unnamed_file".to_owned()
    } else {
        trimmed.to_owned()
    }
}

/// Sanitizes a display name (e.g. mDNS `name` TXT) by stripping control/bidi chars
/// and truncating safely on a UTF-8 char boundary.
#[must_use]
pub fn sanitize_display_name(raw: &str, max_bytes: usize) -> String {
    let mut out = String::with_capacity(raw.len().min(max_bytes));
    for ch in raw.chars() {
        if is_forbidden_filename_char(ch) {
            continue;
        }
        if out.len() + ch.len_utf8() > max_bytes {
            break;
        }
        out.push(ch);
    }
    out.trim().to_owned()
}

fn is_forbidden_filename_char(ch: char) -> bool {
    ch.is_control()
        || matches!(
            ch,
            '\u{061C}' | '\u{200E}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
        )
}

fn has_windows_drive_prefix(s: &str) -> bool {
    let bytes = s.as_bytes();
    bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':'
}
