//! Pure MIME type lookup and filename conflict resolution helpers (zero OS/network deps).

use std::collections::BTreeSet;

use crate::paths::sanitize_file_name;
use crate::wire::proto::ConflictPolicy;

/// Outcome of resolving a requested destination filename against existing directory entries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConflictResolution {
    /// Proceed writing to `file_name` (may be auto-renamed such as `report (1).pdf`).
    UseName(String),
    /// Skip transfer without overwriting the existing file.
    Skip(String),
}

/// Returns a best-effort MIME type inferred solely from the filename extension.
#[must_use]
pub fn guess_mime_type(file_name: &str) -> &'static str {
    let Some((_, ext)) = file_name.rsplit_once('.') else {
        return "application/octet-stream";
    };
    match ext.to_ascii_lowercase().as_str() {
        "txt" | "md" | "log" | "csv" | "rs" | "dart" | "kt" | "swift" | "py" | "toml" | "yaml"
        | "yml" | "ini" => "text/plain;charset=utf-8",
        "json" => "application/json",
        "html" | "htm" => "text/html;charset=utf-8",
        "xml" => "application/xml",
        "pdf" => "application/pdf",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "heic" => "image/heic",
        "svg" => "image/svg+xml",
        "mp4" | "m4v" => "video/mp4",
        "mov" => "video/quicktime",
        "webm" => "video/webm",
        "mkv" => "video/x-matroska",
        "mp3" => "audio/mpeg",
        "wav" => "audio/wav",
        "ogg" | "opus" => "audio/ogg",
        "flac" => "audio/flac",
        "m4a" | "aac" => "audio/mp4",
        "zip" => "application/zip",
        "tar" => "application/x-tar",
        "gz" => "application/gzip",
        "7z" => "application/x-7z-compressed",
        "apk" => "application/vnd.android.package-archive",
        "dmg" => "application/x-apple-diskimage",
        "doc" => "application/msword",
        "docx" => "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        "xls" => "application/vnd.ms-excel",
        "xlsx" => "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        "ppt" => "application/vnd.ms-powerpoint",
        "pptx" => "application/vnd.openxmlformats-officedocument.presentationml.presentation",
        _ => "application/octet-stream",
    }
}

/// Sanitizes an untrusted MIME type received over the wire (strips control/bidi chars, caps 128).
#[must_use]
pub fn sanitize_mime_type(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .filter(|c| {
            !c.is_control()
                && !matches!(
                    *c,
                    '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\\'
                )
        })
        .take(128)
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        "application/octet-stream".to_owned()
    } else {
        trimmed.to_owned()
    }
}

/// Resolves a destination filename against `existing_names` according to `policy`.
///
/// Uses case-insensitive collision checks so behavior matches APFS/NTFS filesystems.
/// `Unspecified` defaults safely to [`ConflictPolicy::AutoRename`].
#[must_use]
pub fn resolve_conflict_name(
    existing_names: &BTreeSet<String>,
    requested_name: &str,
    policy: ConflictPolicy,
) -> ConflictResolution {
    let clean = sanitize_file_name(requested_name);
    let exists_ci = |candidate: &str| {
        existing_names
            .iter()
            .any(|name| name.eq_ignore_ascii_case(candidate))
    };
    if !exists_ci(&clean) {
        return ConflictResolution::UseName(clean);
    }
    match policy {
        ConflictPolicy::Skip => ConflictResolution::Skip(clean),
        ConflictPolicy::Overwrite => ConflictResolution::UseName(clean),
        ConflictPolicy::AutoRename | ConflictPolicy::Unspecified => {
            let (stem, ext) = split_stem_ext(&clean);
            for index in 1..=10_000u32 {
                let candidate = if ext.is_empty() {
                    format!("{stem} ({index})")
                } else {
                    format!("{stem} ({index}).{ext}")
                };
                if !exists_ci(&candidate) {
                    return ConflictResolution::UseName(candidate);
                }
            }
            ConflictResolution::Skip(clean)
        }
    }
}

fn split_stem_ext(name: &str) -> (&str, &str) {
    match name.rsplit_once('.') {
        Some((stem, ext)) if !stem.is_empty() && !ext.is_empty() => (stem, ext),
        _ => (name, ""),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mime_lookup_handles_common_extensions_case_insensitively() {
        assert_eq!(guess_mime_type("photo.PNG"), "image/png");
        assert_eq!(guess_mime_type("clip.mp4"), "video/mp4");
        assert_eq!(guess_mime_type("notes.md"), "text/plain;charset=utf-8");
        assert_eq!(
            guess_mime_type("build.apk"),
            "application/vnd.android.package-archive"
        );
        assert_eq!(guess_mime_type("LICENSE"), "application/octet-stream");
    }

    #[test]
    fn conflict_policy_handles_auto_rename_skip_and_overwrite() {
        let mut existing = BTreeSet::new();
        existing.insert("Report.pdf".to_owned());
        existing.insert("report (1).pdf".to_owned());

        assert_eq!(
            resolve_conflict_name(&existing, "report.pdf", ConflictPolicy::AutoRename),
            ConflictResolution::UseName("report (2).pdf".to_owned())
        );
        assert_eq!(
            resolve_conflict_name(&existing, "report.pdf", ConflictPolicy::Unspecified),
            ConflictResolution::UseName("report (2).pdf".to_owned())
        );
        assert_eq!(
            resolve_conflict_name(&existing, "report.pdf", ConflictPolicy::Skip),
            ConflictResolution::Skip("report.pdf".to_owned())
        );
        assert_eq!(
            resolve_conflict_name(&existing, "report.pdf", ConflictPolicy::Overwrite),
            ConflictResolution::UseName("report.pdf".to_owned())
        );

        let mut no_ext = BTreeSet::new();
        no_ext.insert("Makefile".to_owned());
        assert_eq!(
            resolve_conflict_name(&no_ext, "Makefile", ConflictPolicy::AutoRename),
            ConflictResolution::UseName("Makefile (1)".to_owned())
        );
    }
}
