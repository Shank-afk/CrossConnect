//! Flat Phase 2 control-plane DTOs shared with `flutter_rust_bridge` v2.
//!
//! Boundary invariant: zero absolute host paths of remote peers, zero raw clipboard
//! payloads, zero bulk file transfer bytes (only bounded `<= 256 KiB` preview ranges).

use crate::api_types::StorageModeDto;

/// Remote shared root exposed to the Unified File Manager.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteRootDto {
    pub root_id: String,
    pub label: String,
    pub effective_mode: StorageModeDto,
}

/// Remote directory entry inside a shared root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileEntryDto {
    pub root_id: String,
    pub relative_path: String,
    pub name: String,
    pub is_dir: bool,
    pub size_bytes: u64,
    pub mime_type: String,
    pub modified_at_ms: i64,
}

/// Paginated directory listing returned by `list_remote_dir`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirListingDto {
    pub entries: Vec<FileEntryDto>,
    pub next_cursor: String,
}

/// Bounded remote preview range (`<= 256 KiB`, zero full download required).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FilePreviewRangeDto {
    pub offset: u64,
    pub total_bytes: u64,
    pub eof: bool,
    pub data: Vec<u8>,
}

/// Live or paused transfer progress row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveTransferDto {
    pub event_id: String,
    pub peer_id_hex: String,
    pub file_name: String,
    pub direction: String,
    pub status: String,
    pub bytes_transferred: u64,
    pub total_bytes: u64,
    pub bytes_per_sec: u64,
    pub error_message: Option<String>,
}

/// Mesh Session record shown in the 21-day history timeline.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MeshSessionDto {
    pub session_id: String,
    pub started_at_ms: i64,
    pub ended_at_ms: Option<i64>,
    pub origin_peer_short: String,
    pub participant_count: u32,
}

/// Single metadata-only transfer event in the 21-day SQLite log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransferHistoryItemDto {
    pub event_id: String,
    pub session_id: String,
    pub file_name: String,
    pub mime_type: String,
    pub size_bytes: u64,
    pub source_peer_short: String,
    pub dest_peer_short: String,
    pub initiated_by_short: String,
    pub direction: String,
    pub status: String,
    pub started_at_ms: i64,
    pub ended_at_ms: Option<i64>,
    pub bytes_transferred: u64,
}

/// Metadata-only clipboard sync status (never exposes payload bytes).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClipboardStatusDto {
    pub paused: bool,
    pub bg_text_supported: bool,
    pub last_direction: Option<String>,
    pub last_mime: Option<String>,
    pub last_size_bytes: u64,
    pub last_is_screenshot: bool,
    pub skipped_concealed_count: u64,
}

/// KVM layout settings persisted locally in `app_settings`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KvmLayoutDto {
    pub target_peer_hex: String,
    pub edge: String,
    pub dwell_ms: u32,
    pub corner_deadzone_px: u32,
    pub toggle_hotkey: String,
}

/// Live KVM focus & safety status snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KvmStatusDto {
    pub layout: KvmLayoutDto,
    pub controlling_peer_hex: Option<String>,
    pub controlled_by_peer_hex: Option<String>,
    pub last_notice: Option<String>,
    pub capture_available: bool,
    pub inject_available: bool,
}
