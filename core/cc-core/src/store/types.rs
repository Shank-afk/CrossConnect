//! Store domain records, error types, and strict JSON/enum conversion helpers.

use std::collections::BTreeSet;

use cc_net::identity::CertHash;
use cc_protocol::identity::PeerId;
use cc_protocol::permissions::{PeerPermissions, PeerRole, SharedRootRule, StorageMode};
use cc_protocol::wire::proto;

/// Convenience alias for SQLite store results.
pub type StoreResult<T> = Result<T, StoreError>;

/// Errors returned by SQLite store operations.
#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    /// Underlying SQLite error (constraints, triggers, I/O).
    #[error("sqlite error: {0}")]
    Sqlite(#[from] rusqlite::Error),

    /// Store mutex was poisoned.
    #[error("store lock poisoned")]
    LockPoisoned,

    /// Invalid input or invariant violation before SQL execution.
    #[error("invalid store input: {0}")]
    InvalidInput(String),

    /// Corrupted row data read back from SQLite.
    #[error("corrupt store record: {0}")]
    CorruptData(String),

    /// Data directory creation or validation error.
    #[error("data dir error: {0}")]
    DataDir(String),
}

/// Persisted shared-folder root scoped to a peer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredSharedRoot {
    /// Stable root identifier.
    pub root_id: String,
    /// User-friendly folder label.
    pub label: String,
    /// Canonical absolute path on this host (never leaked to remote peers).
    pub abs_path: String,
    /// Optional cap narrower than the peer's top-level `storage_mode`.
    pub mode_override: Option<StorageMode>,
}

impl StoredSharedRoot {
    /// Projects this row to a protocol [`SharedRootRule`].
    #[must_use]
    pub fn to_rule(&self) -> SharedRootRule {
        SharedRootRule {
            root_id: self.root_id.clone(),
            mode_override: self.mode_override,
        }
    }
}

/// Paired peer row joined with its local `peer_permissions` and `peer_shared_roots`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredPeer {
    /// Authenticated `PeerId`.
    pub peer_id: PeerId,
    /// Display name.
    pub display_name: String,
    /// Operating system kind.
    pub os_kind: proto::OsKind,
    /// Locally assigned trust role (`Guest` or `Own`).
    pub role: PeerRole,
    /// Pinned X.509 DER certificate bytes.
    pub cert_der: Vec<u8>,
    /// Pinned `SHA-256(cert_der)`.
    pub cert_hash: CertHash,
    /// Unix timestamp in milliseconds when paired.
    pub paired_at_ms: i64,
    /// Unix timestamp in milliseconds when last seen online.
    pub last_seen_ms: Option<i64>,
    /// Local permissions enforced by receiving peer.
    pub permissions: PeerPermissions,
    /// Local shared-folder roots scoped to this peer.
    pub shared_roots: Vec<StoredSharedRoot>,
}

/// Logical Mesh Session record stored in `mesh_sessions`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredMeshSession {
    /// Stable session identifier.
    pub session_id: String,
    /// Session open time in Unix ms.
    pub started_at_ms: i64,
    /// Session close time in Unix ms (`None` while open).
    pub ended_at_ms: Option<i64>,
    /// Timestamp when active peer count last dropped to zero.
    pub last_peer_left_at_ms: Option<i64>,
    /// Peer that opened the session.
    pub origin_peer_id: PeerId,
    /// Unique participating `PeerId`s.
    pub participants: Vec<PeerId>,
    /// Last modification timestamp in Unix ms.
    pub updated_at_ms: i64,
}

/// Transfer event metadata row stored in `transfer_events` (zero file contents).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredTransferEvent {
    /// Stable event identifier.
    pub event_id: String,
    /// Parent `mesh_sessions.session_id`.
    pub session_id: String,
    /// Metadata filename only.
    pub file_name: String,
    /// MIME type metadata.
    pub mime_type: String,
    /// Total file size in bytes (`>= 0`).
    pub size_bytes: i64,
    /// Source peer.
    pub source_peer_id: PeerId,
    /// Destination peer.
    pub dest_peer_id: PeerId,
    /// Peer that initiated the transfer.
    pub initiated_by_peer_id: PeerId,
    /// Direction (`upload` | `download` | `device_to_device`).
    pub direction: proto::TransferDirection,
    /// Status (`queued` | `in_progress` | `paused` | `completed` | `failed` | `cancelled`).
    pub status: proto::TransferStatus,
    /// Start time in Unix ms.
    pub started_at_ms: i64,
    /// End time in Unix ms (`None` while active).
    pub ended_at_ms: Option<i64>,
    /// Bytes transferred (`0..=size_bytes`).
    pub bytes_transferred: i64,
    /// Local-only partial resume handle (never synced).
    pub temp_part_path: Option<String>,
    /// Last modification timestamp in Unix ms.
    pub updated_at_ms: i64,
}

/// Filter parameters for parameterized history queries.
#[derive(Debug, Clone, Default)]
pub struct HistoryFilter {
    /// Optional literal substring match on `file_name` (case-insensitive, wildcard-escaped).
    pub file_name_query: Option<String>,
    /// Optional peer filter matching source, dest, or initiator.
    pub peer_id: Option<PeerId>,
    /// Optional direction filter.
    pub direction: Option<proto::TransferDirection>,
    /// Optional status filter.
    pub status: Option<proto::TransferStatus>,
    /// Optional session ID filter.
    pub session_id: Option<String>,
    /// Max rows to return (clamped to `1..=1000`, default `200`).
    pub limit: u32,
}

/// Summary returned by the 21-day retention pruning job.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PruneReport {
    /// Expired `transfer_events` rows removed.
    pub pruned_events: usize,
    /// Expired empty closed `mesh_sessions` rows removed.
    pub pruned_sessions: usize,
    /// Expired `history_tombstones` rows removed (> 30 days).
    pub pruned_tombstones: usize,
}

/// Summary returned by a manual clear/delete history operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClearResult {
    /// Tombstone ID inserted.
    pub tombstone_id: String,
    /// Number of events removed locally.
    pub deleted_events: usize,
    /// Number of empty sessions removed locally.
    pub deleted_sessions: usize,
    /// Whether the caller must broadcast this tombstone to online own devices.
    pub should_broadcast: bool,
}

/// Outcome of applying a single `HistoryDeltaBatch` transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct BatchApplyReport {
    /// Tombstones inserted or updated.
    pub applied_tombstones: usize,
    /// Events deleted by incoming tombstones.
    pub deleted_events: usize,
    /// Sessions inserted or merged.
    pub upserted_sessions: usize,
    /// Events inserted or updated after conflict resolution.
    pub upserted_events: usize,
    /// Events skipped due to local `this_device` or `all_own_devices` tombstones.
    pub suppressed_events: usize,
}

pub(crate) const fn role_to_db(role: PeerRole) -> &'static str {
    match role {
        PeerRole::Guest => "guest",
        PeerRole::Own => "own",
    }
}

pub(crate) fn role_from_db(raw: &str) -> StoreResult<PeerRole> {
    match raw {
        "guest" => Ok(PeerRole::Guest),
        "own" => Ok(PeerRole::Own),
        other => Err(StoreError::CorruptData(format!("invalid role '{other}'"))),
    }
}

pub(crate) const fn os_to_db(os: proto::OsKind) -> &'static str {
    match os {
        proto::OsKind::Macos => "macos",
        proto::OsKind::Android => "android",
        proto::OsKind::Windows => "windows",
        proto::OsKind::Linux => "linux",
        proto::OsKind::Unspecified => "unknown",
    }
}

pub(crate) fn os_from_db(raw: &str) -> StoreResult<proto::OsKind> {
    match raw {
        "macos" => Ok(proto::OsKind::Macos),
        "android" => Ok(proto::OsKind::Android),
        "windows" => Ok(proto::OsKind::Windows),
        "linux" => Ok(proto::OsKind::Linux),
        "unknown" => Ok(proto::OsKind::Unspecified),
        other => Err(StoreError::CorruptData(format!(
            "invalid os_kind '{other}'"
        ))),
    }
}

pub(crate) const fn storage_mode_to_db(mode: StorageMode) -> &'static str {
    match mode {
        StorageMode::Off => "off",
        StorageMode::ReadOnly => "read_only",
        StorageMode::ReadWrite => "read_write",
    }
}

pub(crate) fn storage_mode_from_db(raw: &str) -> StoreResult<StorageMode> {
    match raw {
        "off" => Ok(StorageMode::Off),
        "read_only" => Ok(StorageMode::ReadOnly),
        "read_write" => Ok(StorageMode::ReadWrite),
        other => Err(StoreError::CorruptData(format!(
            "invalid storage_mode '{other}'"
        ))),
    }
}

pub(crate) const fn direction_to_db(dir: proto::TransferDirection) -> Option<&'static str> {
    match dir {
        proto::TransferDirection::Upload => Some("upload"),
        proto::TransferDirection::Download => Some("download"),
        proto::TransferDirection::DeviceToDevice => Some("device_to_device"),
        proto::TransferDirection::Unspecified => None,
    }
}

pub(crate) fn direction_from_db(raw: &str) -> StoreResult<proto::TransferDirection> {
    match raw {
        "upload" => Ok(proto::TransferDirection::Upload),
        "download" => Ok(proto::TransferDirection::Download),
        "device_to_device" => Ok(proto::TransferDirection::DeviceToDevice),
        other => Err(StoreError::CorruptData(format!(
            "invalid direction '{other}'"
        ))),
    }
}

pub(crate) const fn status_to_db(status: proto::TransferStatus) -> Option<&'static str> {
    match status {
        proto::TransferStatus::Queued => Some("queued"),
        proto::TransferStatus::InProgress => Some("in_progress"),
        proto::TransferStatus::Paused => Some("paused"),
        proto::TransferStatus::Completed => Some("completed"),
        proto::TransferStatus::Failed => Some("failed"),
        proto::TransferStatus::Cancelled => Some("cancelled"),
        proto::TransferStatus::Unspecified => None,
    }
}

pub(crate) fn status_from_db(raw: &str) -> StoreResult<proto::TransferStatus> {
    match raw {
        "queued" => Ok(proto::TransferStatus::Queued),
        "in_progress" => Ok(proto::TransferStatus::InProgress),
        "paused" => Ok(proto::TransferStatus::Paused),
        "completed" => Ok(proto::TransferStatus::Completed),
        "failed" => Ok(proto::TransferStatus::Failed),
        "cancelled" => Ok(proto::TransferStatus::Cancelled),
        other => Err(StoreError::CorruptData(format!("invalid status '{other}'"))),
    }
}

pub(crate) const fn is_terminal_status(status: proto::TransferStatus) -> bool {
    matches!(
        status,
        proto::TransferStatus::Completed
            | proto::TransferStatus::Failed
            | proto::TransferStatus::Cancelled
    )
}

pub(crate) const fn status_rank(status: proto::TransferStatus) -> u8 {
    match status {
        proto::TransferStatus::Completed => 6,
        proto::TransferStatus::Failed => 5,
        proto::TransferStatus::Cancelled => 4,
        proto::TransferStatus::InProgress => 3,
        proto::TransferStatus::Paused => 2,
        proto::TransferStatus::Queued => 1,
        proto::TransferStatus::Unspecified => 0,
    }
}

pub(crate) const fn scope_to_db(scope: proto::ClearScope) -> Option<&'static str> {
    match scope {
        proto::ClearScope::ThisDevice => Some("this_device"),
        proto::ClearScope::AllOwnDevices => Some("all_own_devices"),
        proto::ClearScope::Unspecified => None,
    }
}

/// Encodes deduplicated, sorted `PeerId`s as a strict JSON array of 64-char hex strings.
#[must_use]
pub fn encode_participants_json(participants: &[PeerId]) -> String {
    let unique: BTreeSet<String> = participants.iter().map(|p| p.to_hex()).collect();
    let mut out = String::from("[");
    for (idx, hex) in unique.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push('"');
        out.push_str(hex);
        out.push('"');
    }
    out.push(']');
    out
}

/// Parses a JSON array of 64-char hex `PeerId` strings produced by [`encode_participants_json`].
pub fn decode_participants_json(raw: &str) -> StoreResult<Vec<PeerId>> {
    let trimmed = raw.trim();
    let inner = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .ok_or_else(|| StoreError::CorruptData("participants_json not an array".to_owned()))?
        .trim();
    if inner.is_empty() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for part in inner.split(',') {
        let token = part.trim();
        let hex = token
            .strip_prefix('"')
            .and_then(|s| s.strip_suffix('"'))
            .ok_or_else(|| {
                StoreError::CorruptData("participants_json entry not quoted".to_owned())
            })?;
        let peer_id = PeerId::from_hex(hex)
            .map_err(|err| StoreError::CorruptData(format!("bad participant hex: {err}")))?;
        out.push(peer_id);
    }
    Ok(out)
}

/// Returns the current wall-clock Unix timestamp in milliseconds.
#[must_use]
pub fn now_unix_ms() -> i64 {
    let millis = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis());
    i64::try_from(millis).unwrap_or(i64::MAX)
}
