//! Transfer reservation registry, progress throttling, and pause/cancel state.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use cc_protocol::identity::PeerId;
use cc_protocol::wire::proto;

use crate::store::Store;

/// Validates an incoming `UploadInit` `event_id` against persisted SQLite history.
///
/// Fails closed on DB errors and rejects collisions against `Download` rows, other peers'
/// rows, or already-terminal `Upload` rows while permitting resumable same-peer uploads.
pub(crate) fn verify_upload_event_owner(
    store: &Store,
    event_id: &str,
    peer_id: PeerId,
) -> Result<(), &'static str> {
    match store.get_transfer_event(event_id) {
        Ok(None) => Ok(()),
        Ok(Some(existing)) => {
            let resumable_upload = existing.direction == proto::TransferDirection::Upload
                && existing.source_peer_id == peer_id
                && existing.initiated_by_peer_id == peer_id
                && matches!(
                    existing.status,
                    proto::TransferStatus::Queued
                        | proto::TransferStatus::InProgress
                        | proto::TransferStatus::Paused
                );
            if resumable_upload {
                Ok(())
            } else {
                Err("event_id already used by another transfer or peer")
            }
        }
        Err(_) => Err("unable to verify event_id ownership"),
    }
}

/// Reservation created by `UploadInit` / `DownloadInit` before `FILE_BULK` arrives.
#[derive(Debug, Clone)]
pub struct PendingBulkTransfer {
    /// Unique event ID linking `STORAGE_RPC` and `FILE_BULK`.
    pub event_id: String,
    /// Authenticated peer allowed to send this `FILE_BULK` stream.
    pub peer_id: PeerId,
    /// Target `root_id` (empty when writing to local default download dir for a download).
    pub root_id: String,
    /// Remote relative file path for resuming downloads.
    pub remote_rel_path: Option<String>,
    /// Resolved final filename (post `ConflictPolicy`).
    pub resolved_name: String,
    /// Canonical `.ccpart` temp file path.
    pub part_path: PathBuf,
    /// Canonical final destination path.
    pub final_path: PathBuf,
    /// Current verified offset on disk.
    pub resume_offset: u64,
    /// Expected total bytes.
    pub total_bytes: u64,
    /// Optional expected SHA-256 digest.
    pub expected_sha256: Option<[u8; 32]>,
    /// Parent `mesh_sessions.session_id`.
    pub session_id: String,
    /// Transfer direction stored in `transfer_events`.
    pub direction: proto::TransferDirection,
    /// Peer that initiated this transfer.
    pub initiated_by: PeerId,
    /// Source peer.
    pub source_peer_id: PeerId,
    /// Destination peer.
    pub dest_peer_id: PeerId,
    /// MIME type metadata.
    pub mime_type: String,
    /// Start timestamp in Unix ms.
    pub started_at_ms: i64,
}

/// Live UI-facing progress snapshot for an active or paused transfer.
#[derive(Debug, Clone)]
pub struct ActiveTransferState {
    /// Stable event ID.
    pub event_id: String,
    /// Peer ID hex.
    pub peer_id_hex: String,
    /// Filename metadata.
    pub file_name: String,
    /// Direction (`upload` | `download` | `device_to_device`).
    pub direction: proto::TransferDirection,
    /// Status (`queued` | `in_progress` | `paused` | `completed` | `failed` | `cancelled`).
    pub status: proto::TransferStatus,
    /// Bytes transferred so far.
    pub bytes_transferred: u64,
    /// Total expected bytes.
    pub total_bytes: u64,
    /// Smoothed transfer speed in bytes/sec.
    pub bytes_per_sec: u64,
    /// Optional actionable error message.
    pub error_message: Option<String>,
    /// Local source path (outbound uploads/resumes only; never sent to remote peers).
    pub local_source_path: Option<String>,
    /// Remote root ID (for resume).
    pub remote_root_id: Option<String>,
    /// Remote relative directory or file path (for resume).
    pub remote_rel_path: Option<String>,
    /// Cooperative cancel/pause flag.
    pub cancel_flag: Arc<AtomicBool>,
    /// Whether cooperative stop requests pause (`true`) vs cancel (`false`).
    pub pause_requested: Arc<AtomicBool>,
}

/// Manages active transfer progress, cooperative cancellation, and `FILE_BULK` reservations.
#[derive(Default)]
pub struct TransferManager {
    reservations: Mutex<HashMap<String, PendingBulkTransfer>>,
    active: Mutex<HashMap<String, ActiveTransferState>>,
    last_emit: Mutex<Option<Instant>>,
}

impl TransferManager {
    /// Creates an empty [`TransferManager`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers an authorized inbound `FILE_BULK` reservation (rejects cross-peer collisions).
    pub fn insert_reservation(&self, res: PendingBulkTransfer) -> bool {
        let Ok(mut map) = self.reservations.lock() else {
            return false;
        };
        if let Some(existing) = map.get(&res.event_id)
            && existing.peer_id != res.peer_id
        {
            return false;
        }
        map.insert(res.event_id.clone(), res);
        true
    }

    /// Looks up a reservation owned strictly by `peer_id`.
    #[must_use]
    pub fn get_reservation_for_peer(
        &self,
        event_id: &str,
        peer_id: PeerId,
    ) -> Option<PendingBulkTransfer> {
        self.reservations
            .lock()
            .ok()
            .and_then(|m| m.get(event_id).filter(|r| r.peer_id == peer_id).cloned())
    }

    /// Updates the stored resume offset for an existing reservation.
    pub fn update_reservation_offset(&self, event_id: &str, peer_id: PeerId, offset: u64) {
        if let Ok(mut map) = self.reservations.lock()
            && let Some(res) = map.get_mut(event_id)
            && res.peer_id == peer_id
        {
            res.resume_offset = offset;
        }
    }

    /// Removes a reservation once transfer completes or is cancelled.
    pub fn remove_reservation(&self, event_id: &str) -> Option<PendingBulkTransfer> {
        self.reservations
            .lock()
            .ok()
            .and_then(|mut m| m.remove(event_id))
    }

    /// Inserts or replaces live transfer progress state and returns its cooperative flags.
    pub fn register_active(
        &self,
        state: ActiveTransferState,
    ) -> (Arc<AtomicBool>, Arc<AtomicBool>) {
        let cancel = state.cancel_flag.clone();
        let pause = state.pause_requested.clone();
        if let Ok(mut map) = self.active.lock() {
            map.insert(state.event_id.clone(), state);
        }
        (cancel, pause)
    }

    /// Updates progress and returns `true` when throttled UI notification should fire (`<= 5 Hz`).
    pub fn update_progress(
        &self,
        event_id: &str,
        bytes_transferred: u64,
        bytes_per_sec: u64,
    ) -> bool {
        if let Ok(mut map) = self.active.lock()
            && let Some(st) = map.get_mut(event_id)
        {
            st.bytes_transferred = bytes_transferred;
            st.bytes_per_sec = bytes_per_sec;
            st.status = proto::TransferStatus::InProgress;
        }
        self.should_emit(false)
    }

    /// Updates terminal/paused state for `event_id`.
    pub fn mark_state(
        &self,
        event_id: &str,
        status: proto::TransferStatus,
        bytes_transferred: u64,
        error_message: Option<String>,
    ) {
        if let Ok(mut map) = self.active.lock()
            && let Some(st) = map.get_mut(event_id)
        {
            st.status = status;
            st.bytes_transferred = bytes_transferred;
            st.bytes_per_sec = 0;
            st.error_message = error_message;
        }
        let _ = self.should_emit(true);
    }

    /// Requests cooperative pause for an active transfer.
    pub fn request_pause(&self, event_id: &str) -> bool {
        let Ok(map) = self.active.lock() else {
            return false;
        };
        if let Some(st) = map.get(event_id) {
            st.pause_requested.store(true, Ordering::Release);
            st.cancel_flag.store(true, Ordering::Release);
            true
        } else {
            false
        }
    }

    /// Requests cooperative cancel for an active or paused transfer.
    pub fn request_cancel(&self, event_id: &str) -> bool {
        let Ok(mut map) = self.active.lock() else {
            return false;
        };
        if let Some(st) = map.get_mut(event_id) {
            st.pause_requested.store(false, Ordering::Release);
            st.cancel_flag.store(true, Ordering::Release);
            st.status = proto::TransferStatus::Cancelled;
            st.bytes_per_sec = 0;
            true
        } else {
            false
        }
    }

    /// Marks all active transfers with `peer_id_hex` paused when the peer disconnects.
    pub fn pause_all_for_peer(&self, peer_id_hex: &str) -> Vec<String> {
        let mut paused = Vec::new();
        if let Ok(mut map) = self.active.lock() {
            for st in map.values_mut() {
                if st.peer_id_hex == peer_id_hex && st.status == proto::TransferStatus::InProgress {
                    st.pause_requested.store(true, Ordering::Release);
                    st.cancel_flag.store(true, Ordering::Release);
                    st.status = proto::TransferStatus::Paused;
                    st.bytes_per_sec = 0;
                    paused.push(st.event_id.clone());
                }
            }
        }
        paused
    }

    /// Returns a deterministically sorted snapshot of live/paused/recent transfers.
    #[must_use]
    pub fn list_active(&self) -> Vec<ActiveTransferState> {
        let mut items: Vec<_> = self
            .active
            .lock()
            .map_or_else(|_| Vec::new(), |m| m.values().cloned().collect());
        items.sort_by(|a, b| a.event_id.cmp(&b.event_id));
        items
    }

    /// Removes a completed/cancelled entry if callers want to prune UI state.
    pub fn get_active(&self, event_id: &str) -> Option<ActiveTransferState> {
        self.active
            .lock()
            .ok()
            .and_then(|m| m.get(event_id).cloned())
    }

    fn should_emit(&self, force: bool) -> bool {
        let Ok(mut last) = self.last_emit.lock() else {
            return force;
        };
        let now = Instant::now();
        if force || last.is_none_or(|t| now.duration_since(t) >= Duration::from_millis(200)) {
            *last = Some(now);
            true
        } else {
            false
        }
    }
}
