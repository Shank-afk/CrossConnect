//! Additional parameterized transfer-event and history-sync peer helpers.

use cc_protocol::permissions::PeerRole;
use cc_protocol::wire::proto;
use rusqlite::{OptionalExtension as _, params};

use crate::store::Store;
use crate::store::history_rows::read_transfer_event_row;
use crate::store::types::{StoreError, StoreResult, StoredPeer, StoredTransferEvent, status_to_db};

impl Store {
    /// Fetches a single transfer event by ID.
    pub fn get_transfer_event(&self, event_id: &str) -> StoreResult<Option<StoredTransferEvent>> {
        let conn = self.lock()?;
        let row = conn
            .query_row(
                "SELECT event_id, session_id, file_name, mime_type, size_bytes,
                        source_peer_id, dest_peer_id, initiated_by_peer_id,
                        direction, status, started_at_ms, ended_at_ms,
                        bytes_transferred, temp_part_path, updated_at_ms
                 FROM transfer_events WHERE event_id = ?1",
                params![event_id],
                read_transfer_event_row,
            )
            .optional()?;
        Ok(row)
    }

    /// Updates progress, status, optional temp part path, and completion timestamp.
    pub fn update_transfer_progress(
        &self,
        event_id: &str,
        status: proto::TransferStatus,
        bytes_transferred: i64,
        temp_part_path: Option<&str>,
        ended_at_ms: Option<i64>,
        updated_at_ms: i64,
    ) -> StoreResult<bool> {
        let status_str = status_to_db(status)
            .ok_or_else(|| StoreError::InvalidInput("status must be specified".to_owned()))?;
        let conn = self.lock()?;
        let changed = conn.execute(
            "UPDATE transfer_events
             SET status = ?2,
                 bytes_transferred = MIN(MAX(?3, 0), size_bytes),
                 temp_part_path = ?4,
                 ended_at_ms = COALESCE(?5, ended_at_ms),
                 updated_at_ms = ?6
             WHERE event_id = ?1",
            params![
                event_id,
                status_str,
                bytes_transferred,
                temp_part_path,
                ended_at_ms,
                updated_at_ms
            ],
        )?;
        Ok(changed > 0)
    }

    /// Returns all paired peers eligible for `HISTORY_SYNC` (`Own` + `allow_sync_history`).
    pub fn list_own_history_sync_peers(&self) -> StoreResult<Vec<StoredPeer>> {
        Ok(self
            .list_peers()?
            .into_iter()
            .filter(|p| p.role == PeerRole::Own && p.permissions.allow_sync_history)
            .collect())
    }
}
