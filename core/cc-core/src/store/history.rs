//! Mesh Session lifecycle persistence, transfer history queries, pruning, and clears.

use cc_protocol::state::{
    HISTORY_RETENTION_MS, MESH_SESSION_CLOSE_GRACE_MS, TOMBSTONE_RETENTION_MS,
};
use cc_protocol::wire::proto;
use rusqlite::{Transaction, TransactionBehavior, params};

use crate::store::Store;
use crate::store::history_rows::{
    read_mesh_session_row, read_transfer_event_row, upsert_session_tx,
};
use crate::store::types::{
    ClearResult, HistoryFilter, PruneReport, StoreError, StoreResult, StoredMeshSession,
    StoredTransferEvent, direction_to_db, scope_to_db, status_to_db,
};

impl Store {
    /// Creates or merges a logical Mesh Session row.
    pub fn upsert_mesh_session(&self, session: &StoredMeshSession) -> StoreResult<()> {
        let mut conn = self.lock()?;
        let tx = conn.transaction()?;
        upsert_session_tx(&tx, session)?;
        tx.commit()?;
        Ok(())
    }

    /// Closes an open Mesh Session at `ended_at_ms`.
    pub fn close_mesh_session(
        &self,
        session_id: &str,
        ended_at_ms: i64,
        updated_at_ms: i64,
    ) -> StoreResult<()> {
        let conn = self.lock()?;
        conn.execute(
            "UPDATE mesh_sessions
             SET ended_at_ms = ?2, last_peer_left_at_ms = NULL, updated_at_ms = ?3
             WHERE session_id = ?1",
            params![session_id, ended_at_ms, updated_at_ms],
        )?;
        Ok(())
    }

    /// Persists `last_peer_left_at_ms` when the last connected peer leaves and grace starts.
    pub fn mark_mesh_session_grace(
        &self,
        session_id: &str,
        left_at_ms: i64,
        updated_at_ms: i64,
    ) -> StoreResult<()> {
        let conn = self.lock()?;
        conn.execute(
            "UPDATE mesh_sessions
             SET last_peer_left_at_ms = ?2, updated_at_ms = ?3
             WHERE session_id = ?1 AND ended_at_ms IS NULL",
            params![session_id, left_at_ms, updated_at_ms],
        )?;
        Ok(())
    }

    /// Reconciles open `mesh_sessions` (`ended_at_ms IS NULL`) at startup:
    /// - Closes any session whose grace window has elapsed (`>= 10 min`).
    /// - Keeps the single newest session still inside grace so reconnects reuse it.
    pub fn reconcile_open_mesh_sessions(
        &self,
        now_ms: i64,
    ) -> StoreResult<Option<StoredMeshSession>> {
        let grace_ms = i64::try_from(MESH_SESSION_CLOSE_GRACE_MS).unwrap_or(600_000);
        let mut conn = self.lock()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let open_rows: Vec<StoredMeshSession> = {
            let mut stmt = tx.prepare(
                "SELECT session_id, started_at_ms, ended_at_ms, last_peer_left_at_ms,
                        origin_peer_id, participants_json, updated_at_ms
                 FROM mesh_sessions
                 WHERE ended_at_ms IS NULL
                 ORDER BY started_at_ms DESC, session_id ASC",
            )?;
            let rows = stmt.query_map([], read_mesh_session_row)?;
            let mut out = Vec::new();
            for row in rows {
                out.push(row?);
            }
            out
        };

        let mut resumed: Option<StoredMeshSession> = None;
        for mut row in open_rows {
            let left_ms = row.last_peer_left_at_ms.unwrap_or(row.updated_at_ms);
            if now_ms.saturating_sub(left_ms) >= grace_ms || resumed.is_some() {
                let ended_at_ms = left_ms.saturating_add(grace_ms).min(now_ms);
                tx.execute(
                    "UPDATE mesh_sessions
                     SET ended_at_ms = ?2, last_peer_left_at_ms = NULL, updated_at_ms = ?3
                     WHERE session_id = ?1",
                    params![row.session_id, ended_at_ms, now_ms],
                )?;
            } else {
                if row.last_peer_left_at_ms.is_none() {
                    tx.execute(
                        "UPDATE mesh_sessions
                         SET last_peer_left_at_ms = ?2, updated_at_ms = ?3
                         WHERE session_id = ?1",
                        params![row.session_id, left_ms, now_ms],
                    )?;
                    row.last_peer_left_at_ms = Some(left_ms);
                }
                resumed = Some(row);
            }
        }
        tx.commit()?;
        Ok(resumed)
    }

    /// Inserts or updates transfer metadata (`bytes_transferred <= size_bytes` enforced).
    pub fn upsert_transfer_event(&self, event: &StoredTransferEvent) -> StoreResult<()> {
        let dir_str = direction_to_db(event.direction)
            .ok_or_else(|| StoreError::InvalidInput("direction must be specified".to_owned()))?;
        let status_str = status_to_db(event.status)
            .ok_or_else(|| StoreError::InvalidInput("status must be specified".to_owned()))?;
        if event.size_bytes < 0
            || event.bytes_transferred < 0
            || event.bytes_transferred > event.size_bytes
        {
            return Err(StoreError::InvalidInput(
                "bytes_transferred must satisfy 0 <= bytes_transferred <= size_bytes".to_owned(),
            ));
        }
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO transfer_events
               (event_id, session_id, file_name, mime_type, size_bytes,
                source_peer_id, dest_peer_id, initiated_by_peer_id,
                direction, status, started_at_ms, ended_at_ms,
                bytes_transferred, temp_part_path, updated_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)
             ON CONFLICT(event_id) DO UPDATE SET
               file_name = excluded.file_name,
               mime_type = excluded.mime_type,
               size_bytes = excluded.size_bytes,
               direction = excluded.direction,
               status = excluded.status,
               ended_at_ms = excluded.ended_at_ms,
               bytes_transferred = excluded.bytes_transferred,
               temp_part_path = excluded.temp_part_path,
               updated_at_ms = excluded.updated_at_ms",
            params![
                event.event_id,
                event.session_id,
                event.file_name,
                event.mime_type,
                event.size_bytes,
                event.source_peer_id.as_bytes().as_slice(),
                event.dest_peer_id.as_bytes().as_slice(),
                event.initiated_by_peer_id.as_bytes().as_slice(),
                dir_str,
                status_str,
                event.started_at_ms,
                event.ended_at_ms,
                event.bytes_transferred,
                event.temp_part_path,
                event.updated_at_ms,
            ],
        )?;
        Ok(())
    }

    /// Searches `transfer_events` using 100% parameterized predicates (SQLi-safe).
    pub fn search_transfer_events(
        &self,
        filter: &HistoryFilter,
    ) -> StoreResult<Vec<StoredTransferEvent>> {
        let limit = i64::from(if filter.limit == 0 {
            200
        } else {
            filter.limit.min(1000)
        });
        let name_pattern = filter
            .file_name_query
            .as_deref()
            .filter(|s| !s.is_empty())
            .map(escape_like_contains);
        let peer_blob = filter.peer_id.map(|p| p.as_bytes().to_vec());
        let dir_str = filter.direction.and_then(direction_to_db);
        let status_str = filter.status.and_then(status_to_db);

        let conn = self.lock()?;
        let mut stmt = conn.prepare(
            "SELECT event_id, session_id, file_name, mime_type, size_bytes,
                    source_peer_id, dest_peer_id, initiated_by_peer_id,
                    direction, status, started_at_ms, ended_at_ms,
                    bytes_transferred, temp_part_path, updated_at_ms
             FROM transfer_events
             WHERE (?1 IS NULL OR file_name LIKE ?1 ESCAPE '\\' COLLATE NOCASE)
               AND (?2 IS NULL OR source_peer_id = ?2 OR dest_peer_id = ?2 OR initiated_by_peer_id = ?2)
               AND (?3 IS NULL OR direction = ?3)
               AND (?4 IS NULL OR status = ?4)
               AND (?5 IS NULL OR session_id = ?5)
             ORDER BY started_at_ms DESC, event_id ASC
             LIMIT ?6",
        )?;
        let rows = stmt.query_map(
            params![
                name_pattern,
                peer_blob,
                dir_str,
                status_str,
                filter.session_id,
                limit
            ],
            read_transfer_event_row,
        )?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    /// Lists Mesh Sessions newest-first.
    pub fn list_mesh_sessions(&self, limit: u32) -> StoreResult<Vec<StoredMeshSession>> {
        let cap = i64::from(if limit == 0 { 200 } else { limit.min(1000) });
        let conn = self.lock()?;
        let mut stmt = conn.prepare(
            "SELECT session_id, started_at_ms, ended_at_ms, last_peer_left_at_ms,
                    origin_peer_id, participants_json, updated_at_ms
             FROM mesh_sessions
             ORDER BY started_at_ms DESC, session_id ASC
             LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![cap], read_mesh_session_row)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    /// Prunes expired history (`< now - 21 days`) and expired tombstones (`< now - 30 days`).
    pub fn prune_expired(&self, now_ms: i64) -> StoreResult<PruneReport> {
        let retention = i64::try_from(HISTORY_RETENTION_MS).unwrap_or(1_814_400_000);
        let tomb_retention = i64::try_from(TOMBSTONE_RETENTION_MS).unwrap_or(2_592_000_000);
        let history_cutoff = now_ms.saturating_sub(retention);
        let tomb_cutoff = now_ms.saturating_sub(tomb_retention);

        let mut conn = self.lock()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let pruned_events = tx.execute(
            "DELETE FROM transfer_events
             WHERE COALESCE(ended_at_ms, started_at_ms) < ?1
               AND status NOT IN ('queued', 'in_progress', 'paused')",
            params![history_cutoff],
        )?;
        let pruned_sessions = tx.execute(
            "DELETE FROM mesh_sessions
             WHERE ended_at_ms IS NOT NULL
               AND ended_at_ms < ?1
               AND NOT EXISTS (
                 SELECT 1 FROM transfer_events te WHERE te.session_id = mesh_sessions.session_id
               )",
            params![history_cutoff],
        )?;
        let pruned_tombstones = tx.execute(
            "DELETE FROM history_tombstones WHERE created_at_ms < ?1",
            params![tomb_cutoff],
        )?;
        tx.commit()?;
        Ok(PruneReport {
            pruned_events,
            pruned_sessions,
            pruned_tombstones,
        })
    }

    /// Records a clear tombstone and removes non-active local rows up to `clear_before_ms`.
    pub fn clear_history(
        &self,
        scope: proto::ClearScope,
        clear_before_ms: i64,
        tombstone_id: &str,
        now_ms: i64,
    ) -> StoreResult<ClearResult> {
        let scope_str = scope_to_db(scope)
            .ok_or_else(|| StoreError::InvalidInput("clear scope must be specified".to_owned()))?;
        if tombstone_id.is_empty() {
            return Err(StoreError::InvalidInput("tombstone_id empty".to_owned()));
        }
        let mut conn = self.lock()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "INSERT OR IGNORE INTO history_tombstones
               (tombstone_id, target_event_id, clear_before_ms, scope, created_at_ms)
             VALUES (?1, NULL, ?2, ?3, ?4)",
            params![tombstone_id, clear_before_ms, scope_str, now_ms],
        )?;
        let (deleted_events, deleted_sessions) = apply_clear_before_tx(&tx, clear_before_ms)?;
        tx.commit()?;
        Ok(ClearResult {
            tombstone_id: tombstone_id.to_owned(),
            deleted_events,
            deleted_sessions,
            should_broadcast: scope == proto::ClearScope::AllOwnDevices,
        })
    }

    /// Records a single-event tombstone and removes that event locally.
    pub fn delete_event(
        &self,
        event_id: &str,
        scope: proto::ClearScope,
        tombstone_id: &str,
        now_ms: i64,
    ) -> StoreResult<ClearResult> {
        let scope_str = scope_to_db(scope)
            .ok_or_else(|| StoreError::InvalidInput("clear scope must be specified".to_owned()))?;
        if event_id.is_empty() || tombstone_id.is_empty() {
            return Err(StoreError::InvalidInput(
                "event/tombstone id empty".to_owned(),
            ));
        }
        let mut conn = self.lock()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "INSERT OR IGNORE INTO history_tombstones
               (tombstone_id, target_event_id, clear_before_ms, scope, created_at_ms)
             VALUES (?1, ?2, NULL, ?3, ?4)",
            params![tombstone_id, event_id, scope_str, now_ms],
        )?;
        let deleted_events = tx.execute(
            "DELETE FROM transfer_events WHERE event_id = ?1",
            params![event_id],
        )?;
        let deleted_sessions = prune_empty_closed_sessions_tx(&tx)?;
        tx.commit()?;
        Ok(ClearResult {
            tombstone_id: tombstone_id.to_owned(),
            deleted_events,
            deleted_sessions,
            should_broadcast: scope == proto::ClearScope::AllOwnDevices,
        })
    }
}

pub(super) fn apply_clear_before_tx(
    tx: &Transaction<'_>,
    clear_before_ms: i64,
) -> StoreResult<(usize, usize)> {
    let deleted_events = tx.execute(
        "DELETE FROM transfer_events
         WHERE COALESCE(ended_at_ms, started_at_ms) <= ?1
           AND status NOT IN ('queued', 'in_progress', 'paused')",
        params![clear_before_ms],
    )?;
    let deleted_sessions = tx.execute(
        "DELETE FROM mesh_sessions
         WHERE COALESCE(ended_at_ms, started_at_ms) <= ?1
           AND ended_at_ms IS NOT NULL
           AND NOT EXISTS (
             SELECT 1 FROM transfer_events te WHERE te.session_id = mesh_sessions.session_id
           )",
        params![clear_before_ms],
    )?;
    Ok((deleted_events, deleted_sessions))
}

pub(super) fn prune_empty_closed_sessions_tx(tx: &Transaction<'_>) -> StoreResult<usize> {
    let deleted = tx.execute(
        "DELETE FROM mesh_sessions
         WHERE ended_at_ms IS NOT NULL
           AND NOT EXISTS (
             SELECT 1 FROM transfer_events te WHERE te.session_id = mesh_sessions.session_id
           )",
        [],
    )?;
    Ok(deleted)
}

fn escape_like_contains(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 2);
    out.push('%');
    for ch in input.chars() {
        if matches!(ch, '%' | '_' | '\\') {
            out.push('\\');
        }
        out.push(ch);
    }
    out.push('%');
    out
}
