//! Delta sync (`HistoryDeltaBatch`) apply/build helpers with tombstone anti-resurrection.

use std::collections::BTreeMap;

use cc_protocol::identity::PeerId;
use cc_protocol::wire::proto;
use rusqlite::{Connection, OptionalExtension as _, TransactionBehavior, params};

use crate::store::Store;
use crate::store::history::{apply_clear_before_tx, prune_empty_closed_sessions_tx};
use crate::store::history_rows::{
    read_mesh_session_row, read_transfer_event_row, upsert_session_tx,
};
use crate::store::types::{
    BatchApplyReport, StoreError, StoreResult, StoredMeshSession, StoredTransferEvent,
    direction_to_db, is_terminal_status, status_rank, status_to_db,
};

impl Store {
    /// Applies an incoming `HistoryDeltaBatch` in **one transaction** using strict order:
    /// 1. `tombstones` (`all_own_devices` only) -> local deletes (+ empty closed session prune)
    /// 2. `sessions` (set-union participants + closed-state merge)
    /// 3. `events` (suppressed by local `this_device` OR `all_own_devices` tombstones;
    ///    deterministic conflict resolution).
    pub fn apply_history_delta_batch(
        &self,
        batch: &proto::HistoryDeltaBatch,
    ) -> StoreResult<BatchApplyReport> {
        let mut conn = self.lock()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let mut report = BatchApplyReport::default();

        // Step 1: tombstones first.
        let mut saw_single_event_tombstone = false;
        for tomb in &batch.tombstones {
            if tomb.tombstone_id.is_empty() {
                return Err(StoreError::InvalidInput("empty tombstone_id".to_owned()));
            }
            let target_opt = if tomb.target_event_id.is_empty() {
                None
            } else {
                Some(tomb.target_event_id.as_str())
            };
            let clear_opt = if tomb.clear_before_ms > 0 {
                Some(tomb.clear_before_ms)
            } else {
                None
            };
            if target_opt.is_none() && clear_opt.is_none() {
                return Err(StoreError::InvalidInput(
                    "tombstone must specify target_event_id or clear_before_ms".to_owned(),
                ));
            }
            // Incoming remote tombstones are always scoped `all_own_devices`.
            tx.execute(
                "INSERT OR IGNORE INTO history_tombstones
                   (tombstone_id, target_event_id, clear_before_ms, scope, created_at_ms)
                 VALUES (?1, ?2, ?3, 'all_own_devices', ?4)",
                params![tomb.tombstone_id, target_opt, clear_opt, tomb.created_at_ms],
            )?;
            report.applied_tombstones += 1;
            if let Some(target_id) = target_opt {
                report.deleted_events += tx.execute(
                    "DELETE FROM transfer_events WHERE event_id = ?1",
                    params![target_id],
                )?;
                saw_single_event_tombstone = true;
            }
            if let Some(clear_ms) = clear_opt {
                let (ev_del, _) = apply_clear_before_tx(&tx, clear_ms)?;
                report.deleted_events += ev_del;
            }
        }
        if saw_single_event_tombstone {
            let _ = prune_empty_closed_sessions_tx(&tx)?;
        }

        // Step 2: sessions second (prevents FK failures on out-of-order sync).
        for rec in &batch.sessions {
            let origin = PeerId::from_slice(&rec.origin_peer_id)
                .map_err(|err| StoreError::InvalidInput(err.to_string()))?;
            let mut participants = Vec::with_capacity(rec.participant_peer_ids.len());
            for raw_pid in &rec.participant_peer_ids {
                participants.push(
                    PeerId::from_slice(raw_pid)
                        .map_err(|err| StoreError::InvalidInput(err.to_string()))?,
                );
            }
            let session = StoredMeshSession {
                session_id: rec.session_id.clone(),
                started_at_ms: rec.started_at_ms,
                ended_at_ms: (rec.ended_at_ms > 0).then_some(rec.ended_at_ms),
                last_peer_left_at_ms: None,
                origin_peer_id: origin,
                participants,
                updated_at_ms: rec.updated_at_ms,
            };
            upsert_session_tx(&tx, &session)?;
            report.upserted_sessions += 1;
        }

        // Step 3: events third (tombstone anti-resurrection + deterministic conflict resolution).
        for rec in &batch.events {
            let ts = if rec.ended_at_ms > 0 {
                rec.ended_at_ms
            } else {
                rec.started_at_ms
            };
            if is_suppressed_by_tombstone(&tx, &rec.event_id, ts)? {
                report.suppressed_events += 1;
                continue;
            }
            let incoming = StoredTransferEvent {
                event_id: rec.event_id.clone(),
                session_id: rec.session_id.clone(),
                file_name: cc_protocol::paths::sanitize_file_name(&rec.file_name),
                mime_type: cc_protocol::mime::sanitize_mime_type(&rec.mime_type),
                size_bytes: i64::try_from(rec.size_bytes).map_err(|_| {
                    StoreError::InvalidInput("size_bytes exceeds i64 range".to_owned())
                })?,
                source_peer_id: PeerId::from_slice(&rec.source_peer_id)
                    .map_err(|err| StoreError::InvalidInput(err.to_string()))?,
                dest_peer_id: PeerId::from_slice(&rec.dest_peer_id)
                    .map_err(|err| StoreError::InvalidInput(err.to_string()))?,
                initiated_by_peer_id: PeerId::from_slice(&rec.initiated_by_peer_id)
                    .map_err(|err| StoreError::InvalidInput(err.to_string()))?,
                direction: rec.direction(),
                status: rec.status(),
                started_at_ms: rec.started_at_ms,
                ended_at_ms: (rec.ended_at_ms > 0).then_some(rec.ended_at_ms),
                bytes_transferred: 0,
                temp_part_path: None,
                updated_at_ms: rec.updated_at_ms,
            };
            let existing = tx
                .query_row(
                    "SELECT event_id, session_id, file_name, mime_type, size_bytes,
                            source_peer_id, dest_peer_id, initiated_by_peer_id,
                            direction, status, started_at_ms, ended_at_ms,
                            bytes_transferred, temp_part_path, updated_at_ms
                     FROM transfer_events WHERE event_id = ?1",
                    params![incoming.event_id],
                    read_transfer_event_row,
                )
                .optional()?;
            let should_write = match existing {
                None => true,
                Some(ref current) => incoming_event_wins(current, &incoming),
            };
            if !should_write {
                continue;
            }
            let dir_str = direction_to_db(incoming.direction)
                .ok_or_else(|| StoreError::InvalidInput("invalid direction".to_owned()))?;
            let status_str = status_to_db(incoming.status)
                .ok_or_else(|| StoreError::InvalidInput("invalid status".to_owned()))?;
            let preserved_bytes = existing
                .as_ref()
                .map_or(0, |e| e.bytes_transferred.min(incoming.size_bytes));
            tx.execute(
                "INSERT INTO transfer_events
                   (event_id, session_id, file_name, mime_type, size_bytes,
                    source_peer_id, dest_peer_id, initiated_by_peer_id,
                    direction, status, started_at_ms, ended_at_ms,
                    bytes_transferred, temp_part_path, updated_at_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, NULL, ?14)
                 ON CONFLICT(event_id) DO UPDATE SET
                   file_name = excluded.file_name,
                   mime_type = excluded.mime_type,
                   size_bytes = excluded.size_bytes,
                   direction = excluded.direction,
                   status = excluded.status,
                   ended_at_ms = excluded.ended_at_ms,
                   bytes_transferred = excluded.bytes_transferred,
                   updated_at_ms = excluded.updated_at_ms",
                params![
                    incoming.event_id,
                    incoming.session_id,
                    incoming.file_name,
                    incoming.mime_type,
                    incoming.size_bytes,
                    incoming.source_peer_id.as_bytes().as_slice(),
                    incoming.dest_peer_id.as_bytes().as_slice(),
                    incoming.initiated_by_peer_id.as_bytes().as_slice(),
                    dir_str,
                    status_str,
                    incoming.started_at_ms,
                    incoming.ended_at_ms,
                    preserved_bytes,
                    incoming.updated_at_ms,
                ],
            )?;
            report.upserted_events += 1;
        }

        tx.commit()?;
        Ok(report)
    }

    /// Builds an outbound `HistoryDeltaBatch` using independent composite cursors.
    ///
    /// Guarantees `this_device` tombstones are **never** emitted and parent sessions are included.
    pub fn build_history_delta_batch(
        &self,
        req: &proto::HistoryDeltaRequest,
    ) -> StoreResult<proto::HistoryDeltaBatch> {
        let limit = if req.limit == 0 {
            200
        } else {
            req.limit.min(1000)
        };
        let fetch_limit = i64::from(limit) + 1;
        let conn = self.lock()?;

        let mut tomb_stmt = conn.prepare(
            "SELECT tombstone_id, target_event_id, clear_before_ms, created_at_ms
             FROM history_tombstones
             WHERE scope = 'all_own_devices'
               AND (created_at_ms > ?1 OR (created_at_ms = ?1 AND tombstone_id > ?2))
             ORDER BY created_at_ms ASC, tombstone_id ASC
             LIMIT ?3",
        )?;
        let tomb_rows = tomb_stmt.query_map(
            params![
                req.since_tombstones_created_at_ms,
                req.after_tombstone_id,
                fetch_limit
            ],
            |r| {
                let target: Option<String> = r.get(1)?;
                let clear_ms: Option<i64> = r.get(2)?;
                Ok(proto::TombstoneRecord {
                    tombstone_id: r.get(0)?,
                    target_event_id: target.unwrap_or_default(),
                    clear_before_ms: clear_ms.unwrap_or(0),
                    created_at_ms: r.get(3)?,
                })
            },
        )?;
        let mut tombstones = Vec::new();
        for row in tomb_rows {
            tombstones.push(row?);
        }
        let has_more_tombs = tombstones.len() > limit as usize;
        tombstones.truncate(limit as usize);

        let mut sess_stmt = conn.prepare(
            "SELECT session_id, started_at_ms, ended_at_ms, last_peer_left_at_ms,
                    origin_peer_id, participants_json, updated_at_ms
             FROM mesh_sessions
             WHERE (updated_at_ms > ?1 OR (updated_at_ms = ?1 AND session_id > ?2))
             ORDER BY updated_at_ms ASC, session_id ASC
             LIMIT ?3",
        )?;
        let sess_rows = sess_stmt.query_map(
            params![
                req.since_sessions_updated_at_ms,
                req.after_session_id,
                fetch_limit
            ],
            read_mesh_session_row,
        )?;
        let mut sessions_map: BTreeMap<String, StoredMeshSession> = BTreeMap::new();
        let mut sess_count = 0usize;
        for row in sess_rows {
            let s = row?;
            if sess_count < limit as usize {
                sessions_map.insert(s.session_id.clone(), s);
            }
            sess_count += 1;
        }
        let has_more_sessions = sess_count > limit as usize;

        let mut ev_stmt = conn.prepare(
            "SELECT event_id, session_id, file_name, mime_type, size_bytes,
                    source_peer_id, dest_peer_id, initiated_by_peer_id,
                    direction, status, started_at_ms, ended_at_ms,
                    bytes_transferred, temp_part_path, updated_at_ms
             FROM transfer_events
             WHERE (updated_at_ms > ?1 OR (updated_at_ms = ?1 AND event_id > ?2))
             ORDER BY updated_at_ms ASC, event_id ASC
             LIMIT ?3",
        )?;
        let ev_rows = ev_stmt.query_map(
            params![
                req.since_events_updated_at_ms,
                req.after_event_id,
                fetch_limit
            ],
            read_transfer_event_row,
        )?;
        let mut events = Vec::new();
        let mut ev_count = 0usize;
        for row in ev_rows {
            let ev = row?;
            if ev_count < limit as usize {
                if !sessions_map.contains_key(&ev.session_id)
                    && let Some(parent) = conn
                        .query_row(
                            "SELECT session_id, started_at_ms, ended_at_ms, last_peer_left_at_ms,
                                    origin_peer_id, participants_json, updated_at_ms
                             FROM mesh_sessions WHERE session_id = ?1",
                            params![ev.session_id],
                            read_mesh_session_row,
                        )
                        .optional()?
                {
                    sessions_map.insert(parent.session_id.clone(), parent);
                }
                events.push(proto::TransferEventRecord {
                    event_id: ev.event_id,
                    session_id: ev.session_id,
                    file_name: ev.file_name,
                    mime_type: ev.mime_type,
                    size_bytes: u64::try_from(ev.size_bytes).unwrap_or(0),
                    source_peer_id: ev.source_peer_id.as_bytes().to_vec(),
                    dest_peer_id: ev.dest_peer_id.as_bytes().to_vec(),
                    initiated_by_peer_id: ev.initiated_by_peer_id.as_bytes().to_vec(),
                    direction: ev.direction as i32,
                    status: ev.status as i32,
                    started_at_ms: ev.started_at_ms,
                    ended_at_ms: ev.ended_at_ms.unwrap_or(0),
                    updated_at_ms: ev.updated_at_ms,
                });
            }
            ev_count += 1;
        }
        let has_more_events = ev_count > limit as usize;

        let sessions = sessions_map
            .into_values()
            .map(|s| proto::MeshSessionRecord {
                session_id: s.session_id,
                started_at_ms: s.started_at_ms,
                ended_at_ms: s.ended_at_ms.unwrap_or(0),
                origin_peer_id: s.origin_peer_id.as_bytes().to_vec(),
                participant_peer_ids: s
                    .participants
                    .into_iter()
                    .map(|p| p.as_bytes().to_vec())
                    .collect(),
                updated_at_ms: s.updated_at_ms,
            })
            .collect();

        Ok(proto::HistoryDeltaBatch {
            sessions,
            events,
            tombstones,
            has_more: has_more_tombs || has_more_sessions || has_more_events,
        })
    }
}

fn is_suppressed_by_tombstone(
    tx: &Connection,
    event_id: &str,
    event_ts_ms: i64,
) -> StoreResult<bool> {
    let suppressed: bool = tx
        .query_row(
            "SELECT 1 FROM history_tombstones
             WHERE target_event_id = ?1
                OR (clear_before_ms IS NOT NULL AND clear_before_ms >= ?2)
             LIMIT 1",
            params![event_id, event_ts_ms],
            |_| Ok(true),
        )
        .optional()?
        .unwrap_or(false);
    Ok(suppressed)
}

fn incoming_event_wins(current: &StoredTransferEvent, incoming: &StoredTransferEvent) -> bool {
    let cur_term = is_terminal_status(current.status);
    let inc_term = is_terminal_status(incoming.status);
    if inc_term != cur_term {
        return inc_term;
    }
    if incoming.updated_at_ms != current.updated_at_ms {
        return incoming.updated_at_ms > current.updated_at_ms;
    }
    let inc_key = (
        status_rank(incoming.status),
        incoming.ended_at_ms.unwrap_or(0),
        incoming.size_bytes,
        incoming.file_name.as_str(),
        incoming.mime_type.as_str(),
    );
    let cur_key = (
        status_rank(current.status),
        current.ended_at_ms.unwrap_or(0),
        current.size_bytes,
        current.file_name.as_str(),
        current.mime_type.as_str(),
    );
    inc_key > cur_key
}
