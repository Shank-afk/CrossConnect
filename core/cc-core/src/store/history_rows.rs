//! Internal SQLite row decoders and session merge helper for Mesh Session history.

use std::collections::BTreeSet;

use cc_protocol::identity::PeerId;
use rusqlite::{OptionalExtension as _, Transaction, params};

use crate::store::types::{
    StoreResult, StoredMeshSession, StoredTransferEvent, decode_participants_json,
    direction_from_db, encode_participants_json, status_from_db,
};

pub(super) fn upsert_session_tx(
    tx: &Transaction<'_>,
    incoming: &StoredMeshSession,
) -> StoreResult<()> {
    let existing = tx
        .query_row(
            "SELECT session_id, started_at_ms, ended_at_ms, last_peer_left_at_ms,
                    origin_peer_id, participants_json, updated_at_ms
             FROM mesh_sessions WHERE session_id = ?1",
            params![incoming.session_id],
            read_mesh_session_row,
        )
        .optional()?;
    let (started_at_ms, ended_at_ms, last_left, participants, updated_at_ms) = match existing {
        None => (
            incoming.started_at_ms,
            incoming.ended_at_ms,
            incoming.last_peer_left_at_ms,
            incoming.participants.clone(),
            incoming.updated_at_ms,
        ),
        Some(cur) => {
            let mut merged: BTreeSet<PeerId> = cur.participants.into_iter().collect();
            merged.extend(incoming.participants.iter().copied());
            let ended = match (cur.ended_at_ms, incoming.ended_at_ms) {
                (Some(c), None) if cur.updated_at_ms >= incoming.updated_at_ms => Some(c),
                (None, Some(i)) if incoming.updated_at_ms >= cur.updated_at_ms => Some(i),
                (Some(c), Some(i)) => Some(if incoming.updated_at_ms >= cur.updated_at_ms {
                    i
                } else {
                    c
                }),
                (Some(c), None) => Some(c),
                (None, Some(i)) => Some(i),
                (None, None) => None,
            };
            let left = if ended.is_some() {
                None
            } else if incoming.updated_at_ms >= cur.updated_at_ms {
                incoming.last_peer_left_at_ms
            } else {
                cur.last_peer_left_at_ms
            };
            (
                cur.started_at_ms.min(incoming.started_at_ms),
                ended,
                left,
                merged.into_iter().collect(),
                cur.updated_at_ms.max(incoming.updated_at_ms),
            )
        }
    };
    let json = encode_participants_json(&participants);
    tx.execute(
        "INSERT INTO mesh_sessions
           (session_id, started_at_ms, ended_at_ms, last_peer_left_at_ms,
            origin_peer_id, participants_json, updated_at_ms)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
         ON CONFLICT(session_id) DO UPDATE SET
           started_at_ms = excluded.started_at_ms,
           ended_at_ms = excluded.ended_at_ms,
           last_peer_left_at_ms = excluded.last_peer_left_at_ms,
           participants_json = excluded.participants_json,
           updated_at_ms = excluded.updated_at_ms",
        params![
            incoming.session_id,
            started_at_ms,
            ended_at_ms,
            last_left,
            incoming.origin_peer_id.as_bytes().as_slice(),
            json,
            updated_at_ms,
        ],
    )?;
    Ok(())
}

pub(super) fn read_mesh_session_row(
    row: &rusqlite::Row<'_>,
) -> rusqlite::Result<StoredMeshSession> {
    let origin_bytes: Vec<u8> = row.get(4)?;
    let origin_peer_id = PeerId::from_slice(&origin_bytes).map_err(|_| {
        rusqlite::Error::InvalidColumnType(
            4,
            "origin_peer_id".to_owned(),
            rusqlite::types::Type::Blob,
        )
    })?;
    let json: String = row.get(5)?;
    let participants = decode_participants_json(&json).map_err(|_| {
        rusqlite::Error::InvalidColumnType(
            5,
            "participants_json".to_owned(),
            rusqlite::types::Type::Text,
        )
    })?;
    Ok(StoredMeshSession {
        session_id: row.get(0)?,
        started_at_ms: row.get(1)?,
        ended_at_ms: row.get(2)?,
        last_peer_left_at_ms: row.get(3)?,
        origin_peer_id,
        participants,
        updated_at_ms: row.get(6)?,
    })
}

pub(super) fn read_transfer_event_row(
    row: &rusqlite::Row<'_>,
) -> rusqlite::Result<StoredTransferEvent> {
    let src_b: Vec<u8> = row.get(5)?;
    let dst_b: Vec<u8> = row.get(6)?;
    let init_b: Vec<u8> = row.get(7)?;
    let dir_s: String = row.get(8)?;
    let status_s: String = row.get(9)?;
    Ok(StoredTransferEvent {
        event_id: row.get(0)?,
        session_id: row.get(1)?,
        file_name: row.get(2)?,
        mime_type: row.get(3)?,
        size_bytes: row.get(4)?,
        source_peer_id: PeerId::from_slice(&src_b).map_err(|_| {
            rusqlite::Error::InvalidColumnType(
                5,
                "source_peer_id".to_owned(),
                rusqlite::types::Type::Blob,
            )
        })?,
        dest_peer_id: PeerId::from_slice(&dst_b).map_err(|_| {
            rusqlite::Error::InvalidColumnType(
                6,
                "dest_peer_id".to_owned(),
                rusqlite::types::Type::Blob,
            )
        })?,
        initiated_by_peer_id: PeerId::from_slice(&init_b).map_err(|_| {
            rusqlite::Error::InvalidColumnType(
                7,
                "initiated_by_peer_id".to_owned(),
                rusqlite::types::Type::Blob,
            )
        })?,
        direction: direction_from_db(&dir_s).map_err(|_| {
            rusqlite::Error::InvalidColumnType(
                8,
                "direction".to_owned(),
                rusqlite::types::Type::Text,
            )
        })?,
        status: status_from_db(&status_s).map_err(|_| {
            rusqlite::Error::InvalidColumnType(9, "status".to_owned(), rusqlite::types::Type::Text)
        })?,
        started_at_ms: row.get(10)?,
        ended_at_ms: row.get(11)?,
        bytes_transferred: row.get(12)?,
        temp_part_path: row.get(13)?,
        updated_at_ms: row.get(14)?,
    })
}
