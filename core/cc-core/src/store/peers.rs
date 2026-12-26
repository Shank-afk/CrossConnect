//! Parameterized CRUD operations for paired peers, permissions, and shared roots.

use cc_net::PairedPeerRecord;
use cc_net::identity::CertHash;
use cc_protocol::identity::PeerId;
use cc_protocol::permissions::{PeerPermissions, PeerRole};
use cc_protocol::wire::proto;
use rusqlite::{Connection, OptionalExtension as _, params};

use crate::store::Store;
use crate::store::types::{
    StoreError, StoreResult, StoredPeer, StoredSharedRoot, os_from_db, os_to_db, role_from_db,
    role_to_db, storage_mode_from_db, storage_mode_to_db,
};

impl Store {
    /// Atomically persists a newly paired peer and its **local** role/default permissions.
    ///
    /// Security invariant: `record.local_role` is strictly locally chosen; remote
    /// `assigned_role` hints are never persisted.
    pub fn upsert_paired_peer(
        &self,
        record: &PairedPeerRecord,
        display_name: &str,
        os_kind: proto::OsKind,
        paired_at_ms: i64,
    ) -> StoreResult<StoredPeer> {
        let normalized_perms = record
            .local_permissions
            .clone()
            .normalized_for_role(record.local_role);
        let mut conn = self.lock()?;
        let tx = conn.transaction()?;

        // Allow clean re-pairing even if an older cert entry matched cert_sha256.
        tx.execute(
            "DELETE FROM peers WHERE peer_id = ?1 OR cert_sha256 = ?2",
            params![
                record.peer_id.as_bytes().as_slice(),
                record.cert_hash.as_bytes().as_slice()
            ],
        )?;
        tx.execute(
            "INSERT INTO peers
               (peer_id, display_name, os_kind, role, cert_der, cert_sha256, paired_at_ms, last_seen_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?7)",
            params![
                record.peer_id.as_bytes().as_slice(),
                display_name,
                os_to_db(os_kind),
                role_to_db(record.local_role),
                record.cert_der.as_slice(),
                record.cert_hash.as_bytes().as_slice(),
                paired_at_ms,
            ],
        )?;
        tx.execute(
            "INSERT INTO peer_permissions
               (peer_id, allow_kvm, allow_mirror_extend, storage_mode, allow_clipboard,
                allow_audio_gamepad, allow_sync_history, remap_cmd_ctrl, updated_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                record.peer_id.as_bytes().as_slice(),
                i64::from(normalized_perms.allow_kvm),
                i64::from(normalized_perms.allow_mirror_extend),
                storage_mode_to_db(normalized_perms.storage_mode),
                i64::from(normalized_perms.allow_clipboard),
                i64::from(normalized_perms.allow_audio_gamepad),
                i64::from(normalized_perms.allow_sync_history),
                i64::from(normalized_perms.remap_cmd_ctrl),
                paired_at_ms,
            ],
        )?;
        tx.commit()?;
        drop(conn);
        self.get_peer(record.peer_id)?
            .ok_or_else(|| StoreError::CorruptData("paired peer vanished after insert".to_owned()))
    }

    /// Loads `(PeerId, CertHash)` pairs to populate `TlsPinCache` at startup.
    pub fn load_pin_entries(&self) -> StoreResult<Vec<(PeerId, CertHash)>> {
        let conn = self.lock()?;
        let mut stmt = conn.prepare("SELECT peer_id, cert_sha256 FROM peers")?;
        let rows = stmt.query_map([], |row| {
            let pid: Vec<u8> = row.get(0)?;
            let hash: Vec<u8> = row.get(1)?;
            Ok((pid, hash))
        })?;
        let mut out = Vec::new();
        for item in rows {
            let (pid_bytes, hash_bytes) = item?;
            let peer_id = PeerId::from_slice(&pid_bytes)
                .map_err(|err| StoreError::CorruptData(err.to_string()))?;
            let cert_hash = CertHash::from_slice(&hash_bytes)
                .map_err(|err| StoreError::CorruptData(err.to_string()))?;
            out.push((peer_id, cert_hash));
        }
        Ok(out)
    }

    /// Lists all paired peers ordered by display name then `peer_id`.
    pub fn list_peers(&self) -> StoreResult<Vec<StoredPeer>> {
        let conn = self.lock()?;
        let mut stmt = conn.prepare(
            "SELECT p.peer_id, p.display_name, p.os_kind, p.role, p.cert_der, p.cert_sha256,
                    p.paired_at_ms, p.last_seen_ms,
                    pp.allow_kvm, pp.allow_mirror_extend, pp.storage_mode, pp.allow_clipboard,
                    pp.allow_audio_gamepad, pp.allow_sync_history, pp.remap_cmd_ctrl
             FROM peers p
             LEFT JOIN peer_permissions pp ON pp.peer_id = p.peer_id
             ORDER BY p.display_name COLLATE NOCASE ASC, p.peer_id ASC",
        )?;
        let raw_rows = stmt.query_map([], read_joined_peer_row)?;
        let mut peers = Vec::new();
        for row in raw_rows {
            peers.push(row?);
        }
        drop(stmt);
        let mut result = Vec::with_capacity(peers.len());
        for raw in peers {
            let roots = load_shared_roots(&conn, raw.peer_id)?;
            result.push(finalize_stored_peer(raw, roots)?);
        }
        Ok(result)
    }

    /// Fetches a single paired peer by `PeerId`.
    pub fn get_peer(&self, peer_id: PeerId) -> StoreResult<Option<StoredPeer>> {
        let conn = self.lock()?;
        let raw = conn
            .query_row(
                "SELECT p.peer_id, p.display_name, p.os_kind, p.role, p.cert_der, p.cert_sha256,
                        p.paired_at_ms, p.last_seen_ms,
                        pp.allow_kvm, pp.allow_mirror_extend, pp.storage_mode, pp.allow_clipboard,
                        pp.allow_audio_gamepad, pp.allow_sync_history, pp.remap_cmd_ctrl
                 FROM peers p
                 LEFT JOIN peer_permissions pp ON pp.peer_id = p.peer_id
                 WHERE p.peer_id = ?1",
                params![peer_id.as_bytes().as_slice()],
                read_joined_peer_row,
            )
            .optional()?;
        let Some(raw) = raw else {
            return Ok(None);
        };
        let roots = load_shared_roots(&conn, raw.peer_id)?;
        Ok(Some(finalize_stored_peer(raw, roots)?))
    }

    /// Atomically updates a peer's role and permissions (enforcing `Guest` history restriction).
    pub fn update_peer_role_and_permissions(
        &self,
        peer_id: PeerId,
        role: PeerRole,
        perms: &PeerPermissions,
        updated_at_ms: i64,
    ) -> StoreResult<StoredPeer> {
        let normalized = perms.clone().normalized_for_role(role);
        let mut conn = self.lock()?;
        let tx = conn.transaction()?;
        let changed = tx.execute(
            "UPDATE peers SET role = ?2 WHERE peer_id = ?1",
            params![peer_id.as_bytes().as_slice(), role_to_db(role)],
        )?;
        if changed == 0 {
            return Err(StoreError::InvalidInput("peer not found".to_owned()));
        }
        tx.execute(
            "INSERT INTO peer_permissions
               (peer_id, allow_kvm, allow_mirror_extend, storage_mode, allow_clipboard,
                allow_audio_gamepad, allow_sync_history, remap_cmd_ctrl, updated_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
             ON CONFLICT(peer_id) DO UPDATE SET
               allow_kvm = excluded.allow_kvm,
               allow_mirror_extend = excluded.allow_mirror_extend,
               storage_mode = excluded.storage_mode,
               allow_clipboard = excluded.allow_clipboard,
               allow_audio_gamepad = excluded.allow_audio_gamepad,
               allow_sync_history = excluded.allow_sync_history,
               remap_cmd_ctrl = excluded.remap_cmd_ctrl,
               updated_at_ms = excluded.updated_at_ms",
            params![
                peer_id.as_bytes().as_slice(),
                i64::from(normalized.allow_kvm),
                i64::from(normalized.allow_mirror_extend),
                storage_mode_to_db(normalized.storage_mode),
                i64::from(normalized.allow_clipboard),
                i64::from(normalized.allow_audio_gamepad),
                i64::from(normalized.allow_sync_history),
                i64::from(normalized.remap_cmd_ctrl),
                updated_at_ms,
            ],
        )?;
        tx.commit()?;
        drop(conn);
        self.get_peer(peer_id)?
            .ok_or_else(|| StoreError::CorruptData("peer vanished after update".to_owned()))
    }

    /// Replaces the scoped shared-folder roots for a peer.
    pub fn set_peer_shared_roots(
        &self,
        peer_id: PeerId,
        roots: &[StoredSharedRoot],
    ) -> StoreResult<StoredPeer> {
        let mut seen_ids = std::collections::BTreeSet::new();
        for root in roots {
            if root.root_id.is_empty()
                || root.root_id.contains('\0')
                || root.label.is_empty()
                || root.label.contains('\0')
                || root.abs_path.is_empty()
                || root.abs_path.contains('\0')
            {
                return Err(StoreError::InvalidInput(
                    "shared root fields must be valid and non-empty".to_owned(),
                ));
            }
            if !seen_ids.insert(root.root_id.as_str()) {
                return Err(StoreError::InvalidInput(format!(
                    "duplicate shared root id '{}'",
                    root.root_id
                )));
            }
            if root.mode_override == Some(cc_protocol::permissions::StorageMode::Off) {
                return Err(StoreError::InvalidInput(
                    "shared root mode_override must be read_only, read_write, or unset".to_owned(),
                ));
            }
        }
        let mut conn = self.lock()?;
        let tx = conn.transaction()?;
        tx.execute(
            "DELETE FROM peer_shared_roots WHERE peer_id = ?1",
            params![peer_id.as_bytes().as_slice()],
        )?;
        for root in roots {
            let mode_str = root.mode_override.map(storage_mode_to_db);
            tx.execute(
                "INSERT INTO peer_shared_roots (root_id, peer_id, label, abs_path, mode_override)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![
                    root.root_id,
                    peer_id.as_bytes().as_slice(),
                    root.label,
                    root.abs_path,
                    mode_str,
                ],
            )?;
        }
        tx.commit()?;
        drop(conn);
        self.get_peer(peer_id)?
            .ok_or_else(|| StoreError::InvalidInput("peer not found".to_owned()))
    }

    /// Updates `last_seen_ms` for an authenticated peer.
    pub fn touch_peer_last_seen(&self, peer_id: PeerId, seen_at_ms: i64) -> StoreResult<()> {
        let conn = self.lock()?;
        conn.execute(
            "UPDATE peers SET last_seen_ms = ?2 WHERE peer_id = ?1",
            params![peer_id.as_bytes().as_slice(), seen_at_ms],
        )?;
        Ok(())
    }

    /// Hard-deletes a paired peer row (cascading permissions & shared roots while
    /// keeping `transfer_events` metadata intact and permitting clean re-pairing).
    pub fn delete_peer(&self, peer_id: PeerId) -> StoreResult<bool> {
        let conn = self.lock()?;
        let deleted = conn.execute(
            "DELETE FROM peers WHERE peer_id = ?1",
            params![peer_id.as_bytes().as_slice()],
        )?;
        Ok(deleted > 0)
    }
}

struct RawPeerRow {
    peer_id: PeerId,
    display_name: String,
    os_kind: String,
    role: String,
    cert_der: Vec<u8>,
    cert_sha256: Vec<u8>,
    paired_at_ms: i64,
    last_seen_ms: Option<i64>,
    allow_kvm: Option<i64>,
    allow_mirror_extend: Option<i64>,
    storage_mode: Option<String>,
    allow_clipboard: Option<i64>,
    allow_audio_gamepad: Option<i64>,
    allow_sync_history: Option<i64>,
    remap_cmd_ctrl: Option<i64>,
}

fn read_joined_peer_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<RawPeerRow> {
    let pid_bytes: Vec<u8> = row.get(0)?;
    let peer_id = PeerId::from_slice(&pid_bytes).map_err(|_| {
        rusqlite::Error::InvalidColumnType(0, "peer_id".to_owned(), rusqlite::types::Type::Blob)
    })?;
    Ok(RawPeerRow {
        peer_id,
        display_name: row.get(1)?,
        os_kind: row.get(2)?,
        role: row.get(3)?,
        cert_der: row.get(4)?,
        cert_sha256: row.get(5)?,
        paired_at_ms: row.get(6)?,
        last_seen_ms: row.get(7)?,
        allow_kvm: row.get(8)?,
        allow_mirror_extend: row.get(9)?,
        storage_mode: row.get(10)?,
        allow_clipboard: row.get(11)?,
        allow_audio_gamepad: row.get(12)?,
        allow_sync_history: row.get(13)?,
        remap_cmd_ctrl: row.get(14)?,
    })
}

fn load_shared_roots(conn: &Connection, peer_id: PeerId) -> StoreResult<Vec<StoredSharedRoot>> {
    let mut stmt = conn.prepare(
        "SELECT root_id, label, abs_path, mode_override
         FROM peer_shared_roots
         WHERE peer_id = ?1
         ORDER BY label COLLATE NOCASE ASC, root_id ASC",
    )?;
    let rows = stmt.query_map(params![peer_id.as_bytes().as_slice()], |row| {
        let mode_raw: Option<String> = row.get(3)?;
        Ok((row.get(0)?, row.get(1)?, row.get(2)?, mode_raw))
    })?;
    let mut out = Vec::new();
    for row in rows {
        let (root_id, label, abs_path, mode_raw) = row?;
        let mode_override = match mode_raw {
            Some(m) => Some(storage_mode_from_db(&m)?),
            None => None,
        };
        out.push(StoredSharedRoot {
            root_id,
            label,
            abs_path,
            mode_override,
        });
    }
    Ok(out)
}

fn finalize_stored_peer(
    raw: RawPeerRow,
    shared_roots: Vec<StoredSharedRoot>,
) -> StoreResult<StoredPeer> {
    let os_kind = os_from_db(&raw.os_kind)?;
    let role = role_from_db(&raw.role)?;
    let cert_hash = CertHash::from_slice(&raw.cert_sha256)
        .map_err(|err| StoreError::CorruptData(err.to_string()))?;
    let storage_mode = match raw.storage_mode.as_deref() {
        Some(m) => storage_mode_from_db(m)?,
        None => cc_protocol::permissions::StorageMode::Off,
    };
    let rules = shared_roots.iter().map(StoredSharedRoot::to_rule).collect();
    let permissions = PeerPermissions {
        allow_kvm: raw.allow_kvm.unwrap_or(0) == 1,
        allow_mirror_extend: raw.allow_mirror_extend.unwrap_or(0) == 1,
        storage_mode,
        allow_clipboard: raw.allow_clipboard.unwrap_or(0) == 1,
        allow_audio_gamepad: raw.allow_audio_gamepad.unwrap_or(0) == 1,
        allow_sync_history: raw.allow_sync_history.unwrap_or(0) == 1,
        remap_cmd_ctrl: raw.remap_cmd_ctrl.unwrap_or(0) == 1,
        shared_roots: rules,
    }
    .normalized_for_role(role);
    Ok(StoredPeer {
        peer_id: raw.peer_id,
        display_name: raw.display_name,
        os_kind,
        role,
        cert_der: raw.cert_der,
        cert_hash,
        paired_at_ms: raw.paired_at_ms,
        last_seen_ms: raw.last_seen_ms,
        permissions,
        shared_roots,
    })
}
