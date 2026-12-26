//! Comprehensive SQLite schema, trigger, pruning, sync, SQLi, and revoke tests.

use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use cc_net::PairedPeerRecord;
use cc_net::identity::{CertHash, DeviceIdentity};
use cc_protocol::identity::PeerId;
use cc_protocol::permissions::{PeerPermissions, PeerRole, StorageMode};
use cc_protocol::state::{HISTORY_RETENTION_MS, TOMBSTONE_RETENTION_MS};
use cc_protocol::wire::proto;
use rusqlite::params;

use super::{HistoryFilter, Store, StoredMeshSession, StoredSharedRoot, StoredTransferEvent};

struct TempDb {
    dir: PathBuf,
    path: PathBuf,
}

impl TempDb {
    fn new(label: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let dir =
            std::env::temp_dir().join(format!("cc_store_{label}_{}_{nanos}", std::process::id()));
        let path = dir.join("crossconnect.sqlite");
        Self { dir, path }
    }
}

impl Drop for TempDb {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn paired_record(role: PeerRole) -> PairedPeerRecord {
    let id = DeviceIdentity::generate().unwrap_or_else(|e| panic!("id gen failed: {e}"));
    PairedPeerRecord {
        peer_id: id.peer_id(),
        cert_der: id.cert_der().to_vec(),
        cert_hash: id.cert_hash(),
        remote_device_info: proto::DeviceInfo::default(),
        local_role: role,
        local_permissions: PeerPermissions::default_for_local_role(role),
        remote_assigned_role_hint: Some(PeerRole::Own),
    }
}

fn sample_session(id: &str, started: i64, ended: Option<i64>, origin: PeerId) -> StoredMeshSession {
    StoredMeshSession {
        session_id: id.to_owned(),
        started_at_ms: started,
        ended_at_ms: ended,
        last_peer_left_at_ms: None,
        origin_peer_id: origin,
        participants: vec![origin],
        updated_at_ms: ended.unwrap_or(started),
    }
}

fn sample_event(
    event_id: &str,
    session_id: &str,
    file_name: &str,
    started: i64,
    ended: Option<i64>,
    status: proto::TransferStatus,
    peer: PeerId,
) -> StoredTransferEvent {
    StoredTransferEvent {
        event_id: event_id.to_owned(),
        session_id: session_id.to_owned(),
        file_name: file_name.to_owned(),
        mime_type: "application/octet-stream".to_owned(),
        size_bytes: 1024,
        source_peer_id: peer,
        dest_peer_id: peer,
        initiated_by_peer_id: peer,
        direction: proto::TransferDirection::Upload,
        status,
        started_at_ms: started,
        ended_at_ms: ended,
        bytes_transferred: if status == proto::TransferStatus::Completed {
            1024
        } else {
            128
        },
        temp_part_path: None,
        updated_at_ms: ended.unwrap_or(started),
    }
}

#[test]
fn disk_db_enables_wal_and_foreign_keys() {
    let tmp = TempDb::new("wal");
    let store = Store::open(&tmp.path).unwrap_or_else(|e| panic!("open failed: {e}"));
    assert!(tmp.path.exists());
    let mode = store.journal_mode().unwrap_or_default();
    assert!(mode.eq_ignore_ascii_case("wal"), "expected wal, got {mode}");
    assert!(store.foreign_keys_enabled().unwrap_or(false));
}

#[test]
fn guest_history_triggers_block_insert_update_and_clear_on_demote() {
    let store = Store::open_in_memory().unwrap_or_else(|e| panic!("open failed: {e}"));
    let guest = paired_record(PeerRole::Guest);
    let own = paired_record(PeerRole::Own);
    store
        .upsert_paired_peer(&guest, "Guest Mac", proto::OsKind::Macos, 100)
        .unwrap_or_else(|e| panic!("insert guest failed: {e}"));
    store
        .upsert_paired_peer(&own, "Own Phone", proto::OsKind::Android, 100)
        .unwrap_or_else(|e| panic!("insert own failed: {e}"));

    // Trigger 1: direct raw SQL UPDATE on guest allow_sync_history = 1 must abort.
    let upd_res = store.with_conn_for_test(|conn| {
        conn.execute(
            "UPDATE peer_permissions SET allow_sync_history = 1 WHERE peer_id = ?1",
            params![guest.peer_id.as_bytes().as_slice()],
        )?;
        Ok(())
    });
    assert!(
        upd_res.is_err(),
        "guest UPDATE allow_sync_history=1 must fail"
    );

    // Trigger 2: direct raw SQL INSERT on guest allow_sync_history = 1 must abort.
    let ins_res = store.with_conn_for_test(|conn| {
        conn.execute("DELETE FROM peer_permissions WHERE peer_id = ?1", params![guest.peer_id.as_bytes().as_slice()])?;
        conn.execute(
            "INSERT INTO peer_permissions (peer_id, allow_sync_history, updated_at_ms) VALUES (?1, 1, 200)",
            params![guest.peer_id.as_bytes().as_slice()],
        )?;
        Ok(())
    });
    assert!(
        ins_res.is_err(),
        "guest INSERT allow_sync_history=1 must fail"
    );

    // Trigger 3: demoting 'own' -> 'guest' clears allow_sync_history to 0 automatically.
    let demote_res = store.with_conn_for_test(|conn| {
        conn.execute(
            "UPDATE peers SET role = 'guest' WHERE peer_id = ?1",
            params![own.peer_id.as_bytes().as_slice()],
        )?;
        let flag: i64 = conn.query_row(
            "SELECT allow_sync_history FROM peer_permissions WHERE peer_id = ?1",
            params![own.peer_id.as_bytes().as_slice()],
            |r| r.get(0),
        )?;
        Ok(flag)
    });
    assert_eq!(demote_res.ok(), Some(0));
}

#[test]
fn bytes_transferred_check_constraint_enforced() {
    let store = Store::open_in_memory().unwrap_or_else(|e| panic!("open failed: {e}"));
    let peer = PeerId::from_bytes([1u8; 32]);
    store
        .upsert_mesh_session(&sample_session("s1", 100, None, peer))
        .unwrap_or_else(|e| panic!("session failed: {e}"));

    let bad = store.with_conn_for_test(|conn| {
        conn.execute(
            "INSERT INTO transfer_events
               (event_id, session_id, file_name, mime_type, size_bytes,
                source_peer_id, dest_peer_id, initiated_by_peer_id,
                direction, status, started_at_ms, bytes_transferred, updated_at_ms)
             VALUES ('e1','s1','a.bin','app/oct',100,?1,?1,?1,'upload','in_progress',100,101,100)",
            params![peer.as_bytes().as_slice()],
        )?;
        Ok(())
    });
    assert!(
        bad.is_err(),
        "bytes_transferred > size_bytes must violate CHECK"
    );

    let mut ev = sample_event(
        "e2",
        "s1",
        "a.bin",
        100,
        None,
        proto::TransferStatus::InProgress,
        peer,
    );
    ev.bytes_transferred = 1025;
    assert!(store.upsert_transfer_event(&ev).is_err());
}

#[test]
fn twenty_one_day_boundary_pruning_keeps_exact_age_and_active_transfers() {
    let store = Store::open_in_memory().unwrap_or_else(|e| panic!("open failed: {e}"));
    let peer = PeerId::from_bytes([2u8; 32]);
    let now: i64 = 10_000_000_000;
    let retention = i64::try_from(HISTORY_RETENTION_MS).unwrap_or(1_814_400_000);
    let tomb_retention = i64::try_from(TOMBSTONE_RETENTION_MS).unwrap_or(2_592_000_000);
    let exact_cutoff = now - retention;
    let expired_ts = exact_cutoff - 1;

    store
        .upsert_mesh_session(&sample_session("s_old", expired_ts, Some(expired_ts), peer))
        .ok();
    store
        .upsert_mesh_session(&sample_session(
            "s_exact",
            exact_cutoff,
            Some(exact_cutoff),
            peer,
        ))
        .ok();
    store
        .upsert_mesh_session(&sample_session("s_open", expired_ts, None, peer))
        .ok();

    store
        .upsert_transfer_event(&sample_event(
            "ev_old",
            "s_old",
            "old.txt",
            expired_ts,
            Some(expired_ts),
            proto::TransferStatus::Completed,
            peer,
        ))
        .ok();
    store
        .upsert_transfer_event(&sample_event(
            "ev_exact",
            "s_exact",
            "exact.txt",
            exact_cutoff,
            Some(exact_cutoff),
            proto::TransferStatus::Completed,
            peer,
        ))
        .ok();
    store
        .upsert_transfer_event(&sample_event(
            "ev_active",
            "s_open",
            "active.txt",
            expired_ts,
            None,
            proto::TransferStatus::InProgress,
            peer,
        ))
        .ok();

    // Tombstones at exact 30d vs 30d+1ms.
    store
        .with_conn_for_test(|c| {
            c.execute(
            "INSERT INTO history_tombstones (tombstone_id, clear_before_ms, scope, created_at_ms)
             VALUES ('t_old', 1, 'all_own_devices', ?1), ('t_exact', 1, 'all_own_devices', ?2)",
            params![now - tomb_retention - 1, now - tomb_retention],
        )?;
            Ok(())
        })
        .ok();

    let report = store
        .prune_expired(now)
        .unwrap_or_else(|e| panic!("prune failed: {e}"));
    assert_eq!(report.pruned_events, 1);
    assert_eq!(report.pruned_sessions, 1);
    assert_eq!(report.pruned_tombstones, 1);

    let remaining = store
        .search_transfer_events(&HistoryFilter::default())
        .unwrap_or_default();
    let ids: Vec<&str> = remaining.iter().map(|e| e.event_id.as_str()).collect();
    assert!(ids.contains(&"ev_exact"));
    assert!(ids.contains(&"ev_active"));
    assert!(!ids.contains(&"ev_old"));
}

#[test]
fn this_device_tombstone_never_syncs_and_blocks_resurrection() {
    let store = Store::open_in_memory().unwrap_or_else(|e| panic!("open failed: {e}"));
    let peer = PeerId::from_bytes([3u8; 32]);
    store
        .upsert_mesh_session(&sample_session("s1", 1000, Some(2000), peer))
        .ok();
    store
        .upsert_transfer_event(&sample_event(
            "e1",
            "s1",
            "secret.pdf",
            1000,
            Some(1500),
            proto::TransferStatus::Completed,
            peer,
        ))
        .ok();

    let cleared = store
        .clear_history(proto::ClearScope::ThisDevice, 2000, "tomb-local-1", 2100)
        .unwrap_or_else(|e| panic!("clear failed: {e}"));
    assert!(!cleared.should_broadcast);
    assert_eq!(cleared.deleted_events, 1);

    // Outbound delta must NEVER expose `this_device` tombstone.
    let delta = store
        .build_history_delta_batch(&proto::HistoryDeltaRequest::default())
        .unwrap_or_else(|e| panic!("delta failed: {e}"));
    assert!(delta.tombstones.is_empty());

    // Re-receiving event e1 from another own device must NOT resurrect it.
    let incoming = proto::HistoryDeltaBatch {
        sessions: vec![proto::MeshSessionRecord {
            session_id: "s1".to_owned(),
            started_at_ms: 1000,
            ended_at_ms: 2000,
            origin_peer_id: peer.as_bytes().to_vec(),
            participant_peer_ids: vec![peer.as_bytes().to_vec()],
            updated_at_ms: 3000,
        }],
        events: vec![proto::TransferEventRecord {
            event_id: "e1".to_owned(),
            session_id: "s1".to_owned(),
            file_name: "secret.pdf".to_owned(),
            mime_type: "application/pdf".to_owned(),
            size_bytes: 1024,
            source_peer_id: peer.as_bytes().to_vec(),
            dest_peer_id: peer.as_bytes().to_vec(),
            initiated_by_peer_id: peer.as_bytes().to_vec(),
            direction: proto::TransferDirection::Upload as i32,
            status: proto::TransferStatus::Completed as i32,
            started_at_ms: 1000,
            ended_at_ms: 1500,
            updated_at_ms: 9999,
        }],
        tombstones: Vec::new(),
        has_more: false,
    };
    let applied = store
        .apply_history_delta_batch(&incoming)
        .unwrap_or_else(|e| panic!("apply failed: {e}"));
    assert_eq!(applied.suppressed_events, 1);
    assert!(
        store
            .search_transfer_events(&HistoryFilter::default())
            .unwrap_or_default()
            .is_empty()
    );
}

#[test]
fn out_of_order_sync_fk_safety_and_commutative_conflict_resolution() {
    let store_a = Store::open_in_memory().unwrap_or_else(|e| panic!("a failed: {e}"));
    let store_b = Store::open_in_memory().unwrap_or_else(|e| panic!("b failed: {e}"));
    let p1 = PeerId::from_bytes([4u8; 32]);
    let p2 = PeerId::from_bytes([5u8; 32]);

    store_a
        .upsert_mesh_session(&sample_session("s1", 100, None, p1))
        .ok();
    store_a
        .upsert_transfer_event(&sample_event(
            "e1",
            "s1",
            "notes.md",
            100,
            None,
            proto::TransferStatus::InProgress,
            p1,
        ))
        .ok();

    // Advance cursor past session update timestamp so session would be skipped unless auto-included.
    let delta = store_a
        .build_history_delta_batch(&proto::HistoryDeltaRequest {
            since_sessions_updated_at_ms: 9999,
            since_events_updated_at_ms: 0,
            ..proto::HistoryDeltaRequest::default()
        })
        .unwrap_or_else(|e| panic!("delta failed: {e}"));
    assert_eq!(
        delta.sessions.len(),
        1,
        "parent session must be auto-included"
    );
    assert_eq!(delta.events.len(), 1);

    // Apply cleanly into empty store_b (FK satisfied via strict tombstones -> sessions -> events).
    let applied = store_b
        .apply_history_delta_batch(&delta)
        .unwrap_or_else(|e| panic!("apply failed: {e}"));
    assert_eq!(applied.upserted_events, 1);

    // Missing parent session must roll back entire batch atomically.
    let bad_batch = proto::HistoryDeltaBatch {
        sessions: Vec::new(),
        events: vec![proto::TransferEventRecord {
            event_id: "e_orphan".to_owned(),
            session_id: "s_missing".to_owned(),
            file_name: "x.bin".to_owned(),
            mime_type: "app/oct".to_owned(),
            size_bytes: 10,
            source_peer_id: p1.as_bytes().to_vec(),
            dest_peer_id: p2.as_bytes().to_vec(),
            initiated_by_peer_id: p1.as_bytes().to_vec(),
            direction: proto::TransferDirection::Download as i32,
            status: proto::TransferStatus::Completed as i32,
            started_at_ms: 100,
            ended_at_ms: 200,
            updated_at_ms: 200,
        }],
        tombstones: Vec::new(),
        has_more: false,
    };
    assert!(store_b.apply_history_delta_batch(&bad_batch).is_err());

    // Terminal beats non-terminal even with older updated_at_ms.
    let completed = proto::HistoryDeltaBatch {
        sessions: delta.sessions.clone(),
        events: vec![proto::TransferEventRecord {
            event_id: "e1".to_owned(),
            session_id: "s1".to_owned(),
            file_name: "notes.md".to_owned(),
            mime_type: "application/octet-stream".to_owned(),
            size_bytes: 1024,
            source_peer_id: p1.as_bytes().to_vec(),
            dest_peer_id: p1.as_bytes().to_vec(),
            initiated_by_peer_id: p1.as_bytes().to_vec(),
            direction: proto::TransferDirection::Upload as i32,
            status: proto::TransferStatus::Completed as i32,
            started_at_ms: 100,
            ended_at_ms: 150,
            updated_at_ms: 150,
        }],
        tombstones: Vec::new(),
        has_more: false,
    };
    let newer_non_term = proto::HistoryDeltaBatch {
        sessions: delta.sessions,
        events: vec![proto::TransferEventRecord {
            event_id: "e1".to_owned(),
            session_id: "s1".to_owned(),
            file_name: "notes.md".to_owned(),
            mime_type: "application/octet-stream".to_owned(),
            size_bytes: 1024,
            source_peer_id: p1.as_bytes().to_vec(),
            dest_peer_id: p1.as_bytes().to_vec(),
            initiated_by_peer_id: p1.as_bytes().to_vec(),
            direction: proto::TransferDirection::Upload as i32,
            status: proto::TransferStatus::Paused as i32,
            started_at_ms: 100,
            ended_at_ms: 0,
            updated_at_ms: 5000,
        }],
        tombstones: Vec::new(),
        has_more: false,
    };
    store_b.apply_history_delta_batch(&completed).ok();
    store_b.apply_history_delta_batch(&newer_non_term).ok();
    let final_ev = store_b
        .search_transfer_events(&HistoryFilter::default())
        .unwrap_or_default();
    assert_eq!(final_ev[0].status, proto::TransferStatus::Completed);
}

#[test]
fn parameterized_search_blocks_sql_injection_and_escapes_wildcards() {
    let store = Store::open_in_memory().unwrap_or_else(|e| panic!("open failed: {e}"));
    let peer = PeerId::from_bytes([6u8; 32]);
    store
        .upsert_mesh_session(&sample_session("s1", 100, None, peer))
        .ok();
    store
        .upsert_transfer_event(&sample_event(
            "e1",
            "s1",
            "report_100%.pdf",
            100,
            None,
            proto::TransferStatus::Completed,
            peer,
        ))
        .ok();
    store
        .upsert_transfer_event(&sample_event(
            "e2",
            "s1",
            "other.txt",
            101,
            None,
            proto::TransferStatus::Completed,
            peer,
        ))
        .ok();

    let sqli = store
        .search_transfer_events(&HistoryFilter {
            file_name_query: Some("' OR 1=1 --".to_owned()),
            ..HistoryFilter::default()
        })
        .unwrap_or_else(|e| panic!("sqli search failed: {e}"));
    assert!(sqli.is_empty());

    let literal_pct = store
        .search_transfer_events(&HistoryFilter {
            file_name_query: Some("100%".to_owned()),
            ..HistoryFilter::default()
        })
        .unwrap_or_default();
    assert_eq!(literal_pct.len(), 1);
    assert_eq!(literal_pct[0].event_id, "e1");
}

#[test]
fn revoke_hard_delete_preserves_history_and_allows_re_pair_with_same_cert() {
    let store = Store::open_in_memory().unwrap_or_else(|e| panic!("open failed: {e}"));
    let rec = paired_record(PeerRole::Own);
    let cert_hash: CertHash = rec.cert_hash;
    store
        .upsert_paired_peer(&rec, "My Mac", proto::OsKind::Macos, 100)
        .ok();
    store
        .set_peer_shared_roots(
            rec.peer_id,
            &[StoredSharedRoot {
                root_id: "docs".to_owned(),
                label: "Docs".to_owned(),
                abs_path: "/tmp/docs".to_owned(),
                mode_override: Some(StorageMode::ReadOnly),
            }],
        )
        .ok();
    store
        .upsert_mesh_session(&sample_session("s1", 100, Some(200), rec.peer_id))
        .ok();
    store
        .upsert_transfer_event(&sample_event(
            "e1",
            "s1",
            "photo.jpg",
            100,
            Some(200),
            proto::TransferStatus::Completed,
            rec.peer_id,
        ))
        .ok();

    assert!(store.delete_peer(rec.peer_id).unwrap_or(false));
    assert!(store.get_peer(rec.peer_id).unwrap_or(None).is_none());
    // Transfer event metadata stays intact after unpair.
    assert_eq!(
        store
            .search_transfer_events(&HistoryFilter::default())
            .unwrap_or_default()
            .len(),
        1
    );
    // Clean re-pair with exact same cert_sha256 succeeds.
    let re = store
        .upsert_paired_peer(&rec, "My Mac Re-paired", proto::OsKind::Macos, 300)
        .unwrap_or_else(|e| panic!("re-pair failed: {e}"));
    assert_eq!(re.cert_hash, cert_hash);
    assert_eq!(re.display_name, "My Mac Re-paired");
}

#[test]
fn unspecified_os_kind_persists_as_unknown_not_macos() {
    let store = Store::open_in_memory().unwrap_or_else(|e| panic!("open failed: {e}"));
    let rec = paired_record(PeerRole::Guest);
    let saved = store
        .upsert_paired_peer(&rec, "Mystery Device", proto::OsKind::Unspecified, 100)
        .unwrap_or_else(|e| panic!("upsert failed: {e}"));
    assert_eq!(saved.os_kind, proto::OsKind::Unspecified);
}

#[test]
fn incoming_single_event_tombstone_prunes_empty_closed_session() {
    let store = Store::open_in_memory().unwrap_or_else(|e| panic!("open failed: {e}"));
    let peer = PeerId::from_bytes([9u8; 32]);
    store
        .upsert_mesh_session(&sample_session("s_closed", 100, Some(200), peer))
        .unwrap_or_else(|e| panic!("session failed: {e}"));
    store
        .upsert_transfer_event(&sample_event(
            "e_only",
            "s_closed",
            "file.bin",
            100,
            Some(150),
            proto::TransferStatus::Completed,
            peer,
        ))
        .unwrap_or_else(|e| panic!("event failed: {e}"));
    let incoming = proto::HistoryDeltaBatch {
        sessions: Vec::new(),
        events: Vec::new(),
        tombstones: vec![proto::TombstoneRecord {
            tombstone_id: "t_single".to_owned(),
            target_event_id: "e_only".to_owned(),
            clear_before_ms: 0,
            created_at_ms: 300,
        }],
        has_more: false,
    };
    let report = store
        .apply_history_delta_batch(&incoming)
        .unwrap_or_else(|e| panic!("apply failed: {e}"));
    assert_eq!(report.deleted_events, 1);
    assert!(
        store.list_mesh_sessions(10).unwrap_or_default().is_empty(),
        "empty closed session must be pruned after incoming single-event tombstone"
    );
}
