//! Targeted regression tests for `MILESTONE_02_AUDIT.md` remediations.

use std::fs;
use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use cc_net::PairedPeerRecord;
use cc_net::identity::DeviceIdentity;
use cc_protocol::permissions::{PeerPermissions, PeerRole};
use cc_protocol::wire::StreamKind;
use cc_protocol::wire::proto::{
    self, storage_request::Body as ReqBody, storage_response::Body as RespBody,
};

use crate::api_types::{PeerRoleDto, SharedRootDto};
use crate::history_sync_service::broadcast_history_delta_to_own_peers;
use crate::runtime::{CoreRuntime, RuntimeConfig};
use crate::store::{HistoryFilter, Store, StoredMeshSession, StoredTransferEvent, now_unix_ms};
use crate::transfer_mgr::{PendingBulkTransfer, TransferManager};

fn tmp_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let dir = std::env::temp_dir().join(format!("cc_m02_audit_{tag}_{nanos}"));
    let _ = fs::remove_dir_all(&dir);
    assert!(fs::create_dir_all(&dir).is_ok());
    dir
}

fn make_record(id: &DeviceIdentity, role: PeerRole) -> PairedPeerRecord {
    PairedPeerRecord {
        peer_id: id.peer_id(),
        cert_der: id.cert_der().to_vec(),
        cert_hash: id.cert_hash(),
        local_role: role,
        local_permissions: PeerPermissions::default_for_local_role(role),
        remote_assigned_role_hint: None,
        remote_device_info: proto::DeviceInfo::default(),
    }
}

#[test]
fn transfer_mgr_rejects_cross_peer_event_id_overwrite() {
    let mgr = TransferManager::new();
    let Ok(peer_a) = DeviceIdentity::generate() else {
        panic!("id a");
    };
    let Ok(peer_b) = DeviceIdentity::generate() else {
        panic!("id b");
    };
    let make_res = |peer| PendingBulkTransfer {
        event_id: "evt_shared_1".to_owned(),
        peer_id: peer,
        root_id: "home".to_owned(),
        remote_rel_path: None,
        resolved_name: "a.txt".to_owned(),
        part_path: PathBuf::from("/tmp/a.ccpart"),
        final_path: PathBuf::from("/tmp/a.txt"),
        resume_offset: 0,
        total_bytes: 10,
        expected_sha256: None,
        session_id: "sess".to_owned(),
        direction: proto::TransferDirection::Upload,
        initiated_by: peer,
        source_peer_id: peer,
        dest_peer_id: peer,
        mime_type: "text/plain".to_owned(),
        started_at_ms: 1,
    };
    assert!(mgr.insert_reservation(make_res(peer_a.peer_id())));
    assert!(mgr.insert_reservation(make_res(peer_a.peer_id())));
    assert!(!mgr.insert_reservation(make_res(peer_b.peer_id())));
    assert!(
        mgr.get_reservation_for_peer("evt_shared_1", peer_b.peer_id())
            .is_none()
    );
}

#[test]
fn incoming_history_sync_sanitizes_control_and_bidi_chars() {
    let Ok(store) = Store::open_in_memory() else {
        panic!("store open");
    };
    let Ok(id_a) = DeviceIdentity::generate() else {
        panic!("id a");
    };
    let Ok(id_b) = DeviceIdentity::generate() else {
        panic!("id b");
    };
    assert!(
        store
            .upsert_paired_peer(
                &make_record(&id_a, PeerRole::Own),
                "A",
                proto::OsKind::Macos,
                1
            )
            .is_ok()
    );
    let now = now_unix_ms();
    let batch = proto::HistoryDeltaBatch {
        sessions: vec![proto::MeshSessionRecord {
            session_id: "s1".to_owned(),
            started_at_ms: now - 1000,
            ended_at_ms: now,
            origin_peer_id: id_a.peer_id().as_bytes().to_vec(),
            participant_peer_ids: vec![
                id_a.peer_id().as_bytes().to_vec(),
                id_b.peer_id().as_bytes().to_vec(),
            ],
            updated_at_ms: now,
        }],
        events: vec![proto::TransferEventRecord {
            event_id: "e_bad_meta".to_owned(),
            session_id: "s1".to_owned(),
            file_name: "\u{202E}evil/../../report\n.pdf".to_owned(),
            mime_type: "text/plain\r\n\u{202E}\\bad".to_owned(),
            size_bytes: 12,
            source_peer_id: id_a.peer_id().as_bytes().to_vec(),
            dest_peer_id: id_b.peer_id().as_bytes().to_vec(),
            initiated_by_peer_id: id_a.peer_id().as_bytes().to_vec(),
            direction: proto::TransferDirection::Upload as i32,
            status: proto::TransferStatus::Completed as i32,
            started_at_ms: now - 500,
            ended_at_ms: now,
            updated_at_ms: now,
        }],
        tombstones: Vec::new(),
        has_more: false,
    };
    assert!(store.apply_history_delta_batch(&batch).is_ok());
    let rows = store
        .search_transfer_events(&HistoryFilter {
            limit: 10,
            ..Default::default()
        })
        .unwrap_or_default();
    assert_eq!(rows.len(), 1);
    assert!(!rows[0].file_name.contains('\u{202E}'));
    assert!(!rows[0].file_name.contains('/'));
    assert!(!rows[0].file_name.contains('\n'));
    assert!(!rows[0].mime_type.contains('\u{202E}'));
    assert!(!rows[0].mime_type.contains('\r'));
    assert!(!rows[0].mime_type.contains('\\'));
}

#[test]
fn loopback_audit_regressions_history_conflict_event_id_and_cursor() {
    let dir_a = tmp_dir("a");
    let dir_b = tmp_dir("b");
    let shared_b = tmp_dir("shared_b");
    assert!(fs::write(shared_b.join("alpha.txt"), b"alpha").is_ok());
    assert!(fs::write(shared_b.join("Beta.txt"), b"beta").is_ok());
    assert!(fs::write(shared_b.join("gamma.txt"), b"gamma").is_ok());
    assert!(fs::write(shared_b.join("Delta.txt"), b"delta").is_ok());
    assert!(fs::create_dir_all(shared_b.join("src_folder/.ssh")).is_ok());
    assert!(fs::write(shared_b.join("src_folder/keep.txt"), b"ok").is_ok());
    assert!(fs::write(shared_b.join("src_folder/.ssh/id_rsa"), b"secret").is_ok());

    let Ok(rt_a) = CoreRuntime::start(RuntimeConfig {
        data_dir: dir_a.to_string_lossy().into_owned(),
        default_display_name: "Mac-A".to_owned(),
        bind_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        preferred_port: Some(0),
        enable_mdns: false,
    }) else {
        panic!("rt_a");
    };
    let Ok(rt_b) = CoreRuntime::start(RuntimeConfig {
        data_dir: dir_b.to_string_lossy().into_owned(),
        default_display_name: "Android-B".to_owned(),
        bind_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        preferred_port: Some(0),
        enable_mdns: false,
    }) else {
        panic!("rt_b");
    };

    let handle = rt_a.tokio_handle().clone();
    let passed = Arc::new(AtomicBool::new(false));
    let passed_c = passed.clone();
    let rt_a_c = rt_a.clone();
    let rt_b_c = rt_b.clone();
    let shared_b_c = shared_b.clone();

    handle.block_on(async move {
        let uri = rt_b_c
            .start_qr_pairing()
            .await
            .map(|o| o.uri)
            .unwrap_or_default();
        let req_a = rt_a_c
            .join_qr_pairing(&uri)
            .await
            .map(|p| p.request_id)
            .unwrap_or_default();
        assert!(
            rt_a_c
                .confirm_pairing(&req_a, true, PeerRoleDto::Own)
                .await
                .is_ok()
        );
        let mut req_b = String::new();
        for _ in 0..40 {
            if let Ok(snap) = rt_b_c.snapshot().await
                && let Some(p) = snap.pending_pair
            {
                req_b = p.request_id;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(!req_b.is_empty());
        assert!(
            rt_b_c
                .confirm_pairing(&req_b, true, PeerRoleDto::Own)
                .await
                .is_ok()
        );
        tokio::time::sleep(Duration::from_millis(250)).await;
        assert!(
            rt_b_c
                .set_peer_shared_roots(
                    &rt_a_c.peer_id().to_hex(),
                    vec![SharedRootDto {
                        root_id: "shared".to_owned(),
                        label: "Shared".to_owned(),
                        abs_path: shared_b_c.to_string_lossy().into_owned(),
                        mode_override: None,
                    }],
                )
                .is_ok()
        );
        let b_hex = rt_b_c.peer_id().to_hex();

        // AUDIT-M02-009: mixed-case pagination must visit every entry exactly once.
        let mut seen = Vec::new();
        let mut cursor = String::new();
        for _ in 0..5 {
            let resp = rt_a_c
                .send_storage_rpc(
                    &b_hex,
                    StreamKind::StorageRpc,
                    ReqBody::ListDir(proto::ListDirRequest {
                        root_id: "shared".to_owned(),
                        relative_path: String::new(),
                        cursor: cursor.clone(),
                        page_size: 2,
                    }),
                )
                .await;
            let Ok(RespBody::Dir(d)) = resp else {
                panic!("expected dir page");
            };
            seen.extend(d.entries.into_iter().map(|e| e.name));
            if d.next_cursor.is_empty() {
                break;
            }
            cursor = d.next_cursor;
        }
        assert_eq!(seen.len(), 5);
        assert!(seen.contains(&"Beta.txt".to_owned()));
        assert!(seen.contains(&"Delta.txt".to_owned()));

        // AUDIT-M02-008: reject bad event_id values containing backslash / traversal / >128 bytes.
        for bad_id in ["bad\\id", "../escape", &"x".repeat(129)] {
            let r = rt_a_c
                .send_storage_rpc(
                    &b_hex,
                    StreamKind::StorageRpc,
                    ReqBody::UploadInit(proto::UploadInitRequest {
                        event_id: bad_id.to_owned(),
                        root_id: "shared".to_owned(),
                        relative_dir: String::new(),
                        file_name: "ok.txt".to_owned(),
                        mime_type: "text/plain".to_owned(),
                        total_bytes: 1,
                        sha256: Vec::new(),
                        conflict_policy: proto::ConflictPolicy::AutoRename as i32,
                    }),
                )
                .await;
            assert!(r.is_err());
        }

        // AUDIT-M02-005: Copy Skip preserves existing, AutoRename creates copy, recursive skips .ssh.
        assert!(
            rt_a_c
                .send_storage_rpc(
                    &b_hex,
                    StreamKind::StorageRpc,
                    ReqBody::Copy(proto::CopyRequest {
                        root_id: "shared".to_owned(),
                        src_rel: "alpha.txt".to_owned(),
                        dst_rel: "Beta.txt".to_owned(),
                        conflict: proto::ConflictPolicy::Skip as i32,
                    }),
                )
                .await
                .is_ok()
        );
        assert_eq!(
            fs::read(shared_b_c.join("Beta.txt")).ok().as_deref(),
            Some(b"beta".as_slice())
        );
        assert!(
            rt_a_c
                .send_storage_rpc(
                    &b_hex,
                    StreamKind::StorageRpc,
                    ReqBody::Copy(proto::CopyRequest {
                        root_id: "shared".to_owned(),
                        src_rel: "alpha.txt".to_owned(),
                        dst_rel: "Beta.txt".to_owned(),
                        conflict: proto::ConflictPolicy::AutoRename as i32,
                    }),
                )
                .await
                .is_ok()
        );
        assert!(shared_b_c.join("Beta (1).txt").exists());
        assert!(
            rt_a_c
                .send_storage_rpc(
                    &b_hex,
                    StreamKind::StorageRpc,
                    ReqBody::Copy(proto::CopyRequest {
                        root_id: "shared".to_owned(),
                        src_rel: "src_folder".to_owned(),
                        dst_rel: "dst_folder".to_owned(),
                        conflict: proto::ConflictPolicy::AutoRename as i32,
                    }),
                )
                .await
                .is_ok()
        );
        assert!(shared_b_c.join("dst_folder/keep.txt").exists());
        assert!(!shared_b_c.join("dst_folder/.ssh/id_rsa").exists());

        // AUDIT-M02-001: single-event tombstone sync must NOT wipe sibling history on Own peer.
        let now = now_unix_ms();
        let sess = StoredMeshSession {
            session_id: "sess_audit_01".to_owned(),
            started_at_ms: now - 1000,
            ended_at_ms: Some(now),
            last_peer_left_at_ms: None,
            origin_peer_id: rt_a_c.peer_id(),
            participants: vec![rt_a_c.peer_id(), rt_b_c.peer_id()],
            updated_at_ms: now,
        };
        assert!(rt_a_c.store().upsert_mesh_session(&sess).is_ok());
        assert!(rt_b_c.store().upsert_mesh_session(&sess).is_ok());
        for eid in ["ev_del", "ev_keep"] {
            let ev = StoredTransferEvent {
                event_id: eid.to_owned(),
                session_id: "sess_audit_01".to_owned(),
                file_name: format!("{eid}.txt"),
                mime_type: "text/plain".to_owned(),
                size_bytes: 5,
                source_peer_id: rt_a_c.peer_id(),
                dest_peer_id: rt_b_c.peer_id(),
                initiated_by_peer_id: rt_a_c.peer_id(),
                direction: proto::TransferDirection::Upload,
                status: proto::TransferStatus::Completed,
                started_at_ms: now - 500,
                ended_at_ms: Some(now),
                bytes_transferred: 5,
                temp_part_path: None,
                updated_at_ms: now,
            };
            assert!(rt_a_c.store().upsert_transfer_event(&ev).is_ok());
            assert!(rt_b_c.store().upsert_transfer_event(&ev).is_ok());
        }
        let del_res = rt_a_c.store().delete_event(
            "ev_del",
            proto::ClearScope::AllOwnDevices,
            "tomb_audit_01",
            now + 10,
        );
        assert!(matches!(del_res, Ok(ref r) if r.should_broadcast));
        broadcast_history_delta_to_own_peers(rt_a_c.clone());
        tokio::time::sleep(Duration::from_millis(300)).await;
        let b_events = rt_b_c
            .store()
            .search_transfer_events(&HistoryFilter {
                limit: 20,
                ..Default::default()
            })
            .unwrap_or_default();
        let ids: Vec<&str> = b_events.iter().map(|e| e.event_id.as_str()).collect();
        assert!(ids.contains(&"ev_keep"), "sibling event was wiped: {ids:?}");
        assert!(!ids.contains(&"ev_del"), "deleted event survived: {ids:?}");

        passed_c.store(true, Ordering::Release);
    });

    assert!(passed.load(Ordering::Acquire));
    rt_a.shutdown();
    rt_b.shutdown();
    let _ = fs::remove_dir_all(&dir_a);
    let _ = fs::remove_dir_all(&dir_b);
    let _ = fs::remove_dir_all(&shared_b);
}

#[test]
fn multi_chunk_screenshot_frame_fits_wire_limit() {
    use cc_protocol::wire::{ClipboardChunkValidator, MAX_CLIPBOARD_FRAME_BYTES};
    let chunk_size = crate::clipboard_service::CLIP_CHUNK_DATA_BYTES;
    const {
        assert!(
            crate::clipboard_service::CLIP_CHUNK_DATA_BYTES + 1024 <= MAX_CLIPBOARD_FRAME_BYTES
        );
    }
    let payload = vec![0xABu8; 406 * 1024];
    let Ok(mut validator) = ClipboardChunkValidator::new(payload.len() as u64) else {
        panic!("validator init failed");
    };
    let mut offset = 0usize;
    let mut chunks = 0usize;
    while offset < payload.len() {
        let end = (offset + chunk_size).min(payload.len());
        let chunk = proto::ClipboardChunk {
            offset: offset as u64,
            data: payload[offset..end].to_vec(),
            eof: end == payload.len(),
        };
        assert!(validator.push(&chunk).is_ok());
        offset = end;
        chunks += 1;
    }
    assert!(validator.is_complete());
    assert!(chunks >= 4);
}

#[test]
fn kvm_router_caches_remap_flag_and_resets_on_panic() {
    let router = crate::kvm_router::KvmRouter::new();
    assert!(!router.controlling_remap_cmd_ctrl());
    router.set_controlling_remap_cmd_ctrl(true);
    assert!(router.controlling_remap_cmd_ctrl());
    router.set_controlling_remap_cmd_ctrl(false);
    assert!(!router.controlling_remap_cmd_ctrl());
    router.set_controlling_remap_cmd_ctrl(true);
    router.trigger_local_panic("test");
    assert!(!router.controlling_remap_cmd_ctrl());
}

#[test]
fn upload_init_rejects_cross_peer_event_id_after_restart() {
    let dir = tmp_dir("post_restart_upload_conflict");
    let shared = tmp_dir("post_restart_upload_shared");
    let Ok(rt) = CoreRuntime::start(RuntimeConfig {
        data_dir: dir.to_string_lossy().into_owned(),
        default_display_name: "Host".to_owned(),
        bind_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        preferred_port: Some(0),
        enable_mdns: false,
    }) else {
        panic!("runtime start");
    };
    let (Ok(id_a), Ok(id_b)) = (DeviceIdentity::generate(), DeviceIdentity::generate()) else {
        panic!("identities");
    };
    let (peer_a, peer_b) = (id_a.peer_id(), id_b.peer_id());
    let now = now_unix_ms();
    for (id, name) in [(&id_a, "PeerA"), (&id_b, "PeerB")] {
        let mut rec = make_record(id, PeerRole::Own);
        rec.local_permissions.storage_mode = cc_protocol::permissions::StorageMode::ReadWrite;
        assert!(
            rt.store()
                .upsert_paired_peer(&rec, name, proto::OsKind::Android, now)
                .is_ok()
        );
        assert!(
            rt.store()
                .set_peer_shared_roots(
                    id.peer_id(),
                    &[crate::store::StoredSharedRoot {
                        root_id: "shared".to_owned(),
                        label: "Shared".to_owned(),
                        abs_path: shared.to_string_lossy().into_owned(),
                        mode_override: None,
                    }],
                )
                .is_ok()
        );
    }
    let sess = StoredMeshSession {
        session_id: "sess_restart".to_owned(),
        started_at_ms: now - 1000,
        ended_at_ms: Some(now),
        last_peer_left_at_ms: None,
        origin_peer_id: peer_a,
        participants: vec![peer_a, rt.peer_id()],
        updated_at_ms: now,
    };
    assert!(rt.store().upsert_mesh_session(&sess).is_ok());
    let ev = StoredTransferEvent {
        event_id: "ev_persisted_a".to_owned(),
        session_id: "sess_restart".to_owned(),
        file_name: "orig.txt".to_owned(),
        mime_type: "text/plain".to_owned(),
        size_bytes: 12,
        source_peer_id: peer_a,
        dest_peer_id: rt.peer_id(),
        initiated_by_peer_id: peer_a,
        direction: proto::TransferDirection::Upload,
        status: proto::TransferStatus::Completed,
        started_at_ms: now - 500,
        ended_at_ms: Some(now),
        bytes_transferred: 12,
        temp_part_path: None,
        updated_at_ms: now,
    };
    assert!(rt.store().upsert_transfer_event(&ev).is_ok());
    // In-memory reservations are empty (simulating receiver restart).
    let resp = rt
        .tokio_handle()
        .block_on(crate::storage_service_xfer::handle_upload_init(
            &rt,
            peer_b,
            42,
            proto::UploadInitRequest {
                event_id: "ev_persisted_a".to_owned(),
                root_id: "shared".to_owned(),
                relative_dir: String::new(),
                file_name: "spoof.txt".to_owned(),
                mime_type: "text/plain".to_owned(),
                total_bytes: 1,
                sha256: Vec::new(),
                conflict_policy: proto::ConflictPolicy::AutoRename as i32,
            },
        ));
    assert!(matches!(
        resp.body,
        Some(proto::storage_response::Body::Error(ref e)) if e.code == "CONFLICT"
    ));
    let after = rt
        .store()
        .get_transfer_event("ev_persisted_a")
        .ok()
        .flatten();
    assert_eq!(
        after.as_ref().map(|e| e.file_name.as_str()),
        Some("orig.txt")
    );
    rt.shutdown();
    let _ = fs::remove_dir_all(&dir);
    let _ = fs::remove_dir_all(&shared);
}
