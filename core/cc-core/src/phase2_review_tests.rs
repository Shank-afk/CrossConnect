//! Regression tests for `/code-review` findings over `fd9854f..6438a41`.

use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use cc_net::PairedPeerRecord;
use cc_net::framing::write_proto_frame;
use cc_net::identity::DeviceIdentity;
use cc_protocol::identity::PeerId;
use cc_protocol::permissions::{PeerPermissions, PeerRole, StorageMode};
use cc_protocol::wire::{StreamKind, proto};

use crate::api_types::{PeerPermissionsDto, PeerRoleDto, StorageModeDto};
use crate::kvm_router::KvmRouter;
use crate::runtime::{CoreRuntime, RuntimeConfig};
use crate::store::{StoredMeshSession, StoredSharedRoot, StoredTransferEvent, now_unix_ms};
use crate::transfer_mgr::PendingBulkTransfer;

fn tmp_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let dir = std::env::temp_dir().join(format!("cc_p2_review_{tag}_{nanos}"));
    let _ = fs::remove_dir_all(&dir);
    assert!(fs::create_dir_all(&dir).is_ok());
    dir
}

fn start_rt(dir: &Path, name: &str) -> Arc<CoreRuntime> {
    let Ok(rt) = CoreRuntime::start(RuntimeConfig {
        data_dir: dir.to_string_lossy().into_owned(),
        default_display_name: name.to_owned(),
        bind_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        preferred_port: Some(0),
        enable_mdns: false,
    }) else {
        panic!("runtime start");
    };
    rt
}

fn pair_mutually(a: &CoreRuntime, b: &CoreRuntime, shared_b: &Path) {
    let now = now_unix_ms();
    let rec_b = PairedPeerRecord {
        peer_id: b.peer_id(),
        cert_der: b.transport.identity().cert_der().to_vec(),
        cert_hash: b.transport.identity().cert_hash(),
        local_role: PeerRole::Own,
        local_permissions: PeerPermissions::default_for_local_role(PeerRole::Own),
        remote_assigned_role_hint: None,
        remote_device_info: proto::DeviceInfo::default(),
    };
    let rec_a = PairedPeerRecord {
        peer_id: a.peer_id(),
        cert_der: a.transport.identity().cert_der().to_vec(),
        cert_hash: a.transport.identity().cert_hash(),
        local_role: PeerRole::Own,
        local_permissions: PeerPermissions::default_for_local_role(PeerRole::Own),
        remote_assigned_role_hint: None,
        remote_device_info: proto::DeviceInfo::default(),
    };
    assert!(
        a.store
            .upsert_paired_peer(&rec_b, "PeerB", proto::OsKind::Android, now)
            .is_ok()
    );
    assert!(
        a.transport
            .pins()
            .upsert(b.peer_id(), b.transport.identity().cert_hash())
            .is_ok()
    );
    assert!(
        b.store
            .upsert_paired_peer(&rec_a, "PeerA", proto::OsKind::Macos, now)
            .is_ok()
    );
    assert!(
        b.transport
            .pins()
            .upsert(a.peer_id(), a.transport.identity().cert_hash())
            .is_ok()
    );
    assert!(
        b.store
            .set_peer_shared_roots(
                a.peer_id(),
                &[StoredSharedRoot {
                    root_id: "shared".to_owned(),
                    label: "Shared".to_owned(),
                    abs_path: shared_b.to_string_lossy().into_owned(),
                    mode_override: None,
                }],
            )
            .is_ok()
    );
}

#[test]
fn file_bulk_truncated_stream_exits_and_pauses_without_spin() {
    let dir_a = tmp_dir("bulk_trunc_a");
    let dir_b = tmp_dir("bulk_trunc_b");
    let shared_b = tmp_dir("bulk_trunc_shared");
    let a = start_rt(&dir_a, "Sender");
    let b = start_rt(&dir_b, "Receiver");
    pair_mutually(&a, &b, &shared_b);

    let now = now_unix_ms();
    let event_id = "ev_trunc_01".to_owned();
    let part_path = shared_b.join(".ev_trunc_01.ccpart");
    let final_path = shared_b.join("trunc.bin");
    let _ = b.store.upsert_mesh_session(&StoredMeshSession {
        session_id: "sess_trunc".to_owned(),
        started_at_ms: now,
        ended_at_ms: None,
        last_peer_left_at_ms: None,
        origin_peer_id: a.peer_id(),
        participants: vec![a.peer_id(), b.peer_id()],
        updated_at_ms: now,
    });
    assert!(
        b.store
            .upsert_transfer_event(&StoredTransferEvent {
                event_id: event_id.clone(),
                session_id: "sess_trunc".to_owned(),
                file_name: "trunc.bin".to_owned(),
                mime_type: "application/octet-stream".to_owned(),
                size_bytes: 4096,
                source_peer_id: a.peer_id(),
                dest_peer_id: b.peer_id(),
                initiated_by_peer_id: a.peer_id(),
                direction: proto::TransferDirection::Upload,
                status: proto::TransferStatus::Queued,
                started_at_ms: now,
                ended_at_ms: None,
                bytes_transferred: 0,
                temp_part_path: Some(part_path.to_string_lossy().into_owned()),
                updated_at_ms: now,
            })
            .is_ok()
    );
    assert!(b.transfer_mgr.insert_reservation(PendingBulkTransfer {
        event_id: event_id.clone(),
        peer_id: a.peer_id(),
        root_id: "shared".to_owned(),
        remote_rel_path: None,
        resolved_name: "trunc.bin".to_owned(),
        part_path: part_path.clone(),
        final_path,
        resume_offset: 0,
        total_bytes: 4096,
        expected_sha256: None,
        session_id: "sess_trunc".to_owned(),
        direction: proto::TransferDirection::Upload,
        initiated_by: a.peer_id(),
        source_peer_id: a.peer_id(),
        dest_peer_id: b.peer_id(),
        mime_type: "application/octet-stream".to_owned(),
        started_at_ms: now,
    }));

    let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), b.quic_port());
    let done = a.tokio_handle().block_on(async {
        let conn = a.transport.connect_peer(addr).await.ok()?;
        let mut send = conn.open_uni_file_bulk().await.ok()?;
        let hdr = proto::FileStreamHeader {
            event_id: event_id.clone(),
            start_offset: 0,
            total_bytes: 4096,
        };
        write_proto_frame(&mut send, StreamKind::FileBulk, &hdr)
            .await
            .ok()?;
        send.write_all(&[42u8; 128]).await.ok()?;
        send.finish().ok()?;
        for _ in 0..40 {
            if let Some(st) = b.transfer_mgr.get_active(&event_id)
                && st.status == proto::TransferStatus::Paused
            {
                return Some(st.bytes_transferred);
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        None
    });

    assert_eq!(done, Some(128));
    assert_eq!(fs::metadata(&part_path).map(|m| m.len()).ok(), Some(128));
    a.shutdown();
    b.shutdown();
    let _ = fs::remove_dir_all(&dir_a);
    let _ = fs::remove_dir_all(&dir_b);
    let _ = fs::remove_dir_all(&shared_b);
}

#[test]
fn kvm_router_conn_close_and_remap_scope_to_controlling_peer() {
    let dir_a = tmp_dir("kvm_scope_a");
    let dir_b = tmp_dir("kvm_scope_b");
    let shared_b = tmp_dir("kvm_scope_shared");
    let a = start_rt(&dir_a, "Mac");
    let b = start_rt(&dir_b, "Android");
    pair_mutually(&a, &b, &shared_b);

    let router = KvmRouter::new();
    let peer_a = a.peer_id();
    let peer_b = b.peer_id();
    let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), b.quic_port());
    a.tokio_handle().block_on(async {
        let conn = a.transport.connect_peer(addr).await;
        let Ok(conn) = conn else {
            panic!("connect");
        };
        let Ok((send, _recv)) = conn.open_stream(StreamKind::KvmReliable).await else {
            panic!("open stream");
        };
        let stream_gen =
            router.attach_outbound_stream(a.tokio_handle(), peer_b, 42, true, send, |_, _| {});
        assert!(router.controlling_remap_cmd_ctrl());
        assert!(!router.set_remap_if_controlling(peer_a, false));
        assert!(router.controlling_remap_cmd_ctrl());
        assert!(router.set_remap_if_controlling(peer_b, false));
        assert!(!router.controlling_remap_cmd_ctrl());

        // Closing an unrelated connection ID leaves controlling peer intact.
        router.on_conn_closed(peer_b, 99);
        assert_eq!(router.controlling_peer(), Some(peer_b));
        // Wrong stream_gen leaves controlling peer intact.
        router.on_stream_failed(peer_b, stream_gen.wrapping_add(1));
        assert_eq!(router.controlling_peer(), Some(peer_b));
        // Matching connection ID releases cleanly.
        router.on_conn_closed(peer_b, 42);
        assert_eq!(router.controlling_peer(), None);
        assert!(!router.controlling_remap_cmd_ctrl());
    });

    // Verify `update_peer_permissions` syncs cached remap flag atomically.
    let updated = a.update_peer_permissions(
        &peer_b.to_hex(),
        PeerRoleDto::Own,
        PeerPermissionsDto {
            allow_kvm: true,
            allow_mirror_extend: true,
            storage_mode: StorageModeDto::ReadWrite,
            allow_clipboard: true,
            allow_audio_gamepad: true,
            allow_sync_history: true,
            remap_cmd_ctrl: true,
            shared_roots: Vec::new(),
        },
    );
    assert!(updated.is_ok());
    assert!(
        a.store
            .get_peer(peer_b)
            .ok()
            .flatten()
            .is_some_and(|p| p.permissions.remap_cmd_ctrl)
    );
    a.shutdown();
    b.shutdown();
    let _ = fs::remove_dir_all(&dir_a);
    let _ = fs::remove_dir_all(&dir_b);
    let _ = fs::remove_dir_all(&shared_b);
}

#[test]
fn upload_init_rejects_download_and_terminal_upload_overwrite() {
    let dir = tmp_dir("upload_guard");
    let shared = tmp_dir("upload_guard_shared");
    let rt = start_rt(&dir, "Host");
    let Ok(peer_id_obj) = DeviceIdentity::generate() else {
        panic!("identity");
    };
    let peer_id = peer_id_obj.peer_id();
    let now = now_unix_ms();
    let mut rec = PairedPeerRecord {
        peer_id,
        cert_der: peer_id_obj.cert_der().to_vec(),
        cert_hash: peer_id_obj.cert_hash(),
        local_role: PeerRole::Own,
        local_permissions: PeerPermissions::default_for_local_role(PeerRole::Own),
        remote_assigned_role_hint: None,
        remote_device_info: proto::DeviceInfo::default(),
    };
    rec.local_permissions.storage_mode = StorageMode::ReadWrite;
    assert!(
        rt.store
            .upsert_paired_peer(&rec, "Peer", proto::OsKind::Android, now)
            .is_ok()
    );
    assert!(
        rt.store
            .set_peer_shared_roots(
                peer_id,
                &[StoredSharedRoot {
                    root_id: "shared".to_owned(),
                    label: "Shared".to_owned(),
                    abs_path: shared.to_string_lossy().into_owned(),
                    mode_override: None,
                }],
            )
            .is_ok()
    );
    assert!(
        rt.store
            .upsert_mesh_session(&StoredMeshSession {
                session_id: "sess_guard".to_owned(),
                started_at_ms: now,
                ended_at_ms: None,
                last_peer_left_at_ms: None,
                origin_peer_id: peer_id,
                participants: vec![peer_id, rt.peer_id()],
                updated_at_ms: now,
            })
            .is_ok()
    );

    // Local Download row where remote peer happens to be source_peer_id.
    assert!(
        rt.store
            .upsert_transfer_event(&StoredTransferEvent {
                event_id: "ev_dl".to_owned(),
                session_id: "sess_guard".to_owned(),
                file_name: "dl.bin".to_owned(),
                mime_type: "application/octet-stream".to_owned(),
                size_bytes: 100,
                source_peer_id: peer_id,
                dest_peer_id: rt.peer_id(),
                initiated_by_peer_id: rt.peer_id(),
                direction: proto::TransferDirection::Download,
                status: proto::TransferStatus::Paused,
                started_at_ms: now,
                ended_at_ms: None,
                bytes_transferred: 20,
                temp_part_path: None,
                updated_at_ms: now,
            })
            .is_ok()
    );
    // Same-peer terminal Completed Upload row.
    assert!(
        rt.store
            .upsert_transfer_event(&StoredTransferEvent {
                event_id: "ev_done".to_owned(),
                session_id: "sess_guard".to_owned(),
                file_name: "done.bin".to_owned(),
                mime_type: "application/octet-stream".to_owned(),
                size_bytes: 50,
                source_peer_id: peer_id,
                dest_peer_id: rt.peer_id(),
                initiated_by_peer_id: peer_id,
                direction: proto::TransferDirection::Upload,
                status: proto::TransferStatus::Completed,
                started_at_ms: now,
                ended_at_ms: Some(now),
                bytes_transferred: 50,
                temp_part_path: None,
                updated_at_ms: now,
            })
            .is_ok()
    );

    for ev_id in ["ev_dl", "ev_done"] {
        let resp = rt
            .tokio_handle()
            .block_on(crate::storage_service_xfer::handle_upload_init(
                &rt,
                peer_id,
                1,
                proto::UploadInitRequest {
                    event_id: ev_id.to_owned(),
                    root_id: "shared".to_owned(),
                    relative_dir: String::new(),
                    file_name: "spoof.bin".to_owned(),
                    mime_type: "application/octet-stream".to_owned(),
                    total_bytes: 5,
                    sha256: Vec::new(),
                    conflict_policy: proto::ConflictPolicy::AutoRename as i32,
                },
            ));
        assert!(matches!(
            resp.body,
            Some(proto::storage_response::Body::Error(ref e)) if e.code == "CONFLICT"
        ));
    }

    rt.shutdown();
    let _ = fs::remove_dir_all(&dir);
    let _ = fs::remove_dir_all(&shared);
}

#[test]
fn try_claim_reconnect_slot_enforces_debounce() {
    let dir = tmp_dir("debounce");
    let rt = start_rt(&dir, "Host");
    let peer = PeerId::from_bytes([7u8; 32]);
    assert!(rt.try_claim_reconnect_slot(peer, Duration::from_millis(200)));
    assert!(!rt.try_claim_reconnect_slot(peer, Duration::from_millis(200)));
    std::thread::sleep(Duration::from_millis(220));
    assert!(rt.try_claim_reconnect_slot(peer, Duration::from_millis(200)));
    rt.shutdown();
    let _ = fs::remove_dir_all(&dir);
}
