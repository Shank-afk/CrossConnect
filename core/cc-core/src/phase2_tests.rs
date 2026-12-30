//! Phase 2 unit and loopback integration tests covering authz, storage,
//! resumable `FILE_BULK`, history sync, clipboard privacy, and KVM safety.

use std::fs;
use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use cc_net::PairedPeerRecord;
use cc_net::identity::DeviceIdentity;
use cc_protocol::hid::{
    HidKeyEvent, KEY_A, KEY_ESCAPE, KEY_LEFT_CTRL, KEY_LEFT_GUI, MOD_LEFT_ALT, MOD_LEFT_CTRL,
    MOD_LEFT_GUI, MOD_LEFT_SHIFT, USAGE_PAGE_KEYBOARD, is_local_panic_hotkey, remap_cmd_ctrl,
};
use cc_protocol::identity::PeerId;
use cc_protocol::permissions::{PeerPermissions, PeerRole, StorageMode, StorageOp};
use cc_protocol::wire::proto::{
    self, storage_request::Body as ReqBody, storage_response::Body as RespBody,
};
use cc_protocol::wire::{DatagramKind, MAX_CLIPBOARD_TOTAL_BYTES, StreamKind};

use crate::api_types::{PeerRoleDto, SharedRootDto};
use crate::authz::{
    authorize_clipboard, authorize_datagram, authorize_history_sync, authorize_storage_op,
    authorize_stream,
};
use crate::clipboard_service::ClipboardService;
use crate::kvm_router::{KvmEdge, KvmLayoutConfig, KvmRouter};
use crate::runtime::{CoreRuntime, RuntimeConfig};
use crate::store::{HistoryFilter, Store, StoredSharedRoot};

fn tmp_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let dir = std::env::temp_dir().join(format!("cc_p2_{tag}_{nanos}"));
    let _ = fs::remove_dir_all(&dir);
    assert!(fs::create_dir_all(&dir).is_ok());
    dir
}

fn make_record(id: &DeviceIdentity, role: PeerRole, perms: PeerPermissions) -> PairedPeerRecord {
    PairedPeerRecord {
        peer_id: id.peer_id(),
        cert_der: id.cert_der().to_vec(),
        cert_hash: id.cert_hash(),
        local_role: role,
        local_permissions: perms,
        remote_assigned_role_hint: None,
        remote_device_info: proto::DeviceInfo::default(),
    }
}

#[test]
fn authz_enforces_guest_denials_concealed_clipboard_and_storage_modes() {
    let Ok(store) = Store::open_in_memory() else {
        panic!("store open failed");
    };
    let Ok(guest_id) = DeviceIdentity::generate() else {
        panic!("identity gen failed");
    };
    let Ok(own_id) = DeviceIdentity::generate() else {
        panic!("identity gen failed");
    };
    let guest_rec = make_record(
        &guest_id,
        PeerRole::Guest,
        PeerPermissions::default_for_local_role(PeerRole::Guest),
    );
    let own_rec = make_record(
        &own_id,
        PeerRole::Own,
        PeerPermissions::default_for_local_role(PeerRole::Own),
    );
    assert!(
        store
            .upsert_paired_peer(&guest_rec, "Guest", proto::OsKind::Android, 100)
            .is_ok()
    );
    assert!(
        store
            .upsert_paired_peer(&own_rec, "Own", proto::OsKind::Android, 100)
            .is_ok()
    );
    assert!(
        store
            .set_peer_shared_roots(
                own_id.peer_id(),
                &[StoredSharedRoot {
                    root_id: "docs".to_owned(),
                    label: "Docs".to_owned(),
                    abs_path: "/tmp".to_owned(),
                    mode_override: Some(StorageMode::ReadOnly),
                }],
            )
            .is_ok()
    );

    assert!(authorize_stream(&store, guest_id.peer_id(), StreamKind::KvmReliable).is_err());
    assert!(authorize_stream(&store, guest_id.peer_id(), StreamKind::StorageRpc).is_err());
    assert!(authorize_stream(&store, guest_id.peer_id(), StreamKind::FileBulk).is_err());
    assert!(authorize_stream(&store, guest_id.peer_id(), StreamKind::Clipboard).is_err());
    assert!(authorize_history_sync(&store, guest_id.peer_id()).is_err());
    assert!(authorize_datagram(&store, guest_id.peer_id(), DatagramKind::MouseDelta).is_err());

    assert!(authorize_history_sync(&store, own_id.peer_id()).is_ok());
    assert!(authorize_storage_op(&store, own_id.peer_id(), "docs", StorageOp::Read).is_ok());
    assert!(authorize_storage_op(&store, own_id.peer_id(), "docs", StorageOp::Write).is_err());
    assert!(authorize_storage_op(&store, own_id.peer_id(), "other", StorageOp::Read).is_err());

    assert!(authorize_clipboard(&store, own_id.peer_id(), true, 16).is_err());
    assert!(
        authorize_clipboard(
            &store,
            own_id.peer_id(),
            false,
            MAX_CLIPBOARD_TOTAL_BYTES + 1
        )
        .is_err()
    );
    assert!(authorize_clipboard(&store, own_id.peer_id(), false, 128).is_ok());
}

#[test]
fn kvm_layout_roundtrip_panic_hotkey_remap_and_watchdog() {
    let cfg = KvmLayoutConfig {
        target_peer_hex: "aa".repeat(32),
        edge: KvmEdge::Left,
        dwell_ms: 220,
        corner_deadzone_px: 32,
        toggle_hotkey: "Ctrl+Shift+K".to_owned(),
    };
    assert_eq!(KvmLayoutConfig::decode(&cfg.encode()), cfg);

    let panic_ev = HidKeyEvent {
        usage_page: USAGE_PAGE_KEYBOARD,
        usage_id: KEY_ESCAPE,
        pressed: true,
        modifiers_mask: MOD_LEFT_CTRL | MOD_LEFT_ALT | MOD_LEFT_SHIFT,
    };
    assert!(is_local_panic_hotkey(&panic_ev));

    let cmd_a = HidKeyEvent {
        usage_page: USAGE_PAGE_KEYBOARD,
        usage_id: KEY_LEFT_GUI,
        pressed: true,
        modifiers_mask: MOD_LEFT_GUI,
    };
    let remapped = remap_cmd_ctrl(cmd_a, true);
    assert_eq!(remapped.usage_id, KEY_LEFT_CTRL);
    assert_eq!(remapped.modifiers_mask, MOD_LEFT_CTRL);

    let plain_a = HidKeyEvent {
        usage_page: USAGE_PAGE_KEYBOARD,
        usage_id: KEY_A,
        pressed: true,
        modifiers_mask: MOD_LEFT_CTRL,
    };
    assert_eq!(remap_cmd_ctrl(plain_a, true).modifiers_mask, MOD_LEFT_GUI);

    let router = KvmRouter::new();
    router.on_peer_disconnected(PeerId::from_bytes([7u8; 32]));
    assert!(!router.check_watchdog());
    router.trigger_local_panic("panic test");
    assert_eq!(router.status().last_notice.as_deref(), Some("panic test"));
}

#[test]
fn clipboard_concealed_skip_and_metadata_privacy() {
    let svc = ClipboardService::new();
    svc.note_concealed_skipped();
    svc.set_paused(true);
    let st = svc.status();
    assert!(st.paused);
    assert_eq!(st.skipped_concealed_count, 1);
    assert!(st.last_mime.is_none());
}

#[test]
fn loopback_storage_range_bulk_upload_conflict_and_history_sync() {
    let dir_a = tmp_dir("a");
    let dir_b = tmp_dir("b");
    let shared_b = tmp_dir("shared_b");
    let src_dir = tmp_dir("src_a");
    assert!(fs::create_dir_all(shared_b.join(".ssh")).is_ok());
    assert!(fs::write(shared_b.join(".ssh/id_rsa"), b"secret").is_ok());
    assert!(fs::write(shared_b.join("existing.txt"), b"0123456789ABCDEF").is_ok());
    let payload = vec![0x42u8; 200 * 1024];
    let upload_file = src_dir.join("existing.txt");
    assert!(fs::write(&upload_file, &payload).is_ok());

    let Ok(rt_a) = CoreRuntime::start(RuntimeConfig {
        data_dir: dir_a.to_string_lossy().into_owned(),
        default_display_name: "Mac-A".to_owned(),
        bind_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        preferred_port: Some(0),
        enable_mdns: false,
    }) else {
        panic!("rt_a start failed");
    };
    let Ok(rt_b) = CoreRuntime::start(RuntimeConfig {
        data_dir: dir_b.to_string_lossy().into_owned(),
        default_display_name: "Android-B".to_owned(),
        bind_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        preferred_port: Some(0),
        enable_mdns: false,
    }) else {
        panic!("rt_b start failed");
    };

    let handle = rt_a.tokio_handle().clone();
    let ok = Arc::new(AtomicBool::new(false));
    let ok_c = ok.clone();
    let rt_a_c = rt_a.clone();
    let rt_b_c = rt_b.clone();
    let shared_b_c = shared_b.clone();

    handle.block_on(async move {
        let offer = rt_b_c.start_qr_pairing().await;
        assert!(offer.is_ok());
        let uri = offer.map(|o| o.uri).unwrap_or_default();
        let pending_a = rt_a_c.join_qr_pairing(&uri).await;
        assert!(pending_a.is_ok());
        let req_a = pending_a.map(|p| p.request_id).unwrap_or_default();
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
        let dir_resp = rt_a_c
            .send_storage_rpc(
                &b_hex,
                StreamKind::StorageRpc,
                ReqBody::ListDir(proto::ListDirRequest {
                    root_id: "shared".to_owned(),
                    relative_path: String::new(),
                    cursor: String::new(),
                    page_size: 50,
                }),
            )
            .await;
        assert!(matches!(dir_resp, Ok(RespBody::Dir(ref d)) if d.entries.len() == 1));

        // Sensitive path must be rejected over live RPC.
        let blocked = rt_a_c
            .send_storage_rpc(
                &b_hex,
                StreamKind::StorageRpc,
                ReqBody::Stat(proto::StatRequest {
                    root_id: "shared".to_owned(),
                    relative_path: ".ssh/id_rsa".to_owned(),
                }),
            )
            .await;
        assert!(blocked.is_err());

        // Range preview reads slice without full download.
        let preview = rt_a_c
            .send_storage_rpc(
                &b_hex,
                StreamKind::StorageRange,
                ReqBody::ReadRange(proto::ReadRangeRequest {
                    root_id: "shared".to_owned(),
                    relative_path: "existing.txt".to_owned(),
                    offset: 4,
                    length: 6,
                }),
            )
            .await;
        match preview {
            Ok(RespBody::Range(r)) => assert_eq!(r.data, b"456789"),
            _ => panic!("expected ReadRangeResponse"),
        }

        // Upload duplicate filename -> AutoRename writes `existing (1).txt` with full SHA-256.
        let ev = rt_a_c
            .start_upload(
                &b_hex,
                "shared",
                "",
                &upload_file.to_string_lossy(),
                proto::ConflictPolicy::AutoRename,
            )
            .await;
        assert!(ev.is_ok());
        for _ in 0..80 {
            if shared_b_c.join("existing (1).txt").exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert_eq!(
            fs::read(shared_b_c.join("existing (1).txt"))
                .ok()
                .as_deref(),
            Some(payload.as_slice())
        );

        // Bulk completed -> ping still responsive & SQLi-safe history query returns 0 rows.
        assert!(rt_a_c.ping_peer(&b_hex).await.is_ok());
        tokio::time::sleep(Duration::from_millis(200)).await;
        let sqli = rt_b_c.store().search_transfer_events(&HistoryFilter {
            file_name_query: Some("' OR 1=1 --".to_owned()),
            limit: 50,
            ..Default::default()
        });
        assert!(matches!(sqli, Ok(ref v) if v.is_empty()));
        let recorded = rt_b_c.store().search_transfer_events(&HistoryFilter {
            file_name_query: Some("existing (1).txt".to_owned()),
            limit: 50,
            ..Default::default()
        });
        assert!(matches!(recorded, Ok(ref v) if v.len() == 1));
        ok_c.store(true, Ordering::Release);
    });

    assert!(ok.load(Ordering::Acquire));
    rt_a.shutdown();
    rt_b.shutdown();
    let _ = fs::remove_dir_all(&dir_a);
    let _ = fs::remove_dir_all(&dir_b);
    let _ = fs::remove_dir_all(&shared_b);
    let _ = fs::remove_dir_all(&src_dir);
}
