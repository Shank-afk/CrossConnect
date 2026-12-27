//! Runtime authz, concurrency, revoke-race, bounded-pairing, and zero-secret-log tests.

use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use cc_net::PairedPeerRecord;
use cc_net::identity::DeviceIdentity;
use cc_protocol::permissions::{PeerPermissions, PeerRole, StorageMode, StorageOp};
use cc_protocol::wire::{DatagramKind, StreamKind, proto};
use tracing::Level;

use crate::api_types::PeerRoleDto;
use crate::authz::{
    authorize_clipboard, authorize_datagram, authorize_history_sync, authorize_storage_op,
    authorize_stream, peer_can_sync_history,
};
use crate::runtime::{CoreRuntime, RuntimeConfig};
use crate::store::{Store, StoredSharedRoot};
use crate::telemetry::capture_logs_with_level;

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        Self(std::env::temp_dir().join(format!("cc_rt_{label}_{}_{nanos}", std::process::id())))
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn start_loopback_runtime(label: &str) -> (Arc<CoreRuntime>, TempDir) {
    let tmp = TempDir::new(label);
    let rt = CoreRuntime::start(RuntimeConfig {
        data_dir: tmp.0.to_string_lossy().into_owned(),
        default_display_name: label.to_owned(),
        bind_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        preferred_port: Some(0),
        enable_mdns: false,
    })
    .unwrap_or_else(|e| panic!("runtime start failed: {e}"));
    (rt, tmp)
}

#[test]
fn authz_enforces_guest_restrictions_concealed_clipboard_and_root_override() {
    let store = Store::open_in_memory().unwrap_or_else(|e| panic!("open failed: {e}"));
    let guest_id = DeviceIdentity::generate().unwrap_or_else(|e| panic!("id: {e}"));
    let own_id = DeviceIdentity::generate().unwrap_or_else(|e| panic!("id: {e}"));

    store
        .upsert_paired_peer(
            &PairedPeerRecord {
                peer_id: guest_id.peer_id(),
                cert_der: guest_id.cert_der().to_vec(),
                cert_hash: guest_id.cert_hash(),
                remote_device_info: proto::DeviceInfo::default(),
                local_role: PeerRole::Guest,
                local_permissions: PeerPermissions::default_for_local_role(PeerRole::Guest),
                remote_assigned_role_hint: Some(PeerRole::Own),
            },
            "Guest Laptop",
            proto::OsKind::Macos,
            100,
        )
        .ok();
    store
        .upsert_paired_peer(
            &PairedPeerRecord {
                peer_id: own_id.peer_id(),
                cert_der: own_id.cert_der().to_vec(),
                cert_hash: own_id.cert_hash(),
                remote_device_info: proto::DeviceInfo::default(),
                local_role: PeerRole::Own,
                local_permissions: PeerPermissions::default_for_local_role(PeerRole::Own),
                remote_assigned_role_hint: None,
            },
            "Own Phone",
            proto::OsKind::Android,
            100,
        )
        .ok();
    store
        .set_peer_shared_roots(
            own_id.peer_id(),
            &[StoredSharedRoot {
                root_id: "ro_dir".to_owned(),
                label: "RO".to_owned(),
                abs_path: "/tmp/ro".to_owned(),
                mode_override: Some(StorageMode::ReadOnly),
            }],
        )
        .ok();

    assert!(authorize_stream(&store, guest_id.peer_id(), StreamKind::KvmReliable).is_err());
    assert!(authorize_datagram(&store, guest_id.peer_id(), DatagramKind::MouseDelta).is_err());
    assert!(authorize_history_sync(&store, guest_id.peer_id()).is_err());
    assert!(!peer_can_sync_history(&store, guest_id.peer_id()));

    assert!(authorize_history_sync(&store, own_id.peer_id()).is_ok());
    assert!(peer_can_sync_history(&store, own_id.peer_id()));
    assert!(authorize_clipboard(&store, own_id.peer_id(), true, 12).is_err());
    assert!(authorize_clipboard(&store, own_id.peer_id(), false, 12).is_ok());
    assert!(authorize_storage_op(&store, own_id.peer_id(), "ro_dir", StorageOp::Read).is_ok());
    assert!(authorize_storage_op(&store, own_id.peer_id(), "ro_dir", StorageOp::Write).is_err());
}

#[test]
fn loopback_pair_pin_ping_revoke_and_debug_log_redaction() {
    let mut actual_pin_digits = String::new();
    let ((), logs) = capture_logs_with_level(Level::DEBUG, || {
        let (a, _tmp_a) = start_loopback_runtime("MacA");
        let (b, _tmp_b) = start_loopback_runtime("PhoneB");

        let offer = a
            .tokio_handle()
            .block_on(a.start_qr_pairing())
            .unwrap_or_else(|e| panic!("start_qr failed: {e}"));
        let uri = offer.uri.clone();

        // Initiate QR join from B -> pauses at local confirmation on both sides.
        let b_clone = b.clone();
        let join_handle = std::thread::spawn(move || {
            b_clone
                .tokio_handle()
                .block_on(b_clone.join_qr_pairing(&uri))
        });

        let pending_b = join_handle
            .join()
            .unwrap_or_else(|_| panic!("join thread panicked"))
            .unwrap_or_else(|e| panic!("join_qr failed: {e}"));
        assert_eq!(pending_b.default_role, PeerRoleDto::Guest);

        // Confirm initiator B FIRST (responder awaits initiator's PairConfirm
        // before calling its own approve callback per pairing_confirm.rs).
        b.tokio_handle()
            .block_on(b.confirm_pairing(&pending_b.request_id, true, PeerRoleDto::Guest))
            .unwrap_or_else(|e| panic!("confirm B failed: {e}"));

        // Wait briefly for responder A to post its pending confirmation.
        let mut pending_a_id = None;
        for _ in 0..80 {
            let snap = a.tokio_handle().block_on(a.snapshot()).ok();
            if let Some(p) = snap.and_then(|s| s.pending_pair) {
                pending_a_id = Some(p.request_id);
                break;
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        let req_a = pending_a_id.unwrap_or_else(|| panic!("responder never posted pending pair"));

        // Confirm responder A locally as Guest (least privilege default).
        a.tokio_handle()
            .block_on(a.confirm_pairing(&req_a, true, PeerRoleDto::Guest))
            .unwrap_or_else(|e| panic!("confirm A failed: {e}"));

        // Wait until persisted in both SQLite stores.
        let mut paired = false;
        for _ in 0..40 {
            if a.store().get_peer(b.peer_id()).ok().flatten().is_some()
                && b.store().get_peer(a.peer_id()).ok().flatten().is_some()
            {
                paired = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        assert!(
            paired,
            "both peers must persist in SQLite after mutual confirm"
        );

        // Connect B -> A over crossconnect/1 and ping!
        let target_a = std::net::SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), a.quic_port());
        let connected = b
            .tokio_handle()
            .block_on(b.connect_peer(target_a))
            .unwrap_or_else(|e| panic!("connect_peer failed: {e}"));
        assert_eq!(connected, a.peer_id());

        let rtt = b
            .tokio_handle()
            .block_on(b.ping_peer(&a.peer_id().to_hex()))
            .unwrap_or_else(|e| panic!("ping_peer failed: {e}"));
        assert!(rtt < 2_000, "loopback RTT unexpectedly high: {rtt} ms");

        // Verify zero private seed/PIN/URI leaked into logs.
        // Revoke A on B and verify connect fails immediately.
        b.revoke_peer(&a.peer_id().to_hex())
            .unwrap_or_else(|e| panic!("revoke failed: {e}"));
        assert!(b.store().get_peer(a.peer_id()).ok().flatten().is_none());
        assert!(b.tokio_handle().block_on(b.connect_peer(target_a)).is_err());

        // Concurrent revoke_peer vs connect_peer race safety check.
        a.revoke_peer(&b.peer_id().to_hex()).ok();
        let a_race = a.clone();
        let b_race = b.clone();
        let b_hex = b.peer_id().to_hex();
        let target_a_race = target_a;
        let t1 = std::thread::spawn(move || {
            let _ = b_race
                .tokio_handle()
                .block_on(b_race.connect_peer(target_a_race));
        });
        let t2 = std::thread::spawn(move || {
            let _ = a_race.revoke_peer(&b_hex);
        });
        let _ = t1.join();
        let _ = t2.join();

        // Run a REAL end-to-end 6-digit PIN pairing via production API contract
        // (start_pin_pairing -> join_pin_pairing using PinOfferDto.addrs + quic_port)
        // under DEBUG log capture (AUDIT-M01-020 + AUDIT-M01-014 + AUDIT-M01-004).
        let pin_offer = a
            .tokio_handle()
            .block_on(a.start_pin_pairing())
            .unwrap_or_else(|e| panic!("start_pin failed: {e}"));
        let snap_after = a.tokio_handle().block_on(a.snapshot()).ok();
        assert_eq!(
            snap_after.as_ref().map(|s| s.pairing.mode.as_str()),
            Some("pin")
        );
        assert_eq!(pin_offer.attempts_remaining, 3);
        assert!(pin_offer.quic_port > 0);
        assert!(!pin_offer.addrs.is_empty());
        actual_pin_digits = pin_offer.pin_grouped.replace(' ', "");
        let pin_grouped_copy = pin_offer.pin_grouped.clone();
        let pin_target = format!("{}:{}", pin_offer.addrs[0], pin_offer.quic_port);
        let pin_digits_for_join = actual_pin_digits.clone();
        let b_pin = b.clone();
        let pin_join = std::thread::spawn(move || {
            b_pin
                .tokio_handle()
                .block_on(b_pin.join_pin_pairing(&pin_target, &pin_digits_for_join))
        });
        let pending_b_pin = pin_join
            .join()
            .unwrap_or_else(|_| panic!("pin join thread panicked"))
            .unwrap_or_else(|e| panic!("join_pin failed: {e}"));
        assert_eq!(pending_b_pin.default_role, PeerRoleDto::Guest);
        b.tokio_handle()
            .block_on(b.confirm_pairing(&pending_b_pin.request_id, true, PeerRoleDto::Guest))
            .unwrap_or_else(|e| panic!("confirm B pin failed: {e}"));
        let mut pending_a_pin = None;
        for _ in 0..80 {
            if let Some(p) = a
                .tokio_handle()
                .block_on(a.snapshot())
                .ok()
                .and_then(|s| s.pending_pair)
            {
                pending_a_pin = Some(p);
                break;
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        let pending_a_pin =
            pending_a_pin.unwrap_or_else(|| panic!("responder never posted PIN pending pair"));
        a.tokio_handle()
            .block_on(a.confirm_pairing(&pending_a_pin.request_id, true, PeerRoleDto::Guest))
            .unwrap_or_else(|e| panic!("confirm A pin failed: {e}"));
        let mut pin_paired = false;
        for _ in 0..40 {
            if a.store().get_peer(b.peer_id()).ok().flatten().is_some()
                && b.store().get_peer(a.peer_id()).ok().flatten().is_some()
            {
                pin_paired = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        assert!(pin_paired, "real PIN pairing must persist on both sides");

        // Freshly paired peers must auto-dial crossconnect/1 and become Online
        // without mDNS or manual Add by IP (fixes multicast-filtered Wi-Fi UX).
        let mut both_online = false;
        for _ in 0..80 {
            let sa = a.tokio_handle().block_on(a.snapshot()).ok();
            let sb = b.tokio_handle().block_on(b.snapshot()).ok();
            let a_on = sa.is_some_and(|s| {
                s.paired.iter().any(|p| {
                    p.peer_id_hex == b.peer_id().to_hex()
                        && p.state == crate::api_types::PeerConnectionStateDto::Online
                })
            });
            let b_on = sb.is_some_and(|s| {
                s.paired.iter().any(|p| {
                    p.peer_id_hex == a.peer_id().to_hex()
                        && p.state == crate::api_types::PeerConnectionStateDto::Online
                })
            });
            if a_on && b_on {
                both_online = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        assert!(
            both_online,
            "freshly paired peers must auto-connect Online without mDNS"
        );

        // Verify PendingPairDto.cert_fingerprint_short matches PeerSummaryDto (SHA-256(cert_der)).
        let snap_a_paired = a
            .tokio_handle()
            .block_on(a.snapshot())
            .unwrap_or_else(|e| panic!("snapshot A failed: {e}"));
        let peer_b_summary = snap_a_paired
            .paired
            .iter()
            .find(|p| p.peer_id_hex == b.peer_id().to_hex())
            .unwrap_or_else(|| panic!("paired peer B missing from A snapshot"));
        assert_eq!(
            pending_a_pin.cert_fingerprint_short, peer_b_summary.cert_fingerprint_short,
            "pairing confirmation fingerprint must match Device Detail cert_hash"
        );
        let snap_b_paired = b
            .tokio_handle()
            .block_on(b.snapshot())
            .unwrap_or_else(|e| panic!("snapshot B failed: {e}"));
        let peer_a_summary = snap_b_paired
            .paired
            .iter()
            .find(|p| p.peer_id_hex == a.peer_id().to_hex())
            .unwrap_or_else(|| panic!("paired peer A missing from B snapshot"));
        assert_eq!(
            pending_b_pin.cert_fingerprint_short, peer_a_summary.cert_fingerprint_short,
            "initiator confirmation fingerprint must match Device Detail cert_hash"
        );

        let _ = pin_grouped_copy;
        a.tokio_handle().block_on(a.cancel_pairing());
        let snap_cancelled = a.tokio_handle().block_on(a.snapshot()).ok();
        assert_eq!(
            snap_cancelled.as_ref().map(|s| s.pairing.mode.as_str()),
            Some("idle")
        );

        a.shutdown();
        b.shutdown();
    });

    assert!(!actual_pin_digits.is_empty());
    let actual_pin_grouped = format!("{} {}", &actual_pin_digits[..3], &actual_pin_digits[3..]);
    for line in &logs {
        assert!(
            !line.contains("cc://pair/v1?"),
            "QR URI leaked in log: {line}"
        );
        assert!(!line.contains(" seed="), "seed leaked in log: {line}");
        assert!(!line.contains(" pin="), "pin field leaked in log: {line}");
        assert!(
            !line.contains(&actual_pin_digits),
            "actual 6-digit PIN leaked in log: {line}"
        );
        assert!(
            !line.contains(&actual_pin_grouped),
            "grouped 6-digit PIN leaked in log: {line}"
        );
    }
}

#[test]
fn bounded_pairing_concurrency_sheds_excess_connections_safely() {
    let (a, _tmp_a) = start_loopback_runtime("BoundHost");
    let (b, _tmp_b) = start_loopback_runtime("ProbeClient");
    let pin_offer = a
        .tokio_handle()
        .block_on(a.start_pin_pairing())
        .unwrap_or_else(|e| panic!("start_pin failed: {e}"));
    assert_eq!(pin_offer.attempts_remaining, 3);
    assert_eq!(crate::runtime_pairing::MAX_CONCURRENT_PAIR_TASKS, 4);

    // Flood 8 simultaneous sockets directly into CoreRuntime's real PairingEndpoint
    // using the production PinOfferDto.addrs + quic_port (no test backdoor).
    let real_ip: IpAddr = pin_offer
        .addrs
        .first()
        .and_then(|s| s.parse().ok())
        .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST));
    let real_addr = std::net::SocketAddr::new(real_ip, pin_offer.quic_port);
    let wrong_pin_str = if pin_offer.pin_grouped.replace(' ', "") == "000000" {
        "111111"
    } else {
        "000000"
    };
    let flood_results = a.tokio_handle().block_on(async {
        let mut handles = Vec::new();
        for _ in 0..8 {
            let b_id = DeviceIdentity::generate().unwrap_or_else(|e| panic!("id: {e}"));
            let wrong_pin = cc_net::PairingPin::parse(wrong_pin_str)
                .unwrap_or_else(|e| panic!("parse wrong pin: {e}"));
            handles.push(tokio::spawn(async move {
                let info = proto::DeviceInfo::default();
                cc_net::transport::connect_pair_pin(
                    &b_id,
                    real_addr,
                    &wrong_pin,
                    &info,
                    |_, _, _| async { Some(PeerRole::Guest) },
                )
                .await
            }));
        }
        let mut outcomes = Vec::new();
        for h in handles {
            outcomes.push(h.await.ok().is_some_and(|r| r.is_err()));
        }
        outcomes
    });
    assert!(
        flood_results.iter().all(|&rejected| rejected),
        "all 8 concurrent wrong-PIN attempts must be rejected or shed"
    );
    let snap_after_flood = a
        .tokio_handle()
        .block_on(a.snapshot())
        .unwrap_or_else(|e| panic!("snapshot after flood failed: {e}"));
    // Remote flood must NEVER call cancel() (stays in locked_out or pin with reduced attempts).
    assert_ne!(
        snap_after_flood.pairing.mode, "idle",
        "remote flood must never reset responder pairing to idle"
    );

    // Also verify a single wrong PIN decrements attempts from 3 -> 2 without calling cancel().
    let coord = Arc::new(cc_net::PairingCoordinator::new());
    let server_id = DeviceIdentity::generate().unwrap_or_else(|e| panic!("id: {e}"));
    let client_id = DeviceIdentity::generate().unwrap_or_else(|e| panic!("id: {e}"));
    let ep_port = a.tokio_handle().block_on(async {
        let ep = Arc::new(
            cc_net::transport::PairingEndpoint::bind(
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                0,
                server_id.clone(),
                coord.clone(),
            )
            .unwrap_or_else(|e| panic!("ep bind failed: {e}")),
        );
        let pin = coord
            .open_pin()
            .await
            .unwrap_or_else(|e| panic!("open_pin: {e}"));
        let wrong_pin_str = if pin.as_str() == "000000" {
            "111111"
        } else {
            "000000"
        };
        let wrong_pin = cc_net::PairingPin::parse(wrong_pin_str)
            .unwrap_or_else(|e| panic!("parse wrong pin: {e}"));
        let addr = ep.local_addr().unwrap_or_else(|e| panic!("addr: {e}"));
        let ep_srv = ep.clone();
        let coord_srv = coord.clone();
        let server_task = tokio::spawn(async move {
            let conn = ep_srv
                .accept_incoming()
                .await
                .unwrap_or_else(|e| panic!("accept: {e}"));
            let info = proto::DeviceInfo::default();
            let _ = cc_net::pairing_pin::handle_pin_pair_responder(
                &conn,
                &coord_srv,
                server_id.cert_hash(),
                &info,
                |_, _, _| async { Some(PeerRole::Guest) },
            )
            .await;
            conn.close(quinn::VarInt::from_u32(0), b"done");
        });
        let client_info = proto::DeviceInfo::default();
        let res = cc_net::transport::connect_pair_pin(
            &client_id,
            addr,
            &wrong_pin,
            &client_info,
            |_, _, _| async { Some(PeerRole::Guest) },
        )
        .await;
        assert!(res.is_err(), "wrong PIN must fail");
        let _ = server_task.await;
        let mode = coord.mode().await;
        assert!(
            matches!(
                mode,
                cc_protocol::state::PairingMode::Pin {
                    attempts_remaining: 2,
                    ..
                }
            ),
            "remote error must NOT cancel responder pairing mode; got {mode:?}"
        );
        ep.close();
        addr.port()
    });
    assert!(ep_port > 0);
    a.tokio_handle().block_on(a.cancel_pairing());
    a.shutdown();
    b.shutdown();
}

#[test]
fn set_peer_shared_roots_blocks_sensitive_traversal_and_data_dir() {
    let (rt, tmp) = start_loopback_runtime("RootGuard");
    let peer_id = DeviceIdentity::generate().unwrap_or_else(|e| panic!("id: {e}"));
    rt.store()
        .upsert_paired_peer(
            &PairedPeerRecord {
                peer_id: peer_id.peer_id(),
                cert_der: peer_id.cert_der().to_vec(),
                cert_hash: peer_id.cert_hash(),
                remote_device_info: proto::DeviceInfo::default(),
                local_role: PeerRole::Own,
                local_permissions: PeerPermissions::default_for_local_role(PeerRole::Own),
                remote_assigned_role_hint: None,
            },
            "Peer",
            proto::OsKind::Android,
            100,
        )
        .unwrap_or_else(|e| panic!("upsert peer failed: {e}"));
    let peer_hex = peer_id.peer_id().to_hex();

    let safe_tmp = TempDir::new("RootGuardSafe");
    let safe_dir = safe_tmp.0.join("shared_ok");
    let ssh_dir = safe_tmp.0.join(".ssh");
    std::fs::create_dir_all(&safe_dir).unwrap_or_else(|e| panic!("mkdir safe: {e}"));
    std::fs::create_dir_all(&ssh_dir).unwrap_or_else(|e| panic!("mkdir ssh: {e}"));

    let root = |id: &str, p: String, mode: Option<crate::api_types::StorageModeDto>| {
        crate::api_types::SharedRootDto {
            root_id: id.to_owned(),
            label: "Test".to_owned(),
            abs_path: p,
            mode_override: mode,
        }
    };

    // Reject relative, parent traversal, CrossConnect data_dir, .ssh, Off override, duplicate IDs.
    assert!(
        rt.set_peer_shared_roots(&peer_hex, vec![root("r1", "relative/dir".to_owned(), None)])
            .is_err()
    );
    assert!(
        rt.set_peer_shared_roots(
            &peer_hex,
            vec![root(
                "r1",
                format!("{}/../shared_ok", safe_dir.display()),
                None
            )]
        )
        .is_err()
    );
    assert!(
        rt.set_peer_shared_roots(
            &peer_hex,
            vec![root("r1", tmp.0.to_string_lossy().into_owned(), None)]
        )
        .is_err()
    );
    assert!(
        rt.set_peer_shared_roots(
            &peer_hex,
            vec![root("r1", ssh_dir.to_string_lossy().into_owned(), None)]
        )
        .is_err()
    );
    assert!(
        rt.set_peer_shared_roots(
            &peer_hex,
            vec![root(
                "r1",
                safe_dir.to_string_lossy().into_owned(),
                Some(crate::api_types::StorageModeDto::Off)
            )]
        )
        .is_err()
    );
    assert!(
        rt.set_peer_shared_roots(
            &peer_hex,
            vec![
                root("dup", safe_dir.to_string_lossy().into_owned(), None),
                root("dup", safe_dir.to_string_lossy().into_owned(), None),
            ]
        )
        .is_err()
    );

    // Accept legitimate canonical directory.
    let updated = rt
        .set_peer_shared_roots(
            &peer_hex,
            vec![root(
                "ok1",
                safe_dir.to_string_lossy().into_owned(),
                Some(crate::api_types::StorageModeDto::ReadOnly),
            )],
        )
        .unwrap_or_else(|e| panic!("valid shared root must succeed: {e}"));
    assert_eq!(updated.permissions.shared_roots.len(), 1);
    rt.shutdown();
}

#[test]
fn regenerate_identity_fails_cleanly_without_native_secret_store() {
    let (rt, _tmp) = start_loopback_runtime("RegenGuard");
    assert!(rt.regenerate_identity_seed().is_err());
    rt.shutdown();
}

#[test]
fn mesh_session_deduplicates_multiple_connections_from_same_peer() {
    let (a, _tmp_a) = start_loopback_runtime("DedupeA");
    let (b, _tmp_b) = start_loopback_runtime("DedupeB");

    let offer = a
        .tokio_handle()
        .block_on(a.start_qr_pairing())
        .unwrap_or_else(|e| panic!("start_qr failed: {e}"));
    let uri = offer.uri.clone();
    let b_join = b.clone();
    let join_thread =
        std::thread::spawn(move || b_join.tokio_handle().block_on(b_join.join_qr_pairing(&uri)));
    let pending_b = join_thread
        .join()
        .unwrap_or_else(|_| panic!("join thread panicked"))
        .unwrap_or_else(|e| panic!("join_qr failed: {e}"));

    b.tokio_handle()
        .block_on(b.confirm_pairing(&pending_b.request_id, true, PeerRoleDto::Own))
        .unwrap_or_else(|e| panic!("confirm B failed: {e}"));
    let mut req_a = None;
    for _ in 0..80 {
        if let Some(p) = a
            .tokio_handle()
            .block_on(a.snapshot())
            .ok()
            .and_then(|s| s.pending_pair)
        {
            req_a = Some(p.request_id);
            break;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    let req_a = req_a.unwrap_or_else(|| panic!("missing responder confirmation"));
    a.tokio_handle()
        .block_on(a.confirm_pairing(&req_a, true, PeerRoleDto::Own))
        .unwrap_or_else(|e| panic!("confirm A failed: {e}"));
    for _ in 0..40 {
        if a.store().get_peer(b.peer_id()).ok().flatten().is_some()
            && b.store().get_peer(a.peer_id()).ok().flatten().is_some()
        {
            break;
        }
        std::thread::sleep(Duration::from_millis(25));
    }

    let addr_a = std::net::SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), a.quic_port());
    // Open two simultaneous connections from B -> A.
    let _ = b.tokio_handle().block_on(b.connect_peer(addr_a));
    let _ = b.tokio_handle().block_on(b.connect_peer(addr_a));
    std::thread::sleep(Duration::from_millis(50));

    let sessions = a.store().list_mesh_sessions(10).unwrap_or_default();
    assert_eq!(
        sessions.len(),
        1,
        "multiple connections from same peer must share 1 Mesh Session"
    );
    assert!(sessions[0].ended_at_ms.is_none());

    a.shutdown();
    b.shutdown();
}

#[test]
fn dropping_last_arc_runtime_inside_async_context_does_not_panic() {
    let (rt, _tmp) = start_loopback_runtime("AsyncDropGuard");
    let rt_in_async = rt.clone();
    let other_rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap_or_else(|e| panic!("outer tokio rt failed: {e}"));

    // Simulate shutdown_global_runtime() finishing and dropping its Arc while
    // an async FRB call (e.g. watch_events) still holds the last Arc<CoreRuntime>.
    let join = std::thread::spawn(move || {
        other_rt.block_on(async move {
            let mut shutdown_rx = rt_in_async.subscribe_shutdown();
            let _ = shutdown_rx.changed().await;
            tokio::time::sleep(Duration::from_millis(80)).await;
            drop(rt_in_async);
        });
    });

    std::thread::sleep(Duration::from_millis(20));
    rt.shutdown();
    drop(rt);

    join.join()
        .unwrap_or_else(|_| panic!("dropping last Arc<CoreRuntime> in async context panicked"));
}

#[test]
fn persisted_cert_der_survives_utc_day_change_and_secret_store_error_fails_loudly() {
    use cc_platform::{PlatformError, PlatformResult, SecretStore};
    use std::sync::atomic::{AtomicBool, Ordering};
    use zeroize::Zeroizing;

    struct FailingSecretStore {
        save_called: AtomicBool,
    }
    impl SecretStore for FailingSecretStore {
        fn load_identity_seed(&self) -> PlatformResult<Option<Zeroizing<[u8; 32]>>> {
            Err(PlatformError::Io("transient keystore error".to_owned()))
        }
        fn save_identity_seed(&self, _seed: &[u8; 32]) -> PlatformResult<()> {
            self.save_called.store(true, Ordering::SeqCst);
            Ok(())
        }
        fn delete_identity_seed(&self) -> PlatformResult<()> {
            Ok(())
        }
    }

    let store = Store::open_in_memory().unwrap_or_else(|e| panic!("store open: {e}"));
    let mem = cc_platform::InMemorySecretStore::new();
    let day1: u64 = 1_767_225_600;
    let day2: u64 = day1 + 86_400;

    // First launch on Day 1 creates seed + persists local_cert_der_hex.
    let (id_day1, eph1) =
        crate::runtime_identity::load_or_create_identity_with(&store, Some(&mem), day1)
            .unwrap_or_else(|e| panic!("day1 identity failed: {e}"));
    assert!(!eph1);

    // Simulated restart on Day 2 reloads byte-identical cert_der and cert_hash.
    let (id_day2, eph2) =
        crate::runtime_identity::load_or_create_identity_with(&store, Some(&mem), day2)
            .unwrap_or_else(|e| panic!("day2 identity failed: {e}"));
    assert!(!eph2);
    assert_eq!(id_day1.cert_der(), id_day2.cert_der());
    assert_eq!(id_day1.cert_hash(), id_day2.cert_hash());

    // Pinned peer using Day 1 cert_hash connects successfully to Day 2 identity over crossconnect/1.
    let peer_id = DeviceIdentity::generate().unwrap_or_else(|e| panic!("peer id: {e}"));
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap_or_else(|e| panic!("tokio rt: {e}"));
    rt.block_on(async {
        let server_pins = cc_net::tls::TlsPinCache::new();
        server_pins
            .upsert(peer_id.peer_id(), peer_id.cert_hash())
            .unwrap_or_else(|e| panic!("pin peer: {e}"));
        let client_pins = cc_net::tls::TlsPinCache::new();
        client_pins
            .upsert(id_day1.peer_id(), id_day1.cert_hash())
            .unwrap_or_else(|e| panic!("pin day1: {e}"));

        let server = cc_net::transport::AppTransport::bind(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            0,
            id_day2,
            server_pins,
        )
        .unwrap_or_else(|e| panic!("bind server: {e}"));
        let addr = server.local_addr().unwrap_or_else(|e| panic!("addr: {e}"));
        let client = cc_net::transport::AppTransport::bind(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            0,
            peer_id,
            client_pins,
        )
        .unwrap_or_else(|e| panic!("bind client: {e}"));
        let srv_task = tokio::spawn(async move { server.accept_peer_once().await });
        let conn = client
            .connect_peer(addr)
            .await
            .unwrap_or_else(|e| panic!("Day 2 pinned reconnect failed: {e}"));
        assert_eq!(conn.peer_id(), id_day1.peer_id());
        let _ = srv_task.await;
    });

    // AUDIT-M01-021: SecretStore load error fails loudly and never overwrites stored seed.
    let failing = FailingSecretStore {
        save_called: AtomicBool::new(false),
    };
    let err = crate::runtime_identity::load_or_create_identity_with(&store, Some(&failing), day2);
    assert!(err.is_err());
    assert!(
        !failing.save_called.load(Ordering::SeqCst),
        "save_identity_seed must NEVER be called when load_identity_seed errors"
    );
}

#[test]
fn mesh_session_grace_persists_and_reconciles_across_restart() {
    let store = Store::open_in_memory().unwrap_or_else(|e| panic!("open: {e}"));
    let peer = DeviceIdentity::generate()
        .unwrap_or_else(|e| panic!("id: {e}"))
        .peer_id();
    let base: i64 = 1_700_000_000_000;
    store
        .upsert_mesh_session(&crate::store::StoredMeshSession {
            session_id: "sess_grace".to_owned(),
            started_at_ms: base,
            ended_at_ms: None,
            last_peer_left_at_ms: None,
            origin_peer_id: peer,
            participants: vec![peer],
            updated_at_ms: base,
        })
        .unwrap_or_else(|e| panic!("upsert session: {e}"));
    store
        .mark_mesh_session_grace("sess_grace", base + 1_000, base + 1_000)
        .unwrap_or_else(|e| panic!("mark grace: {e}"));
    let sessions = store.list_mesh_sessions(5).unwrap_or_default();
    assert_eq!(sessions[0].last_peer_left_at_ms, Some(base + 1_000));

    // Restart within 10-min grace reuses the open session.
    let resumed = store
        .reconcile_open_mesh_sessions(base + 300_000)
        .unwrap_or_else(|e| panic!("reconcile within grace: {e}"));
    assert_eq!(
        resumed.as_ref().map(|s| s.session_id.as_str()),
        Some("sess_grace")
    );

    // Restart after 10-min grace closes the session cleanly so 21-day pruning can remove it.
    let after = store
        .reconcile_open_mesh_sessions(base + 700_000)
        .unwrap_or_else(|e| panic!("reconcile expired: {e}"));
    assert!(after.is_none());
    let closed = store.list_mesh_sessions(5).unwrap_or_default();
    assert_eq!(closed[0].ended_at_ms, Some(base + 601_000));
    assert_eq!(closed[0].last_peer_left_at_ms, None);
}

#[test]
fn delayed_confirm_past_pairing_idle_timeout_succeeds() {
    let (a, _tmp_a) = start_loopback_runtime("DelayResp");
    let (b, _tmp_b) = start_loopback_runtime("DelayInit");
    let offer = a
        .tokio_handle()
        .block_on(a.start_pin_pairing())
        .unwrap_or_else(|e| panic!("start_pin failed: {e}"));
    let target = format!("{}:{}", offer.addrs[0], offer.quic_port);
    let pin = offer.pin_grouped.replace(' ', "");
    let b_join = b.clone();
    let jh = std::thread::spawn(move || {
        b_join
            .tokio_handle()
            .block_on(b_join.join_pin_pairing(&target, &pin))
    });
    let pending_b = jh
        .join()
        .unwrap_or_else(|_| panic!("join thread panicked"))
        .unwrap_or_else(|e| panic!("join_pin failed: {e}"));

    // Wait 11.5 s (> PAIRING_IDLE_TIMEOUT = 10 s) before confirming on initiator & responder.
    std::thread::sleep(Duration::from_millis(11_500));
    b.tokio_handle()
        .block_on(b.confirm_pairing(&pending_b.request_id, true, PeerRoleDto::Guest))
        .unwrap_or_else(|e| panic!("delayed confirm B failed: {e}"));
    let mut req_a = None;
    for _ in 0..80 {
        if let Some(p) = a
            .tokio_handle()
            .block_on(a.snapshot())
            .ok()
            .and_then(|s| s.pending_pair)
        {
            req_a = Some(p.request_id);
            break;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    let req_a = req_a.unwrap_or_else(|| panic!("responder never posted pending pair after delay"));
    a.tokio_handle()
        .block_on(a.confirm_pairing(&req_a, true, PeerRoleDto::Guest))
        .unwrap_or_else(|e| panic!("delayed confirm A failed: {e}"));

    let mut paired = false;
    for _ in 0..40 {
        if a.store().get_peer(b.peer_id()).ok().flatten().is_some()
            && b.store().get_peer(a.peer_id()).ok().flatten().is_some()
        {
            paired = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    assert!(paired, "pairing must survive > 10 s user review delay");
    a.shutdown();
    b.shutdown();
}
