//! Loopback QUIC integration & hostile-network tests for `cc-net`.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use bytes::Bytes;
use cc_net::identity::DeviceIdentity;
use cc_net::pairing_pin::{PairingPin, handle_pin_pair_responder};
use cc_net::pairing_qr::{decode_qr_uri, handle_qr_pair_responder};
use cc_net::tls::{
    TlsPinCache, build_app_client_config, build_app_server_config, build_pair_pin_client_config,
    build_pair_qr_client_config,
};
use cc_net::transport::{AppTransport, PairingEndpoint, connect_pair_pin, connect_pair_qr};
use cc_net::{MonotonicClock, NetError, PairingCoordinator};
use cc_protocol::permissions::PeerRole;
use cc_protocol::state::{PIN_LOCKOUT_SCHEDULE_MS, PairErrorCode, PairingMode, QR_TTL_MS};
use cc_protocol::wire::proto::{self, OsKind, PairMessage, pair_message};
use cc_protocol::wire::{
    Datagram, MAX_DATAGRAM_BYTES, MouseDeltaDatagram, StreamKind, encode_frame,
};
use cc_protocol::{ERR_PEER_REVOKED, ERR_PROTOCOL_VIOLATION, QUIC_ALPN_PAIR, QUIC_PAIR_SNI};
use quinn::{ClientConfig, Endpoint, VarInt};
use spake2::{Ed25519Group, Identity, Password, Spake2};

const TEST_TIMEOUT: Duration = Duration::from_secs(10);

async fn wait_ok<T>(label: &str, fut: impl std::future::Future<Output = T>) -> T {
    tokio::time::timeout(TEST_TIMEOUT, fut)
        .await
        .unwrap_or_else(|_| panic!("timed out after {TEST_TIMEOUT:?} at: {label}"))
}

struct ManualClock(AtomicU64);

impl ManualClock {
    fn new() -> Arc<Self> {
        Arc::new(Self(AtomicU64::new(0)))
    }

    fn advance(&self, ms: u64) {
        self.0.fetch_add(ms, Ordering::SeqCst);
    }
}

impl MonotonicClock for ManualClock {
    fn now_ms(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

fn device_info(id: &DeviceIdentity, name: &str, os: OsKind) -> proto::DeviceInfo {
    proto::DeviceInfo {
        peer_id: id.peer_id().as_bytes().to_vec(),
        display_name: name.to_owned(),
        os_kind: os as i32,
        os_version: "1.0".to_owned(),
        app_version: "0.1.0".to_owned(),
        protocol_version: cc_protocol::PROTOCOL_VERSION,
        capabilities: Some(proto::DeviceCapabilities::default()),
        app_quic_port: 0,
    }
}

async fn assert_tls_client_rejected(
    label: &str,
    conn_res: Result<quinn::Connection, quinn::ConnectionError>,
) {
    match conn_res {
        Err(_) => {}
        Ok(conn) => {
            // In TLS 1.3 mTLS, Quinn's client Connecting resolves upon sending client
            // Finished, before the server's post-Certificate fatal TLS alert arrives.
            let close_err = wait_ok(label, conn.closed()).await;
            assert!(
                matches!(close_err, quinn::ConnectionError::ConnectionClosed(_)),
                "{label}: expected fatal TLS ConnectionClosed alert, got {close_err:?}"
            );
        }
    }
}

async fn assert_app_client_rejected(
    label: &str,
    conn_res: Result<cc_net::PeerConnection, NetError>,
) {
    match conn_res {
        Err(_) => {}
        Ok(peer) => {
            let close_err = wait_ok(label, peer.connection().closed()).await;
            assert!(
                matches!(close_err, quinn::ConnectionError::ConnectionClosed(_)),
                "{label}: expected fatal TLS ConnectionClosed alert, got {close_err:?}"
            );
        }
    }
}

#[allow(clippy::unwrap_used)]
async fn write_pair_frame(send: &mut quinn::SendStream, msg: &PairMessage) {
    let mut buf = bytes::BytesMut::new();
    buf.extend_from_slice(&[StreamKind::Pairing.as_u8()]);
    encode_frame(StreamKind::Pairing, msg, &mut buf).unwrap();
    send.write_all(&buf).await.unwrap();
}

#[allow(clippy::unwrap_used)]
async fn read_pair_frame(recv: &mut quinn::RecvStream) -> PairMessage {
    let mut len_buf = [0u8; 4];
    recv.read_exact(&mut len_buf).await.unwrap();
    let len = u32::from_be_bytes(len_buf) as usize;
    let mut body = vec![0u8; len];
    recv.read_exact(&mut body).await.unwrap();
    prost::Message::decode(body.as_slice()).unwrap()
}

#[allow(clippy::unwrap_used)]
fn raw_pair_client_endpoint(cfg: ClientConfig) -> Endpoint {
    let mut ep = Endpoint::client(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).unwrap();
    ep.set_default_client_config(cfg);
    ep
}

#[tokio::test]
async fn qr_pair_local_role_ownership_app_ping_rtt_and_datagrams() {
    let mac = DeviceIdentity::generate().unwrap();
    let phone = DeviceIdentity::generate().unwrap();
    let mac_info = device_info(&mac, "MacBook", OsKind::Macos);
    let phone_info = device_info(&phone, "Android", OsKind::Android);

    let coord = Arc::new(PairingCoordinator::new());
    let pair_ep = PairingEndpoint::bind(
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        0,
        mac.clone(),
        coord.clone(),
    )
    .unwrap();
    let pair_addr = pair_ep.local_addr().unwrap();

    // Force skewed expires_at_unix_s in the past while monotonic timer is fresh.
    let mut offer_raw = coord
        .open_qr(
            &mac_info,
            mac.cert_hash(),
            &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
            pair_addr.port(),
        )
        .await
        .unwrap();
    offer_raw.payload.expires_at_unix_s = 1;
    let skewed_uri = cc_net::pairing_qr::encode_qr_uri(&offer_raw.payload).unwrap();
    let decoded = decode_qr_uri(&skewed_uri).unwrap();

    let mac_info_c = mac_info.clone();
    let coord_c = coord.clone();
    let resp_task = tokio::spawn(async move {
        let conn = wait_ok("qr_pair accept_incoming", pair_ep.accept_incoming())
            .await
            .unwrap();
        // Responder deliberately selects GUEST even though initiator sends OWN!
        let rec = wait_ok(
            "qr_pair responder",
            handle_qr_pair_responder(&conn, &coord_c, &mac_info_c, |_info, _pid, _hash| async {
                Some(PeerRole::Guest)
            }),
        )
        .await
        .unwrap();
        pair_ep.close();
        rec
    });

    let init_rec = wait_ok(
        "qr_pair initiator",
        connect_pair_qr(
            &phone,
            pair_addr,
            &decoded,
            &phone_info,
            |_info, _pid, _hash| async { Some(PeerRole::Own) },
        ),
    )
    .await
    .unwrap();
    let resp_rec = wait_ok("qr_pair resp_task", resp_task).await.unwrap();

    assert_eq!(resp_rec.local_role, PeerRole::Guest);
    assert_eq!(resp_rec.remote_assigned_role_hint, Some(PeerRole::Own));
    assert!(!resp_rec.local_permissions.allow_kvm);
    assert!(!resp_rec.local_permissions.allow_sync_history);
    assert_eq!(init_rec.local_role, PeerRole::Own);
    assert_eq!(init_rec.remote_assigned_role_hint, Some(PeerRole::Guest));

    // Bring up authenticated crossconnect/1 sessions with the newly pinned certs.
    let mac_pins = TlsPinCache::new();
    mac_pins
        .upsert(resp_rec.peer_id, resp_rec.cert_hash)
        .unwrap();
    let phone_pins = TlsPinCache::new();
    phone_pins
        .upsert(init_rec.peer_id, init_rec.cert_hash)
        .unwrap();

    let mac_app =
        Arc::new(AppTransport::bind(IpAddr::V4(Ipv4Addr::LOCALHOST), 0, mac, mac_pins).unwrap());
    let phone_app =
        AppTransport::bind(IpAddr::V4(Ipv4Addr::LOCALHOST), 0, phone, phone_pins).unwrap();
    let mac_addr = mac_app.local_addr().unwrap();

    let server_task = tokio::spawn({
        let mac_app = mac_app.clone();
        async move {
            let peer = wait_ok("qr_pair accept_peer_once", mac_app.accept_peer_once())
                .await
                .unwrap();
            let (kind, mut send, mut recv) = wait_ok("qr_pair accept_stream", peer.accept_stream())
                .await
                .unwrap();
            assert_eq!(kind, StreamKind::Control);
            let _ = wait_ok(
                "qr_pair handle_control_once",
                peer.handle_control_once(&mut send, &mut recv),
            )
            .await
            .unwrap();
            let dgram = wait_ok("qr_pair recv_datagram", peer.recv_datagram())
                .await
                .unwrap();
            (peer, dgram)
        }
    });

    let client = wait_ok("qr_pair connect_peer", phone_app.connect_peer(mac_addr))
        .await
        .unwrap();
    assert!(client.max_datagram_size().unwrap() <= MAX_DATAGRAM_BYTES);
    let (mut send, mut recv) = wait_ok(
        "qr_pair open_stream",
        client.open_stream(StreamKind::Control),
    )
    .await
    .unwrap();
    let rtt = wait_ok("qr_pair ping", client.ping(&mut send, &mut recv, 7))
        .await
        .unwrap();
    assert!(rtt < Duration::from_secs(2));

    let delta = Datagram::MouseDelta(MouseDeltaDatagram {
        seq: 42,
        dx: -5,
        dy: 12,
        scroll_x: 0,
        scroll_y: -1,
        buttons: 1,
        flags: 0,
    });
    client.send_datagram(&delta).unwrap();

    let (server_peer, received_dgram) = wait_ok("qr_pair server_task", server_task).await.unwrap();
    assert_eq!(received_dgram, delta);

    // Revoke active peer (server_peer.peer_id() is the phone's PeerId!) ->
    // immediate ERR_PEER_REVOKED close + reconnect rejected.
    let revoked_peer_id = server_peer.peer_id();
    let old_pin = mac_app.revoke_peer(revoked_peer_id).unwrap();
    assert_eq!(old_pin, Some(resp_rec.cert_hash));
    assert!(!mac_app.pins().contains_peer(revoked_peer_id));
    assert_eq!(mac_app.active_connection_count(revoked_peer_id), 0);
    let close_reason = wait_ok("qr_pair wait revoked close", client.connection().closed()).await;
    match close_reason {
        quinn::ConnectionError::ApplicationClosed(frame) => {
            assert_eq!(frame.error_code, VarInt::from_u32(ERR_PEER_REVOKED));
        }
        other => panic!("expected ApplicationClosed(ERR_PEER_REVOKED), got {other:?}"),
    }
    let reconnect_srv = tokio::spawn({
        let mac_app = mac_app.clone();
        async move { mac_app.accept_peer_once().await }
    });
    let reconnect = wait_ok(
        "qr_pair reconnect rejected",
        phone_app.connect_peer(mac_addr),
    )
    .await;
    assert_app_client_rejected("qr_pair reconnect alert", reconnect).await;
    assert!(
        wait_ok("qr_pair reconnect srv rejected", reconnect_srv)
            .await
            .unwrap()
            .is_err()
    );

    server_peer.close_graceful();
    mac_app.close();
    phone_app.close();
}

#[tokio::test]
async fn qr_nonce_replay_wrong_nonce_and_monotonic_expiry_leak_no_device_info() {
    let clock = ManualClock::new();
    let coord = Arc::new(PairingCoordinator::with_clock(clock.clone()));
    let mac = DeviceIdentity::generate().unwrap();
    let phone = DeviceIdentity::generate().unwrap();
    let mac_info = device_info(&mac, "SecretMacName", OsKind::Macos);
    let phone_info = device_info(&phone, "Phone", OsKind::Android);

    let pair_ep = Arc::new(
        PairingEndpoint::bind(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            0,
            mac.clone(),
            coord.clone(),
        )
        .unwrap(),
    );
    let addr = pair_ep.local_addr().unwrap();
    let offer = coord
        .open_qr(
            &mac_info,
            mac.cert_hash(),
            &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
            addr.port(),
        )
        .await
        .unwrap();
    let decoded = decode_qr_uri(&offer.uri).unwrap();

    // 1. Wrong nonce rejected before DeviceInfo disclosure.
    let ep =
        raw_pair_client_endpoint(build_pair_qr_client_config(&phone, mac.cert_hash()).unwrap());
    let server_wrong = tokio::spawn({
        let coord = coord.clone();
        let mac_info = mac_info.clone();
        let pair_ep = pair_ep.clone();
        async move {
            let conn = pair_ep.accept_incoming().await.unwrap();
            handle_qr_pair_responder(&conn, &coord, &mac_info, |_, _, _| async {
                Some(PeerRole::Guest)
            })
            .await
        }
    });
    let conn = wait_ok("qr_wrong connect", ep.connect(addr, QUIC_PAIR_SNI).unwrap())
        .await
        .unwrap();
    let (mut send, mut recv) = wait_ok("qr_wrong open_bi", conn.open_bi()).await.unwrap();
    write_pair_frame(
        &mut send,
        &PairMessage {
            body: Some(pair_message::Body::QrRequest(proto::PairQrRequest {
                pairing_nonce: vec![0xAA; 16],
            })),
        },
    )
    .await;
    let reply = wait_ok("qr_wrong read reply", read_pair_frame(&mut recv)).await;
    assert!(matches!(
        reply.body,
        Some(pair_message::Body::Error(e)) if e.code == "INVALID_NONCE"
    ));
    assert!(matches!(
        wait_ok("qr_wrong server", server_wrong).await.unwrap(),
        Err(NetError::PairRejected {
            code: PairErrorCode::InvalidNonce,
            ..
        })
    ));

    // 2. Valid QR succeeds once, then replay fails immediately.
    let resp_ok = tokio::spawn({
        let coord = coord.clone();
        let mac_info = mac_info.clone();
        let pair_ep = pair_ep.clone();
        async move {
            let conn = pair_ep.accept_incoming().await.unwrap();
            handle_qr_pair_responder(&conn, &coord, &mac_info, |_, _, _| async {
                Some(PeerRole::Guest)
            })
            .await
        }
    });
    let _ = wait_ok(
        "qr_ok initiator",
        connect_pair_qr(&phone, addr, &decoded, &phone_info, |_, _, _| async {
            Some(PeerRole::Guest)
        }),
    )
    .await
    .unwrap();
    assert!(wait_ok("qr_ok responder", resp_ok).await.unwrap().is_ok());

    let resp_replay = tokio::spawn({
        let coord = coord.clone();
        let mac_info = mac_info.clone();
        let pair_ep = pair_ep.clone();
        async move {
            let conn = wait_ok("qr_replay accept", pair_ep.accept_incoming())
                .await
                .unwrap();
            handle_qr_pair_responder(&conn, &coord, &mac_info, |_, _, _| async {
                Some(PeerRole::Guest)
            })
            .await
        }
    });
    let replay = wait_ok(
        "qr_replay initiator",
        connect_pair_qr(&phone, addr, &decoded, &phone_info, |_, _, _| async {
            Some(PeerRole::Guest)
        }),
    )
    .await;
    assert!(matches!(
        replay,
        Err(NetError::PairRejected {
            code: PairErrorCode::Expired | PairErrorCode::InvalidNonce,
            ..
        })
    ));
    assert!(
        wait_ok("qr_replay responder", resp_replay)
            .await
            .unwrap()
            .is_err()
    );

    // 3. Monotonic TTL expiry rejects fresh URI past 120_000 ms.
    let offer2 = coord
        .open_qr(
            &mac_info,
            mac.cert_hash(),
            &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
            addr.port(),
        )
        .await
        .unwrap();
    let decoded2 = decode_qr_uri(&offer2.uri).unwrap();
    clock.advance(QR_TTL_MS);
    let resp_exp = tokio::spawn({
        let coord = coord.clone();
        let mac_info = mac_info.clone();
        let pair_ep = pair_ep.clone();
        async move {
            let conn = wait_ok("qr_exp accept", pair_ep.accept_incoming())
                .await
                .unwrap();
            handle_qr_pair_responder(&conn, &coord, &mac_info, |_, _, _| async {
                Some(PeerRole::Guest)
            })
            .await
        }
    });
    let expired = wait_ok(
        "qr_exp initiator",
        connect_pair_qr(&phone, addr, &decoded2, &phone_info, |_, _, _| async {
            Some(PeerRole::Guest)
        }),
    )
    .await;
    assert!(matches!(
        expired,
        Err(NetError::PairRejected {
            code: PairErrorCode::Expired,
            ..
        })
    ));
    assert!(
        wait_ok("qr_exp responder", resp_exp)
            .await
            .unwrap()
            .is_err()
    );

    ep.close(VarInt::from_u32(0), b"done");
    pair_ep.close();
}

#[tokio::test]
async fn mode_mismatch_between_qr_and_pin_rejected() {
    let mac = DeviceIdentity::generate().unwrap();
    let client = DeviceIdentity::generate().unwrap();
    let mac_info = device_info(&mac, "Mac", OsKind::Macos);
    let coord = Arc::new(PairingCoordinator::new());
    let pair_ep = Arc::new(
        PairingEndpoint::bind(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            0,
            mac.clone(),
            coord.clone(),
        )
        .unwrap(),
    );
    let addr = pair_ep.local_addr().unwrap();

    // Open QR mode, send PairPinPake -> MODE_MISMATCH.
    let _offer = coord
        .open_qr(
            &mac_info,
            mac.cert_hash(),
            &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
            addr.port(),
        )
        .await
        .unwrap();
    let ep = raw_pair_client_endpoint(build_pair_pin_client_config(&client).unwrap());
    let srv_qr = tokio::spawn({
        let coord = coord.clone();
        let mac_info = mac_info.clone();
        let pair_ep = pair_ep.clone();
        async move {
            let conn = pair_ep.accept_incoming().await.unwrap();
            handle_qr_pair_responder(&conn, &coord, &mac_info, |_, _, _| async {
                Some(PeerRole::Guest)
            })
            .await
        }
    });
    let conn = wait_ok("mode_qr connect", ep.connect(addr, QUIC_PAIR_SNI).unwrap())
        .await
        .unwrap();
    let (mut send, mut recv) = wait_ok("mode_qr open_bi", conn.open_bi()).await.unwrap();
    write_pair_frame(
        &mut send,
        &PairMessage {
            body: Some(pair_message::Body::Pake(proto::PairPinPake {
                message: vec![1; 33],
            })),
        },
    )
    .await;
    let reply = wait_ok("mode_qr reply", read_pair_frame(&mut recv)).await;
    assert!(matches!(
        reply.body,
        Some(pair_message::Body::Error(e)) if e.code == "MODE_MISMATCH"
    ));
    assert!(matches!(
        wait_ok("mode_qr server", srv_qr).await.unwrap(),
        Err(NetError::PairRejected {
            code: PairErrorCode::ModeMismatch,
            ..
        })
    ));

    // Switch to PIN mode, send PairQrRequest -> MODE_MISMATCH.
    let _pin = coord.open_pin().await.unwrap();
    let srv_pin = tokio::spawn({
        let coord = coord.clone();
        let mac_info = mac_info.clone();
        let mac_hash = mac.cert_hash();
        let pair_ep = pair_ep.clone();
        async move {
            let conn = wait_ok("mode_pin accept", pair_ep.accept_incoming())
                .await
                .unwrap();
            handle_pin_pair_responder(&conn, &coord, mac_hash, &mac_info, |_, _, _| async {
                Some(PeerRole::Guest)
            })
            .await
        }
    });
    let conn2 = wait_ok("mode_pin connect", ep.connect(addr, QUIC_PAIR_SNI).unwrap())
        .await
        .unwrap();
    let (mut send2, mut recv2) = wait_ok("mode_pin open_bi", conn2.open_bi()).await.unwrap();
    write_pair_frame(
        &mut send2,
        &PairMessage {
            body: Some(pair_message::Body::QrRequest(proto::PairQrRequest {
                pairing_nonce: vec![0; 16],
            })),
        },
    )
    .await;
    let reply2 = wait_ok("mode_pin reply", read_pair_frame(&mut recv2)).await;
    assert!(matches!(
        reply2.body,
        Some(pair_message::Body::Error(e)) if e.code == "MODE_MISMATCH"
    ));
    assert!(matches!(
        wait_ok("mode_pin server", srv_pin).await.unwrap(),
        Err(NetError::PairRejected {
            code: PairErrorCode::ModeMismatch,
            ..
        })
    ));

    ep.close(VarInt::from_u32(0), b"done");
    pair_ep.close();
}

#[tokio::test]
async fn pin_spake2_end_to_end_and_role_isolation() {
    let mac = DeviceIdentity::generate().unwrap();
    let linux = DeviceIdentity::generate().unwrap();
    let mac_info = device_info(&mac, "Mac", OsKind::Macos);
    let linux_info = device_info(&linux, "Linux", OsKind::Linux);
    let coord = Arc::new(PairingCoordinator::new());
    let pair_ep = Arc::new(
        PairingEndpoint::bind(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            0,
            mac.clone(),
            coord.clone(),
        )
        .unwrap(),
    );
    let addr = pair_ep.local_addr().unwrap();
    let pin = coord.open_pin().await.unwrap();

    let srv = tokio::spawn({
        let coord = coord.clone();
        let mac_info = mac_info.clone();
        let mac_hash = mac.cert_hash();
        let pair_ep = pair_ep.clone();
        async move {
            let conn = pair_ep.accept_incoming().await.unwrap();
            handle_pin_pair_responder(&conn, &coord, mac_hash, &mac_info, |_, _, _| async {
                Some(PeerRole::Guest)
            })
            .await
            .unwrap()
        }
    });

    let init_rec = wait_ok(
        "pin_e2e initiator",
        connect_pair_pin(&linux, addr, &pin, &linux_info, |_, _, _| async {
            Some(PeerRole::Own)
        }),
    )
    .await
    .unwrap();
    let resp_rec = wait_ok("pin_e2e responder", srv).await.unwrap();

    assert_eq!(resp_rec.local_role, PeerRole::Guest);
    assert_eq!(resp_rec.remote_assigned_role_hint, Some(PeerRole::Own));
    assert_eq!(init_rec.local_role, PeerRole::Own);
    assert_eq!(coord.mode().await, PairingMode::Idle);
    pair_ep.close();
}

#[tokio::test]
async fn pin_parallel_flood_serialized_and_locks_out_after_three_attempts() {
    let clock = ManualClock::new();
    let coord = Arc::new(PairingCoordinator::with_clock(clock.clone()));
    let mac = DeviceIdentity::generate().unwrap();
    let mac_info = device_info(&mac, "Mac", OsKind::Macos);
    let pair_ep = Arc::new(
        PairingEndpoint::bind(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            0,
            mac.clone(),
            coord.clone(),
        )
        .unwrap(),
    );
    let addr = pair_ep.local_addr().unwrap();
    let real_pin = coord.open_pin().await.unwrap();
    let wrong_pin = if real_pin.as_str() == "000000" {
        PairingPin::parse("111111").unwrap()
    } else {
        PairingPin::parse("000000").unwrap()
    };

    // Spawn responder loop accepting 10 concurrent hostile connections.
    let srv_ep = pair_ep.clone();
    let srv_coord = coord.clone();
    let srv_mac_hash = mac.cert_hash();
    let srv_mac_info = mac_info.clone();
    let srv_task = tokio::spawn(async move {
        for _ in 0..10 {
            let Ok(conn) = srv_ep.accept_incoming().await else {
                break;
            };
            let coord = srv_coord.clone();
            let info = srv_mac_info.clone();
            tokio::spawn(async move {
                let _ = handle_pin_pair_responder(
                    &conn,
                    &coord,
                    srv_mac_hash,
                    &info,
                    |_, _, _| async { Some(PeerRole::Guest) },
                )
                .await;
            });
        }
    });

    let mut handles = Vec::new();
    for _ in 0..10 {
        let wp = wrong_pin.clone();
        handles.push(tokio::spawn(async move {
            let attacker = DeviceIdentity::generate().unwrap();
            let info = device_info(&attacker, "Evil", OsKind::Linux);
            connect_pair_pin(&attacker, addr, &wp, &info, |_, _, _| async {
                Some(PeerRole::Own)
            })
            .await
        }));
    }

    let mut mismatch_count = 0usize;
    let mut busy_count = 0usize;
    let mut locked_count = 0usize;
    for h in handles {
        match wait_ok("pin_flood client", h).await.unwrap() {
            Err(NetError::PairRejected {
                code: PairErrorCode::PinMismatch,
                ..
            }) => mismatch_count += 1,
            Err(NetError::PairRejected {
                code: PairErrorCode::Busy,
                ..
            }) => busy_count += 1,
            Err(NetError::PairRejected {
                code: PairErrorCode::LockedOut,
                ..
            }) => locked_count += 1,
            other => panic!("unexpected result during wrong-PIN flood: {other:?}"),
        }
    }

    assert!(mismatch_count <= 2);
    assert!(mismatch_count + busy_count + locked_count == 10);

    // Finish exhausting any remaining attempts (at most 3 total across flood + drain).
    let mut drain_mismatches = 0usize;
    let mut drain_locked = 0usize;
    while !matches!(coord.mode().await, PairingMode::LockedOut { .. }) {
        let attacker = DeviceIdentity::generate().unwrap();
        let info = device_info(&attacker, "Evil", OsKind::Linux);
        let res = wait_ok(
            "pin_flood drain",
            connect_pair_pin(&attacker, addr, &wrong_pin, &info, |_, _, _| async {
                Some(PeerRole::Guest)
            }),
        )
        .await;
        match res {
            Err(NetError::PairRejected {
                code: PairErrorCode::PinMismatch,
                ..
            }) => drain_mismatches += 1,
            Err(NetError::PairRejected {
                code: PairErrorCode::LockedOut,
                ..
            }) => drain_locked += 1,
            other => panic!("unexpected result draining PIN attempts: {other:?}"),
        }
    }
    assert_eq!(mismatch_count + drain_mismatches, 2);
    assert!(locked_count + drain_locked >= 1);

    assert_eq!(
        coord.mode().await,
        PairingMode::LockedOut {
            until_ms: PIN_LOCKOUT_SCHEDULE_MS[0]
        }
    );
    pair_ep.close();
    let _ = wait_ok("pin_flood srv_task", srv_task).await;
}

#[tokio::test]
async fn pin_abort_on_last_attempt_still_locks_out() {
    let clock = ManualClock::new();
    let coord = Arc::new(PairingCoordinator::with_clock(clock.clone()));
    let mac = DeviceIdentity::generate().unwrap();
    let attacker = DeviceIdentity::generate().unwrap();
    let mac_info = device_info(&mac, "Mac", OsKind::Macos);
    let pair_ep = Arc::new(
        PairingEndpoint::bind(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            0,
            mac.clone(),
            coord.clone(),
        )
        .unwrap(),
    );
    let addr = pair_ep.local_addr().unwrap();
    let _pin = coord.open_pin().await.unwrap();

    let ep = raw_pair_client_endpoint(build_pair_pin_client_config(&attacker).unwrap());
    for attempt in 0..3 {
        let srv = tokio::spawn({
            let coord = coord.clone();
            let info = mac_info.clone();
            let hash = mac.cert_hash();
            let pair_ep = pair_ep.clone();
            async move {
                let conn = pair_ep.accept_incoming().await.unwrap();
                handle_pin_pair_responder(&conn, &coord, hash, &info, |_, _, _| async {
                    Some(PeerRole::Guest)
                })
                .await
            }
        });
        let conn = wait_ok(
            "pin_abort connect",
            ep.connect(addr, QUIC_PAIR_SNI).unwrap(),
        )
        .await
        .unwrap();
        let (mut send, mut recv) = wait_ok("pin_abort open_bi", conn.open_bi()).await.unwrap();
        let (_spake_state, init_pake_msg) = Spake2::<Ed25519Group>::start_a(
            &Password::new(b"000000"),
            &Identity::new(cc_net::pairing_pin::SPAKE2_ID_INIT),
            &Identity::new(cc_net::pairing_pin::SPAKE2_ID_RESP),
        );
        write_pair_frame(
            &mut send,
            &PairMessage {
                body: Some(pair_message::Body::Pake(proto::PairPinPake {
                    message: init_pake_msg,
                })),
            },
        )
        .await;
        // Wait for responder PAKE reply (attempt already decremented!), then abort socket!
        let reply = wait_ok("pin_abort pake reply", read_pair_frame(&mut recv)).await;
        assert!(matches!(reply.body, Some(pair_message::Body::Pake(_))));
        conn.close(VarInt::from_u32(0), b"abort");
        assert!(wait_ok("pin_abort server", srv).await.unwrap().is_err());
        if attempt < 2 {
            assert!(matches!(coord.mode().await, PairingMode::Pin { .. }));
        }
    }
    assert!(matches!(coord.mode().await, PairingMode::LockedOut { .. }));
    ep.close(VarInt::from_u32(0), b"done");
    pair_ep.close();
}

#[tokio::test]
async fn zero_rtt_disabled_datagrams_disabled_on_pair_and_alpn_sni_cert_isolation() {
    let mac = DeviceIdentity::generate().unwrap();
    let peer = DeviceIdentity::generate().unwrap();
    let rogue = DeviceIdentity::generate().unwrap();

    // 1. Pairing endpoint: 0-RTT off + datagrams disabled + wrong ALPN rejected.
    let coord = Arc::new(PairingCoordinator::new());
    let pair_ep = Arc::new(
        PairingEndpoint::bind(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            0,
            mac.clone(),
            coord.clone(),
        )
        .unwrap(),
    );
    let pair_addr = pair_ep.local_addr().unwrap();

    let ep_pin = raw_pair_client_endpoint(build_pair_pin_client_config(&peer).unwrap());
    let srv_accept = tokio::spawn({
        let pair_ep = pair_ep.clone();
        async move { pair_ep.accept_incoming().await }
    });
    let connecting = ep_pin.connect(pair_addr, QUIC_PAIR_SNI).unwrap();
    let connecting = match connecting.into_0rtt() {
        Ok(_) => panic!("0-RTT must be disabled on crossconnect-pair/1 client"),
        Err(c) => c,
    };
    let conn = wait_ok("zero_rtt pair connect", connecting).await.unwrap();
    let server_conn = wait_ok("zero_rtt srv_accept", srv_accept)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(conn.max_datagram_size(), None);
    assert!(conn.send_datagram(Bytes::from_static(b"hi")).is_err());
    assert!(
        server_conn
            .send_datagram(Bytes::from_static(b"hi"))
            .is_err()
    );
    conn.close(VarInt::from_u32(0), b"done");

    // 2. QR client rejects wrong server cert hash (MITM cert swap).
    let ep_qr_bad =
        raw_pair_client_endpoint(build_pair_qr_client_config(&peer, rogue.cert_hash()).unwrap());
    let srv_bad_qr = tokio::spawn({
        let pair_ep = pair_ep.clone();
        async move { pair_ep.accept_incoming().await }
    });
    assert!(
        wait_ok(
            "zero_rtt bad_qr connect",
            ep_qr_bad.connect(pair_addr, QUIC_PAIR_SNI).unwrap()
        )
        .await
        .is_err()
    );
    assert!(
        wait_ok("zero_rtt srv_bad_qr", srv_bad_qr)
            .await
            .unwrap()
            .is_err()
    );

    // 3. Wrong SNI rejected.
    let srv_bad_sni = tokio::spawn({
        let pair_ep = pair_ep.clone();
        async move { pair_ep.accept_incoming().await }
    });
    assert!(
        wait_ok(
            "zero_rtt bad_sni",
            ep_pin.connect(pair_addr, "evil.local").unwrap()
        )
        .await
        .is_err()
    );
    assert!(
        wait_ok("zero_rtt srv_bad_sni", srv_bad_sni)
            .await
            .unwrap()
            .is_err()
    );

    // 4. crossconnect/1 rejects unknown cert pre-parse AND rejects 0-RTT AND rejects crossconnect-pair/1 ALPN.
    let app_pins = TlsPinCache::new();
    let app_server = Arc::new(
        AppTransport::bind(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            0,
            mac.clone(),
            app_pins.clone(),
        )
        .unwrap(),
    );
    let app_addr = app_server.local_addr().unwrap();

    let rogue_pins = TlsPinCache::new();
    rogue_pins.upsert(mac.peer_id(), mac.cert_hash()).unwrap();
    let rogue_app =
        AppTransport::bind(IpAddr::V4(Ipv4Addr::LOCALHOST), 0, rogue, rogue_pins).unwrap();
    let srv_unknown = tokio::spawn({
        let app_server = app_server.clone();
        async move { app_server.accept_peer_once().await }
    });
    let rogue_res = wait_ok("zero_rtt rogue connect", rogue_app.connect_peer(app_addr)).await;
    assert_app_client_rejected("zero_rtt rogue alert", rogue_res).await;
    assert!(
        wait_ok("zero_rtt srv_unknown", srv_unknown)
            .await
            .unwrap()
            .is_err()
    );

    // Client also rejects unpinned server and 0-RTT is disabled.
    let peer_pins = TlsPinCache::new();
    let ep_app_cli = raw_pair_client_endpoint(build_app_client_config(&peer, peer_pins).unwrap());
    let srv_unpinned = tokio::spawn({
        let app_server = app_server.clone();
        async move { app_server.accept_peer_once().await }
    });
    let c0 = ep_app_cli.connect(app_addr, QUIC_PAIR_SNI).unwrap();
    let c0 = match c0.into_0rtt() {
        Ok(_) => panic!("0-RTT must be disabled on crossconnect/1 client"),
        Err(c) => c,
    };
    assert!(wait_ok("zero_rtt app_cli unpinned", c0).await.is_err());
    assert!(
        wait_ok("zero_rtt srv_unpinned", srv_unpinned)
            .await
            .unwrap()
            .is_err()
    );

    // Wrong ALPN (crossconnect-pair/1 to crossconnect/1 server) rejected.
    let srv_wrong_alpn = tokio::spawn({
        let app_server = app_server.clone();
        async move { app_server.accept_peer_once().await }
    });
    assert!(
        wait_ok(
            "zero_rtt wrong_alpn",
            ep_pin.connect(app_addr, QUIC_PAIR_SNI).unwrap()
        )
        .await
        .is_err()
    );
    assert!(
        wait_ok("zero_rtt srv_wrong_alpn", srv_wrong_alpn)
            .await
            .unwrap()
            .is_err()
    );

    // Verify QUIC_ALPN_PAIR constant is strictly separate.
    assert_eq!(QUIC_ALPN_PAIR, b"crossconnect-pair/1");

    // Server refuses non-Ed25519 (ECDSA P-256) client certificate.
    let ecdsa_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let ecdsa_cert = rcgen::CertificateParams::default()
        .self_signed(&ecdsa_key)
        .unwrap();
    let ecdsa_tls = rustls::ClientConfig::builder_with_provider(Arc::new(
        #[allow(deprecated)]
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .dangerous()
    .with_custom_certificate_verifier(Arc::new(AcceptAnyForTest))
    .with_client_auth_cert(
        vec![rustls::pki_types::CertificateDer::from(
            ecdsa_cert.der().to_vec(),
        )],
        rustls::pki_types::PrivateKeyDer::Pkcs8(rustls::pki_types::PrivatePkcs8KeyDer::from(
            ecdsa_key.serialize_der(),
        )),
    )
    .unwrap();
    let mut ecdsa_tls = ecdsa_tls;
    ecdsa_tls.alpn_protocols = vec![QUIC_ALPN_PAIR.to_vec()];
    let ecdsa_cfg = ClientConfig::new(Arc::new(
        quinn::crypto::rustls::QuicClientConfig::try_from(ecdsa_tls).unwrap(),
    ));
    let ep_ecdsa = raw_pair_client_endpoint(ecdsa_cfg);
    let srv_ecdsa = tokio::spawn({
        let pair_ep = pair_ep.clone();
        async move { pair_ep.accept_incoming().await }
    });
    let ecdsa_res = wait_ok(
        "zero_rtt ecdsa rejected",
        ep_ecdsa.connect(pair_addr, QUIC_PAIR_SNI).unwrap(),
    )
    .await;
    assert_tls_client_rejected("zero_rtt ecdsa alert", ecdsa_res).await;
    assert!(
        wait_ok("zero_rtt srv_ecdsa", srv_ecdsa)
            .await
            .unwrap()
            .is_err()
    );

    // Keep unused import check clean by exercising build_app_server_config once.
    assert!(build_app_server_config(&mac, app_pins).is_ok());

    ep_pin.close(VarInt::from_u32(0), b"done");
    ep_qr_bad.close(VarInt::from_u32(0), b"done");
    ep_app_cli.close(VarInt::from_u32(0), b"done");
    ep_ecdsa.close(VarInt::from_u32(0), b"done");
    rogue_app.close();
    app_server.close();
    pair_ep.close();
}

#[tokio::test]
async fn hostile_streams_oversized_frames_and_malformed_datagrams_rejected() {
    let a = DeviceIdentity::generate().unwrap();
    let b = DeviceIdentity::generate().unwrap();
    let a_pins = TlsPinCache::new();
    a_pins.upsert(b.peer_id(), b.cert_hash()).unwrap();
    let b_pins = TlsPinCache::new();
    b_pins.upsert(a.peer_id(), a.cert_hash()).unwrap();

    let srv = AppTransport::bind(IpAddr::V4(Ipv4Addr::LOCALHOST), 0, a, a_pins).unwrap();
    let cli = AppTransport::bind(IpAddr::V4(Ipv4Addr::LOCALHOST), 0, b, b_pins).unwrap();
    let addr = srv.local_addr().unwrap();

    let srv_task = tokio::spawn(async move {
        let peer = srv.accept_peer_once().await.unwrap();
        // Accept 3 hostile streams in any QUIC delivery order.
        let mut rejected_streams = 0usize;
        let mut oversized_control = 0usize;
        for _ in 0..3 {
            match peer.accept_stream().await {
                Err(_) => rejected_streams += 1,
                Ok((StreamKind::Control, mut send, mut recv)) => {
                    assert!(
                        peer.handle_control_once(&mut send, &mut recv)
                            .await
                            .is_err()
                    );
                    oversized_control += 1;
                }
                Ok((other, _, _)) => panic!("unexpected accepted stream kind: {other:?}"),
            }
        }
        assert_eq!(rejected_streams, 2);
        assert_eq!(oversized_control, 1);
        // 4. Malformed datagram rejected cleanly.
        assert!(peer.recv_datagram().await.is_err());
        srv
    });

    let cpeer = cli.connect_peer(addr).await.unwrap();
    // Keep hostile streams open while awaiting server STOP_SENDING / RESET_STREAM(ERR_PROTOCOL_VIOLATION).
    // 1. Send StreamKind::Pairing byte raw.
    let (mut s1, mut r1) = cpeer.connection().open_bi().await.unwrap();
    s1.write_all(&[StreamKind::Pairing.as_u8()]).await.unwrap();
    assert_eq!(
        wait_ok("hostile s1 stopped", s1.stopped()).await.unwrap(),
        Some(VarInt::from_u32(ERR_PROTOCOL_VIOLATION))
    );
    assert_eq!(
        wait_ok("hostile r1 reset", r1.read_chunk(16, true)).await,
        Err(quinn::ReadError::Reset(VarInt::from_u32(
            ERR_PROTOCOL_VIOLATION
        )))
    );
    // 2. Send unknown StreamKind 0xFF.
    let (mut s2, mut r2) = cpeer.connection().open_bi().await.unwrap();
    s2.write_all(&[0xFF]).await.unwrap();
    assert_eq!(
        wait_ok("hostile s2 stopped", s2.stopped()).await.unwrap(),
        Some(VarInt::from_u32(ERR_PROTOCOL_VIOLATION))
    );
    assert_eq!(
        wait_ok("hostile r2 reset", r2.read_chunk(16, true)).await,
        Err(quinn::ReadError::Reset(VarInt::from_u32(
            ERR_PROTOCOL_VIOLATION
        )))
    );
    // 3. Send oversized FrameLen header 0xFFFFFFFF on Control stream.
    let (mut s3, mut r3) = cpeer.open_stream(StreamKind::Control).await.unwrap();
    s3.write_all(&0xFFFF_FFFFu32.to_be_bytes()).await.unwrap();
    assert_eq!(
        wait_ok("hostile s3 stopped", s3.stopped()).await.unwrap(),
        Some(VarInt::from_u32(ERR_PROTOCOL_VIOLATION))
    );
    assert_eq!(
        wait_ok("hostile r3 reset", r3.read_chunk(16, true)).await,
        Err(quinn::ReadError::Reset(VarInt::from_u32(
            ERR_PROTOCOL_VIOLATION
        )))
    );
    // 4. Send invalid datagram header byte.
    cpeer
        .connection()
        .send_datagram(Bytes::from_static(&[0xFF, 0x00, 0x01]))
        .unwrap();

    let srv = wait_ok("hostile srv_task", srv_task).await.unwrap();
    assert!(cpeer.open_stream(StreamKind::Pairing).await.is_err());
    cpeer.close_graceful();
    cli.close();
    srv.close();
}

#[tokio::test]
async fn pin_malformed_pake_rejected_before_reply_and_consumes_attempt() {
    let clock = ManualClock::new();
    let coord = Arc::new(PairingCoordinator::with_clock(clock));
    let mac = DeviceIdentity::generate().unwrap();
    let attacker = DeviceIdentity::generate().unwrap();
    let mac_info = device_info(&mac, "SecretMac", OsKind::Macos);
    let pair_ep = Arc::new(
        PairingEndpoint::bind(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            0,
            mac.clone(),
            coord.clone(),
        )
        .unwrap(),
    );
    let addr = pair_ep.local_addr().unwrap();
    let _pin = coord.open_pin().await.unwrap();

    let ep = raw_pair_client_endpoint(build_pair_pin_client_config(&attacker).unwrap());
    let srv = tokio::spawn({
        let coord = coord.clone();
        let info = mac_info.clone();
        let hash = mac.cert_hash();
        let pair_ep = pair_ep.clone();
        async move {
            let conn = wait_ok("pin_malformed accept", pair_ep.accept_incoming())
                .await
                .unwrap();
            handle_pin_pair_responder(&conn, &coord, hash, &info, |_, _, _| async {
                Some(PeerRole::Guest)
            })
            .await
        }
    });
    let conn = wait_ok(
        "pin_malformed connect",
        ep.connect(addr, QUIC_PAIR_SNI).unwrap(),
    )
    .await
    .unwrap();
    let (mut send, mut recv) = wait_ok("pin_malformed open_bi", conn.open_bi())
        .await
        .unwrap();
    write_pair_frame(
        &mut send,
        &PairMessage {
            body: Some(pair_message::Body::Pake(proto::PairPinPake {
                message: vec![0x01; 33],
            })),
        },
    )
    .await;
    let reply = wait_ok("pin_malformed reply", read_pair_frame(&mut recv)).await;
    assert!(matches!(
        reply.body,
        Some(pair_message::Body::Error(e)) if e.code == "PIN_MISMATCH" && e.attempts_remaining == 2
    ));
    assert!(matches!(
        wait_ok("pin_malformed server", srv).await.unwrap(),
        Err(NetError::PairRejected {
            code: PairErrorCode::PinMismatch,
            attempts_remaining: 2,
            ..
        })
    ));
    assert!(matches!(
        coord.mode().await,
        PairingMode::Pin {
            attempts_remaining: 2,
            in_flight: false,
            ..
        }
    ));

    ep.close(VarInt::from_u32(0), b"done");
    pair_ep.close();
}

#[tokio::test]
async fn server_rejects_wrong_sni_even_with_permissive_client() {
    let mac = DeviceIdentity::generate().unwrap();
    let peer = DeviceIdentity::generate().unwrap();
    let pins = TlsPinCache::new();
    pins.upsert(peer.peer_id(), peer.cert_hash()).unwrap();
    let app_srv =
        Arc::new(AppTransport::bind(IpAddr::V4(Ipv4Addr::LOCALHOST), 0, mac, pins).unwrap());
    let addr = app_srv.local_addr().unwrap();

    let mut tls = rustls::ClientConfig::builder_with_provider(Arc::new(
        #[allow(deprecated)]
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .dangerous()
    .with_custom_certificate_verifier(Arc::new(AcceptAnyForTest))
    .with_client_auth_cert(peer.rustls_cert_chain(), peer.rustls_private_key())
    .unwrap();
    tls.alpn_protocols = vec![cc_protocol::QUIC_ALPN_APP.to_vec()];
    let cfg = ClientConfig::new(Arc::new(
        quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap(),
    ));
    let ep = raw_pair_client_endpoint(cfg);
    let srv_task = tokio::spawn({
        let app_srv = app_srv.clone();
        async move { app_srv.accept_peer_once().await }
    });
    let conn_res = wait_ok(
        "bad_sni_srv connect",
        ep.connect(addr, "evil.local").unwrap(),
    )
    .await;
    assert_tls_client_rejected("bad_sni_srv alert", conn_res).await;
    assert!(
        wait_ok("bad_sni_srv server", srv_task)
            .await
            .unwrap()
            .is_err()
    );
    ep.close(VarInt::from_u32(0), b"done");
    app_srv.close();
}

#[tokio::test]
async fn tls13_resumption_and_server_zero_rtt_rejected_after_revoke() {
    let mac = DeviceIdentity::generate().unwrap();
    let peer = DeviceIdentity::generate().unwrap();
    let pins = TlsPinCache::new();
    pins.upsert(peer.peer_id(), peer.cert_hash()).unwrap();
    let app_srv =
        Arc::new(AppTransport::bind(IpAddr::V4(Ipv4Addr::LOCALHOST), 0, mac, pins).unwrap());
    let addr = app_srv.local_addr().unwrap();

    // Aggressive client enables both TLS 1.3 resumption and 0-RTT early data.
    let mut tls = rustls::ClientConfig::builder_with_provider(Arc::new(
        #[allow(deprecated)]
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .dangerous()
    .with_custom_certificate_verifier(Arc::new(AcceptAnyForTest))
    .with_client_auth_cert(peer.rustls_cert_chain(), peer.rustls_private_key())
    .unwrap();
    tls.alpn_protocols = vec![cc_protocol::QUIC_ALPN_APP.to_vec()];
    tls.resumption = rustls::client::Resumption::in_memory_sessions(16);
    tls.enable_early_data = true;
    let cfg = ClientConfig::new(Arc::new(
        quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap(),
    ));
    let ep = raw_pair_client_endpoint(cfg);

    let srv1 = tokio::spawn({
        let app_srv = app_srv.clone();
        async move { app_srv.accept_peer_once().await.unwrap() }
    });
    let conn1 = wait_ok("resump conn1", ep.connect(addr, QUIC_PAIR_SNI).unwrap())
        .await
        .unwrap();
    let srv_peer1 = wait_ok("resump srv1", srv1).await.unwrap();
    conn1.close(VarInt::from_u32(0), b"bye");
    let _ = wait_ok("resump srv1 closed", srv_peer1.connection().closed()).await;

    // Revoke peer; aggressive client tries 0-RTT / resumed reconnect.
    app_srv.revoke_peer(peer.peer_id()).unwrap();

    let srv2 = tokio::spawn({
        let app_srv = app_srv.clone();
        async move { app_srv.accept_peer_once().await }
    });
    let connecting2 = ep.connect(addr, QUIC_PAIR_SNI).unwrap();
    let conn_res = match connecting2.into_0rtt() {
        Ok((_c, _zero_rtt)) => panic!("server must never issue 0-RTT tickets"),
        Err(c) => wait_ok("resump conn2", c).await,
    };
    assert_tls_client_rejected("resump conn2 alert", conn_res).await;
    assert!(wait_ok("resump srv2", srv2).await.unwrap().is_err());

    ep.close(VarInt::from_u32(0), b"done");
    app_srv.close();
}

#[tokio::test]
async fn pin_valid_mac_on_last_attempt_user_reject_and_ttl_expiry_do_not_lock_out() {
    let clock = ManualClock::new();
    let coord = Arc::new(PairingCoordinator::with_clock(clock.clone()));
    let mac = DeviceIdentity::generate().unwrap();
    let peer = DeviceIdentity::generate().unwrap();
    let mac_info = device_info(&mac, "Mac", OsKind::Macos);
    let peer_info = device_info(&peer, "Linux", OsKind::Linux);
    let pair_ep = Arc::new(
        PairingEndpoint::bind(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            0,
            mac.clone(),
            coord.clone(),
        )
        .unwrap(),
    );
    let addr = pair_ep.local_addr().unwrap();
    let pin = coord.open_pin().await.unwrap();
    let wrong_pin = if pin.as_str() == "000000" {
        PairingPin::parse("111111").unwrap()
    } else {
        PairingPin::parse("000000").unwrap()
    };

    // Burn 2 attempts so only 1 remains.
    for _ in 0..2 {
        let srv = tokio::spawn({
            let coord = coord.clone();
            let info = mac_info.clone();
            let hash = mac.cert_hash();
            let pair_ep = pair_ep.clone();
            async move {
                let conn = wait_ok("burn accept", pair_ep.accept_incoming())
                    .await
                    .unwrap();
                handle_pin_pair_responder(&conn, &coord, hash, &info, |_, _, _| async {
                    Some(PeerRole::Guest)
                })
                .await
            }
        });
        let res = wait_ok(
            "burn init",
            connect_pair_pin(&peer, addr, &wrong_pin, &peer_info, |_, _, _| async {
                Some(PeerRole::Guest)
            }),
        )
        .await;
        assert!(matches!(
            res,
            Err(NetError::PairRejected {
                code: PairErrorCode::PinMismatch,
                ..
            })
        ));
        assert!(wait_ok("burn srv", srv).await.unwrap().is_err());
    }

    // Attempt 3: valid PIN + mutual MAC passes, responder user clicks Reject.
    let srv_rej = tokio::spawn({
        let coord = coord.clone();
        let info = mac_info.clone();
        let hash = mac.cert_hash();
        let pair_ep = pair_ep.clone();
        async move {
            let conn = wait_ok("last_ok accept", pair_ep.accept_incoming())
                .await
                .unwrap();
            handle_pin_pair_responder(&conn, &coord, hash, &info, |_, _, _| async { None }).await
        }
    });
    let init_rej = wait_ok(
        "last_ok init",
        connect_pair_pin(&peer, addr, &pin, &peer_info, |_, _, _| async {
            Some(PeerRole::Guest)
        }),
    )
    .await;
    assert!(matches!(
        init_rej,
        Err(NetError::PairRejected {
            code: PairErrorCode::Rejected,
            ..
        })
    ));
    assert!(matches!(
        wait_ok("last_ok srv", srv_rej).await.unwrap(),
        Err(NetError::PairRejected {
            code: PairErrorCode::Rejected,
            ..
        })
    ));
    assert_eq!(coord.mode().await, PairingMode::Idle);

    // Repeat: burn 2 attempts, attempt 3 valid MAC, advance clock past 90s while user approves ->
    // responder returns Ok AND coordinator stays Idle (never silently LockedOut!).
    let pin2 = coord.open_pin().await.unwrap();
    let wrong_pin2 = if pin2.as_str() == "000000" {
        PairingPin::parse("111111").unwrap()
    } else {
        PairingPin::parse("000000").unwrap()
    };
    for _ in 0..2 {
        let srv = tokio::spawn({
            let coord = coord.clone();
            let info = mac_info.clone();
            let hash = mac.cert_hash();
            let pair_ep = pair_ep.clone();
            async move {
                let conn = wait_ok("burn2 accept", pair_ep.accept_incoming())
                    .await
                    .unwrap();
                handle_pin_pair_responder(&conn, &coord, hash, &info, |_, _, _| async {
                    Some(PeerRole::Guest)
                })
                .await
            }
        });
        let _ = wait_ok(
            "burn2 init",
            connect_pair_pin(&peer, addr, &wrong_pin2, &peer_info, |_, _, _| async {
                Some(PeerRole::Guest)
            }),
        )
        .await;
        let _ = wait_ok("burn2 srv", srv).await;
    }
    let srv_ttl = tokio::spawn({
        let coord = coord.clone();
        let clock = clock.clone();
        let info = mac_info.clone();
        let hash = mac.cert_hash();
        let pair_ep = pair_ep.clone();
        async move {
            let conn = wait_ok("ttl accept", pair_ep.accept_incoming())
                .await
                .unwrap();
            handle_pin_pair_responder(&conn, &coord, hash, &info, |_, _, _| async move {
                clock.advance(cc_protocol::state::PIN_TTL_MS);
                Some(PeerRole::Guest)
            })
            .await
        }
    });
    let init_ttl = wait_ok(
        "ttl init",
        connect_pair_pin(&peer, addr, &pin2, &peer_info, |_, _, _| async {
            Some(PeerRole::Guest)
        }),
    )
    .await;
    assert!(init_ttl.is_ok());
    assert!(wait_ok("ttl srv", srv_ttl).await.unwrap().is_ok());
    assert_eq!(coord.mode().await, PairingMode::Idle);

    pair_ep.close();
}

#[tokio::test]
async fn pin_zero_pake_and_wrong_pin_leak_no_device_info_and_pair_stream_limits() {
    let clock = ManualClock::new();
    let coord = Arc::new(PairingCoordinator::with_clock(clock));
    let mac = DeviceIdentity::generate().unwrap();
    let peer = DeviceIdentity::generate().unwrap();
    let mac_info = device_info(&mac, "SecretMac", OsKind::Macos);
    let pair_ep = Arc::new(
        PairingEndpoint::bind(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            0,
            mac.clone(),
            coord.clone(),
        )
        .unwrap(),
    );
    let addr = pair_ep.local_addr().unwrap();
    let pin = coord.open_pin().await.unwrap();
    let wrong = if pin.as_str() == "000000" {
        "111111"
    } else {
        "000000"
    };

    let ep = raw_pair_client_endpoint(build_pair_pin_client_config(&peer).unwrap());

    // 1. All-zero 33-byte PAKE message rejected prior to reply and consumes 1 attempt.
    let srv_zero = tokio::spawn({
        let coord = coord.clone();
        let info = mac_info.clone();
        let hash = mac.cert_hash();
        let pair_ep = pair_ep.clone();
        async move {
            let conn = wait_ok("zero_pake accept", pair_ep.accept_incoming())
                .await
                .unwrap();
            handle_pin_pair_responder(&conn, &coord, hash, &info, |_, _, _| async {
                Some(PeerRole::Guest)
            })
            .await
        }
    });
    let conn = wait_ok("zero_pake conn", ep.connect(addr, QUIC_PAIR_SNI).unwrap())
        .await
        .unwrap();
    // Verify unidirectional stream is forbidden by max_concurrent_uni_streams = 0.
    assert!(
        tokio::time::timeout(Duration::from_millis(200), conn.open_uni())
            .await
            .is_err()
    );
    let (mut send, mut recv) = wait_ok("zero_pake open_bi", conn.open_bi()).await.unwrap();
    // Second concurrent bidi stream must block under max_concurrent_bidi_streams = 1.
    assert!(
        tokio::time::timeout(Duration::from_millis(200), conn.open_bi())
            .await
            .is_err()
    );
    write_pair_frame(
        &mut send,
        &PairMessage {
            body: Some(pair_message::Body::Pake(proto::PairPinPake {
                message: vec![0x00; 33],
            })),
        },
    )
    .await;
    let reply = wait_ok("zero_pake reply", read_pair_frame(&mut recv)).await;
    assert!(matches!(
        reply.body,
        Some(pair_message::Body::Error(e)) if e.code == "PIN_MISMATCH" && e.attempts_remaining == 2
    ));
    let _ = wait_ok("zero_pake srv", srv_zero).await;
    conn.close(VarInt::from_u32(0), b"done");

    // 2. Real wrong-PIN SPAKE2 exchange yields PairError (never DeviceInfo) and consumes attempt.
    let srv_wrong = tokio::spawn({
        let coord = coord.clone();
        let info = mac_info.clone();
        let hash = mac.cert_hash();
        let pair_ep = pair_ep.clone();
        async move {
            let conn = wait_ok("wrong_pin accept", pair_ep.accept_incoming())
                .await
                .unwrap();
            handle_pin_pair_responder(&conn, &coord, hash, &info, |_, _, _| async {
                Some(PeerRole::Guest)
            })
            .await
        }
    });
    let conn2 = wait_ok("wrong_pin conn", ep.connect(addr, QUIC_PAIR_SNI).unwrap())
        .await
        .unwrap();
    let (mut send2, mut recv2) = wait_ok("wrong_pin open_bi", conn2.open_bi()).await.unwrap();
    let (_st, init_msg) = Spake2::<Ed25519Group>::start_a(
        &Password::new(wrong.as_bytes()),
        &Identity::new(cc_net::pairing_pin::SPAKE2_ID_INIT),
        &Identity::new(cc_net::pairing_pin::SPAKE2_ID_RESP),
    );
    write_pair_frame(
        &mut send2,
        &PairMessage {
            body: Some(pair_message::Body::Pake(proto::PairPinPake {
                message: init_msg,
            })),
        },
    )
    .await;
    let pake_reply = wait_ok("wrong_pin pake", read_pair_frame(&mut recv2)).await;
    assert!(matches!(pake_reply.body, Some(pair_message::Body::Pake(_))));
    let mut bad_confirm = bytes::BytesMut::new();
    encode_frame(
        StreamKind::Pairing,
        &PairMessage {
            body: Some(pair_message::Body::PinConfirm(proto::PairPinConfirm {
                mac: vec![0x55; 32],
            })),
        },
        &mut bad_confirm,
    )
    .unwrap();
    send2.write_all(&bad_confirm).await.unwrap();
    let err_reply = wait_ok("wrong_pin err", read_pair_frame(&mut recv2)).await;
    assert!(matches!(
        err_reply.body,
        Some(pair_message::Body::Error(e)) if e.code == "PIN_MISMATCH" && e.attempts_remaining == 1
    ));
    let _ = wait_ok("wrong_pin srv", srv_wrong).await;
    conn2.close(VarInt::from_u32(0), b"done");

    // 3. Sending wrong message variant (PairQrRequest) after PairPinPake consumes final attempt -> LOCKED_OUT.
    let srv_bad_conf = tokio::spawn({
        let coord = coord.clone();
        let info = mac_info.clone();
        let hash = mac.cert_hash();
        let pair_ep = pair_ep.clone();
        async move {
            let conn = wait_ok("bad_conf accept", pair_ep.accept_incoming())
                .await
                .unwrap();
            handle_pin_pair_responder(&conn, &coord, hash, &info, |_, _, _| async {
                Some(PeerRole::Guest)
            })
            .await
        }
    });
    let conn3 = wait_ok("bad_conf conn", ep.connect(addr, QUIC_PAIR_SNI).unwrap())
        .await
        .unwrap();
    let (mut send3, mut recv3) = wait_ok("bad_conf open_bi", conn3.open_bi()).await.unwrap();
    let (_st3, init_msg3) = Spake2::<Ed25519Group>::start_a(
        &Password::new(wrong.as_bytes()),
        &Identity::new(cc_net::pairing_pin::SPAKE2_ID_INIT),
        &Identity::new(cc_net::pairing_pin::SPAKE2_ID_RESP),
    );
    write_pair_frame(
        &mut send3,
        &PairMessage {
            body: Some(pair_message::Body::Pake(proto::PairPinPake {
                message: init_msg3,
            })),
        },
    )
    .await;
    let pake_reply3 = wait_ok("bad_conf pake", read_pair_frame(&mut recv3)).await;
    assert!(matches!(
        pake_reply3.body,
        Some(pair_message::Body::Pake(_))
    ));
    let mut wrong_var = bytes::BytesMut::new();
    encode_frame(
        StreamKind::Pairing,
        &PairMessage {
            body: Some(pair_message::Body::QrRequest(proto::PairQrRequest {
                pairing_nonce: vec![0x99; 16],
            })),
        },
        &mut wrong_var,
    )
    .unwrap();
    send3.write_all(&wrong_var).await.unwrap();
    let err_reply3 = wait_ok("bad_conf err", read_pair_frame(&mut recv3)).await;
    assert!(matches!(
        err_reply3.body,
        Some(pair_message::Body::Error(e)) if e.code == "LOCKED_OUT" && e.attempts_remaining == 0
    ));
    let _ = wait_ok("bad_conf srv", srv_bad_conf).await;
    assert!(matches!(coord.mode().await, PairingMode::LockedOut { .. }));

    conn3.close(VarInt::from_u32(0), b"done");
    ep.close(VarInt::from_u32(0), b"done");
    pair_ep.close();
}

#[tokio::test]
async fn pair_rejects_control_stream_oversized_frame_and_spoofed_device_info_peer_id() {
    let mac = DeviceIdentity::generate().unwrap();
    let peer = DeviceIdentity::generate().unwrap();
    let rogue = DeviceIdentity::generate().unwrap();
    let mac_info = device_info(&mac, "Mac", OsKind::Macos);
    let coord = Arc::new(PairingCoordinator::new());
    let pair_ep = Arc::new(
        PairingEndpoint::bind(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            0,
            mac.clone(),
            coord.clone(),
        )
        .unwrap(),
    );
    let addr = pair_ep.local_addr().unwrap();
    let offer = coord
        .open_qr(
            &mac_info,
            mac.cert_hash(),
            &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
            addr.port(),
        )
        .await
        .unwrap();
    let decoded = decode_qr_uri(&offer.uri).unwrap();
    let ep = raw_pair_client_endpoint(build_pair_qr_client_config(&peer, mac.cert_hash()).unwrap());

    // 1. StreamKind::Control on crossconnect-pair/1 rejected with PairError::Rejected.
    let srv_ctrl = tokio::spawn({
        let coord = coord.clone();
        let info = mac_info.clone();
        let pair_ep = pair_ep.clone();
        async move {
            let conn = wait_ok("pair_ctrl accept", pair_ep.accept_incoming())
                .await
                .unwrap();
            handle_qr_pair_responder(&conn, &coord, &info, |_, _, _| async {
                Some(PeerRole::Guest)
            })
            .await
        }
    });
    let conn1 = wait_ok("pair_ctrl conn", ep.connect(addr, QUIC_PAIR_SNI).unwrap())
        .await
        .unwrap();
    let (mut s1, mut r1) = wait_ok("pair_ctrl open_bi", conn1.open_bi()).await.unwrap();
    s1.write_all(&[StreamKind::Control.as_u8()]).await.unwrap();
    let ctrl_reply = wait_ok("pair_ctrl reply", read_pair_frame(&mut r1)).await;
    assert!(matches!(
        ctrl_reply.body,
        Some(pair_message::Body::Error(e)) if e.code == "REJECTED"
    ));
    assert!(wait_ok("pair_ctrl srv", srv_ctrl).await.unwrap().is_err());
    conn1.close(VarInt::from_u32(0), b"done");

    // 2. Oversized frame length on crossconnect-pair/1 stopped with ERR_PROTOCOL_VIOLATION.
    let srv_big = tokio::spawn({
        let coord = coord.clone();
        let info = mac_info.clone();
        let pair_ep = pair_ep.clone();
        async move {
            let conn = wait_ok("pair_big accept", pair_ep.accept_incoming())
                .await
                .unwrap();
            handle_qr_pair_responder(&conn, &coord, &info, |_, _, _| async {
                Some(PeerRole::Guest)
            })
            .await
        }
    });
    let conn2 = wait_ok("pair_big conn", ep.connect(addr, QUIC_PAIR_SNI).unwrap())
        .await
        .unwrap();
    let (mut s2, _) = wait_ok("pair_big open_bi", conn2.open_bi()).await.unwrap();
    let mut header = [0u8; 5];
    header[0] = StreamKind::Pairing.as_u8();
    header[1..].copy_from_slice(&0xFFFF_FFFFu32.to_be_bytes());
    s2.write_all(&header).await.unwrap();
    let stopped_res = wait_ok("pair_big stopped", s2.stopped()).await;
    assert!(
        matches!(
            stopped_res,
            Ok(Some(code)) if code == VarInt::from_u32(ERR_PROTOCOL_VIOLATION)
        ) || matches!(
            stopped_res,
            Err(quinn::StoppedError::ConnectionLost(
                quinn::ConnectionError::ApplicationClosed(ref f)
            )) if f.error_code == VarInt::from_u32(ERR_PROTOCOL_VIOLATION)
        ),
        "expected ERR_PROTOCOL_VIOLATION on oversized pair frame, got {stopped_res:?}"
    );
    assert!(wait_ok("pair_big srv", srv_big).await.unwrap().is_err());
    conn2.close(VarInt::from_u32(0), b"done");

    // 3. Spoofed DeviceInfo.peer_id in PairConfirm rejected even after valid QR nonce proof.
    let srv_spoof = tokio::spawn({
        let coord = coord.clone();
        let info = mac_info.clone();
        let pair_ep = pair_ep.clone();
        async move {
            let conn = wait_ok("pair_spoof accept", pair_ep.accept_incoming())
                .await
                .unwrap();
            handle_qr_pair_responder(&conn, &coord, &info, |_, _, _| async {
                Some(PeerRole::Guest)
            })
            .await
        }
    });
    let spoofed_info = device_info(&rogue, "Spoofed", OsKind::Android);
    let init_spoof = wait_ok(
        "pair_spoof init",
        connect_pair_qr(&peer, addr, &decoded, &spoofed_info, |_, _, _| async {
            Some(PeerRole::Guest)
        }),
    )
    .await;
    assert!(init_spoof.is_err());
    assert!(matches!(
        wait_ok("pair_spoof srv", srv_spoof).await.unwrap(),
        Err(NetError::Pairing(_))
    ));
    assert_eq!(coord.mode().await, PairingMode::Idle);

    ep.close(VarInt::from_u32(0), b"done");
    pair_ep.close();
}

#[tokio::test]
async fn concurrent_revoke_during_handshakes_never_admits_revoked_peer() {
    let mac = DeviceIdentity::generate().unwrap();
    let phone = DeviceIdentity::generate().unwrap();
    let mac_pins = TlsPinCache::new();
    mac_pins.upsert(phone.peer_id(), phone.cert_hash()).unwrap();
    let phone_pins = TlsPinCache::new();
    phone_pins.upsert(mac.peer_id(), mac.cert_hash()).unwrap();

    let mac_app =
        Arc::new(AppTransport::bind(IpAddr::V4(Ipv4Addr::LOCALHOST), 0, mac, mac_pins).unwrap());
    let phone_app = Arc::new(
        AppTransport::bind(IpAddr::V4(Ipv4Addr::LOCALHOST), 0, phone, phone_pins).unwrap(),
    );
    let addr = mac_app.local_addr().unwrap();
    let target_peer = phone_app.identity().peer_id();

    let srv = tokio::spawn({
        let mac_app = mac_app.clone();
        async move {
            let mut accepted = Vec::new();
            for _ in 0..8 {
                if let Ok(Ok(conn)) =
                    tokio::time::timeout(Duration::from_millis(500), mac_app.accept_peer_once())
                        .await
                {
                    accepted.push(conn);
                }
            }
            accepted
        }
    });

    let mut clients = Vec::new();
    for i in 0..8 {
        let app = phone_app.clone();
        clients.push(tokio::spawn(async move {
            if i == 2 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            app.connect_peer(addr).await
        }));
    }

    // Revoke mid-storm!
    tokio::time::sleep(Duration::from_millis(5)).await;
    let _ = mac_app.revoke_peer(target_peer).unwrap();
    assert!(!mac_app.pins().contains_peer(target_peer));
    assert_eq!(mac_app.active_connection_count(target_peer), 0);

    let accepted = wait_ok("race srv", srv).await.unwrap();
    for c in clients {
        if let Ok(peer) = wait_ok("race cli", c).await.unwrap() {
            let close_err = wait_ok("race cli closed", peer.connection().closed()).await;
            assert!(
                matches!(
                    close_err,
                    quinn::ConnectionError::ApplicationClosed(ref f)
                        if f.error_code == VarInt::from_u32(ERR_PEER_REVOKED)
                ) || matches!(close_err, quinn::ConnectionError::ConnectionClosed(_)),
                "client connection survived revoke: {close_err:?}"
            );
        }
    }
    // Every connection admitted on the server before revoke must have been closed locally.
    for peer in accepted {
        assert!(
            matches!(
                peer.connection().close_reason(),
                Some(quinn::ConnectionError::LocallyClosed)
            ),
            "admitted server connection survived revoke: {:?}",
            peer.connection().close_reason()
        );
    }
    assert_eq!(mac_app.active_connection_count(target_peer), 0);

    // Subsequent reconnect must fail in TLS (never ApplicationClosed(ERR_PEER_REVOKED)).
    let srv_after = tokio::spawn({
        let mac_app = mac_app.clone();
        async move { mac_app.accept_peer_once().await }
    });
    let after = wait_ok("race reconnect", phone_app.connect_peer(addr)).await;
    assert_app_client_rejected("race reconnect alert", after).await;
    assert!(wait_ok("race srv_after", srv_after).await.unwrap().is_err());

    mac_app.close();
    phone_app.close();
}

#[derive(Debug)]
struct AcceptAnyForTest;

impl rustls::client::danger::ServerCertVerifier for AcceptAnyForTest {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("tls12 off".to_owned()))
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        vec![rustls::SignatureScheme::ED25519]
    }
}

#[allow(dead_code)]
fn _err_code_used() -> u32 {
    ERR_PROTOCOL_VIOLATION
}
