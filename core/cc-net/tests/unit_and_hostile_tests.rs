//! Unit, boundary, and hostile-input tests for `cc-net` (zero network flakiness).

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, UdpSocket};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use cc_net::discovery::{
    MAX_DISPLAY_NAME_BYTES, MDNS_SERVICE_TYPE, MdnsAdvertisement, build_txt_properties,
    parse_discovered_peer, sanitize_capabilities_hint, sanitize_display_name,
};
use cc_net::identity::{CertHash, DeviceIdentity, parse_ed25519_cert};
use cc_net::pairing_pin::PairingPin;
use cc_net::pairing_qr::{QR_URI_PREFIX, decode_qr_uri, encode_qr_uri};
use cc_net::reconnect::ReconnectBackoff;
use cc_net::tls::TlsPinCache;
use cc_net::transport::{bind_udp_with_fallback, parse_quic_port_value};
use cc_net::{DEFAULT_PAIR_ROLE, MonotonicClock, NetError, PairingCoordinator};
use cc_protocol::DEFAULT_QUIC_PORT;
use cc_protocol::identity::PeerId;
use cc_protocol::permissions::PeerRole;
use cc_protocol::state::{
    PIN_LOCKOUT_RESET_IDLE_MS, PIN_LOCKOUT_SCHEDULE_MS, PIN_MAX_ATTEMPTS, PIN_TTL_MS,
    PairErrorCode, PairingMode, PairingStateMachine, QR_TTL_MS, StateError,
};
use cc_protocol::wire::proto::{self, OsKind};
use prost::Message as _;

struct FakeClock(AtomicU64);

impl FakeClock {
    fn new(start_ms: u64) -> Arc<Self> {
        Arc::new(Self(AtomicU64::new(start_ms)))
    }

    fn advance(&self, delta_ms: u64) {
        self.0.fetch_add(delta_ms, Ordering::SeqCst);
    }
}

impl MonotonicClock for FakeClock {
    fn now_ms(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

fn sample_device_info(identity: &DeviceIdentity, name: &str) -> proto::DeviceInfo {
    proto::DeviceInfo {
        peer_id: identity.peer_id().as_bytes().to_vec(),
        display_name: name.to_owned(),
        os_kind: OsKind::Macos as i32,
        os_version: "15.0".to_owned(),
        app_version: "0.1.0".to_owned(),
        protocol_version: cc_protocol::PROTOCOL_VERSION,
        capabilities: None,
        app_quic_port: 0,
    }
}

#[test]
fn identity_generation_seed_determinism_and_redacted_debug() {
    let day1: u64 = 1_767_225_600; // 2026-01-01T00:00:00Z
    let day2: u64 = day1 + 86_400; // next UTC day
    let id1 = DeviceIdentity::generate().unwrap();
    let id1_day1 = DeviceIdentity::from_seed_at_unix_secs(*id1.seed(), day1).unwrap();
    let id1_day1_same = DeviceIdentity::from_seed_at_unix_secs(*id1.seed(), day1 + 3_600).unwrap();
    let id1_day2_regen = DeviceIdentity::from_seed_at_unix_secs(*id1.seed(), day2).unwrap();
    // Without persisted cert_der, UTC midnight changes cert_hash (root cause of AUDIT-M01-001).
    assert_eq!(id1_day1.cert_hash(), id1_day1_same.cert_hash());
    assert_ne!(id1_day1.cert_hash(), id1_day2_regen.cert_hash());

    // Reloading persisted cert_der keeps cert_hash identical across UTC days.
    let id2 =
        DeviceIdentity::from_seed_and_cert_der_at_unix_secs(*id1.seed(), id1_day1.cert_der(), day2)
            .unwrap();
    assert_eq!(id1.peer_id(), id2.peer_id());
    assert_eq!(id1_day1.cert_hash(), id2.cert_hash());
    assert_eq!(id1_day1.cert_der(), id2.cert_der());
    assert_eq!(id1.cert_hash(), CertHash::from_cert_der(id1.cert_der()));

    // Mismatched seed or expired cert_der is rejected.
    let other = DeviceIdentity::generate().unwrap();
    assert!(DeviceIdentity::from_seed_and_cert_der(*other.seed(), id1_day1.cert_der()).is_err());
    let expired_at = day1 + 11 * 366 * 86_400;
    assert!(
        DeviceIdentity::from_seed_and_cert_der_at_unix_secs(
            *id1.seed(),
            id1_day1.cert_der(),
            expired_at
        )
        .is_err()
    );

    let parsed = parse_ed25519_cert(id1.cert_der()).unwrap();
    assert_eq!(parsed.peer_id, id1.peer_id());
    assert_eq!(parsed.cert_hash, id1.cert_hash());
    assert_eq!(
        parsed.peer_id,
        PeerId::from_spki_der(&parsed.spki_der).unwrap()
    );

    let dbg = format!("{id1:?}");
    let seed_hex = id1
        .seed()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    assert!(!dbg.contains(&seed_hex));
    assert!(dbg.contains("[redacted]"));
    assert_eq!(DEFAULT_PAIR_ROLE, PeerRole::Guest);
}

#[test]
fn hostile_der_certificates_are_rejected() {
    let id = DeviceIdentity::generate().unwrap();
    let valid_der = id.cert_der();

    assert!(parse_ed25519_cert(&[]).is_err());
    assert!(parse_ed25519_cert(&vec![0x30; 9000]).is_err());

    // Every truncated prefix fails cleanly.
    for cut in [1, 2, 10, valid_der.len() / 2, valid_der.len() - 1] {
        assert!(parse_ed25519_cert(&valid_der[..cut]).is_err());
    }

    // Trailing byte rejected.
    let mut trailing = valid_der.to_vec();
    trailing.push(0x00);
    assert!(parse_ed25519_cert(&trailing).is_err());

    // Indefinite length, non-minimal long-form length, leading zero length rejected.
    assert!(parse_ed25519_cert(&[0x30, 0x80, 0x00, 0x00]).is_err());
    assert!(parse_ed25519_cert(&[0x30, 0x81, 0x02, 0x05, 0x00]).is_err());
    assert!(parse_ed25519_cert(&[0x30, 0x82, 0x00, 0x80]).is_err());

    // Flip an Ed25519 OID byte inside the certificate.
    let mut bad_oid = valid_der.to_vec();
    let pos = bad_oid
        .windows(3)
        .position(|w| w == [0x2B, 0x65, 0x70])
        .unwrap();
    bad_oid[pos + 2] = 0x71; // X25519 instead of Ed25519
    assert!(parse_ed25519_cert(&bad_oid).is_err());

    // Non-Ed25519 ECDSA P-256 certificate generated by rcgen must be rejected.
    let ecdsa_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let ecdsa_cert = rcgen::CertificateParams::default()
        .self_signed(&ecdsa_key)
        .unwrap();
    assert!(parse_ed25519_cert(ecdsa_cert.der().as_ref()).is_err());
}

#[test]
fn discovery_txt_sanitization_and_hostile_inputs() {
    assert_eq!(MDNS_SERVICE_TYPE, "_crossconnect._udp.local.");

    let id = DeviceIdentity::generate().unwrap();
    let adv = MdnsAdvertisement {
        peer_id: id.peer_id(),
        display_name: "  Mac\u{202E}Book\u{0007}\u{2066}-Test-With-Very-Long-Name-1234567890-🚀  "
            .to_owned(),
        os_kind: OsKind::Macos,
        quic_port: DEFAULT_QUIC_PORT,
        pairing_open: true,
        pair_port: Some(49_123),
        capabilities_hint: "KMC-EG!!123".to_owned(),
    };
    let props = build_txt_properties(&adv);
    let keys: Vec<&str> = props.iter().map(|(k, _)| *k).collect();
    assert_eq!(
        keys,
        vec!["v", "pid", "name", "os", "qp", "pair", "cap", "pport"]
    );
    for (k, v) in &props {
        assert!(k.len() + 1 + v.len() <= 255);
    }

    // Closed pairing window must omit pport even if set.
    let closed_adv = MdnsAdvertisement {
        pairing_open: false,
        pair_port: Some(49_123),
        ..adv.clone()
    };
    assert!(
        build_txt_properties(&closed_adv)
            .iter()
            .all(|(k, _)| *k != "pport")
    );

    let cleaned = sanitize_display_name(&adv.display_name);
    assert!(cleaned.len() <= MAX_DISPLAY_NAME_BYTES);
    assert!(!cleaned.contains('\u{202E}'));
    assert!(!cleaned.contains('\u{2066}'));
    assert!(!cleaned.contains('\u{0007}'));
    assert_eq!(sanitize_capabilities_hint("KMceg!@#12"), "ceg12");

    let mut txt: HashMap<String, String> =
        props.into_iter().map(|(k, v)| (k.to_owned(), v)).collect();
    txt.insert("pid".to_owned(), "a7f3c91e".to_owned());
    let ips = [
        IpAddr::V4(Ipv4Addr::new(192, 168, 1, 20)),
        IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        IpAddr::V4(Ipv4Addr::BROADCAST),
    ];
    let parsed = parse_discovered_peer("inst\u{202E}name", &txt, &ips).unwrap();
    assert_eq!(parsed.peer_id_hint, "A7F3C91E");
    assert_eq!(parsed.addrs.len(), 1);
    assert_eq!(parsed.quic_port, DEFAULT_QUIC_PORT);
    assert!(parsed.pairing_open);
    assert_eq!(parsed.pair_port, Some(49_123));
    assert!(!parsed.instance_fullname.contains('\u{202E}'));

    // pport is ignored when pair=0.
    let mut closed_txt = txt.clone();
    closed_txt.insert("pair".to_owned(), "0".to_owned());
    assert_eq!(
        parse_discovered_peer("closed", &closed_txt, &ips)
            .unwrap()
            .pair_port,
        None
    );

    // Hostile TXT rejections.
    let mut bad = txt.clone();
    bad.insert("v".to_owned(), "2".to_owned());
    assert!(parse_discovered_peer("x", &bad, &ips).is_none());

    let mut bad = txt.clone();
    bad.insert("v".to_owned(), "+1".to_owned());
    assert!(parse_discovered_peer("x", &bad, &ips).is_none());

    let mut bad = txt.clone();
    bad.insert("qp".to_owned(), "+48900".to_owned());
    assert!(parse_discovered_peer("x", &bad, &ips).is_none());

    let mut bad = txt.clone();
    bad.insert("pid".to_owned(), "NOTHEX!!".to_owned());
    assert!(parse_discovered_peer("x", &bad, &ips).is_none());

    let mut bad = txt.clone();
    bad.insert("qp".to_owned(), "0".to_owned());
    assert!(parse_discovered_peer("x", &bad, &ips).is_none());

    let mut bad = txt.clone();
    bad.insert("qp".to_owned(), "65536".to_owned());
    assert!(parse_discovered_peer("x", &bad, &ips).is_none());

    assert!(parse_discovered_peer("x", &txt, &[IpAddr::V4(Ipv4Addr::UNSPECIFIED)]).is_none());
    assert!(parse_discovered_peer("x", &txt, &[IpAddr::V4(Ipv4Addr::new(224, 0, 0, 1))]).is_none());
}

#[test]
fn qr_uri_round_trip_clock_skew_safety_and_hostile_rejections() {
    let id = DeviceIdentity::generate().unwrap();
    let payload = proto::QrPairingPayload {
        version: cc_protocol::PROTOCOL_VERSION,
        peer_id: id.peer_id().as_bytes().to_vec(),
        cert_sha256: id.cert_hash().as_bytes().to_vec(),
        pairing_nonce: vec![0x42; 16],
        display_name: "Pixel\u{202E} 9".to_owned(),
        os_kind: OsKind::Android as i32,
        addrs: vec!["192.168.1.5".to_owned(), "fe80::1".to_owned()],
        quic_port: 48900,
        expires_at_unix_s: 1, // Far in the past: MUST still decode (hint only!)
    };
    let uri = encode_qr_uri(&payload).unwrap();
    assert!(uri.starts_with(QR_URI_PREFIX));
    let decoded = decode_qr_uri(&uri).unwrap();
    assert_eq!(decoded.peer_id, id.peer_id());
    assert_eq!(decoded.cert_hash, id.cert_hash());
    assert_eq!(decoded.socket_addrs.len(), 2);
    assert_eq!(
        decoded.socket_addrs[1].ip(),
        IpAddr::V6("fe80::1".parse::<Ipv6Addr>().unwrap())
    );
    assert_eq!(decoded.display_name, "Pixel 9");
    assert_eq!(decoded.expires_at_unix_s_hint, 1);
    assert!(format!("{decoded:?}").contains("[redacted]"));

    // Far future hint also accepted.
    let mut future = payload.clone();
    future.expires_at_unix_s = u64::MAX;
    assert!(decode_qr_uri(&encode_qr_uri(&future).unwrap()).is_ok());

    // Hostile URI cases.
    assert!(decode_qr_uri("http://evil").is_err());
    assert!(decode_qr_uri(QR_URI_PREFIX).is_err());
    assert!(decode_qr_uri(&format!("{QR_URI_PREFIX}***invalid***")).is_err());
    assert!(decode_qr_uri(&format!("{QR_URI_PREFIX}{}", "A".repeat(4100))).is_err());

    let cases: Vec<proto::QrPairingPayload> = vec![
        proto::QrPairingPayload {
            version: 9,
            ..payload.clone()
        },
        proto::QrPairingPayload {
            peer_id: vec![0; 31],
            ..payload.clone()
        },
        proto::QrPairingPayload {
            cert_sha256: vec![0; 33],
            ..payload.clone()
        },
        proto::QrPairingPayload {
            pairing_nonce: vec![0; 15],
            ..payload.clone()
        },
        proto::QrPairingPayload {
            quic_port: 0,
            ..payload.clone()
        },
        proto::QrPairingPayload {
            quic_port: 70_000,
            ..payload.clone()
        },
        proto::QrPairingPayload {
            addrs: vec![],
            ..payload.clone()
        },
        proto::QrPairingPayload {
            addrs: vec!["0.0.0.0".to_owned()],
            ..payload.clone()
        },
        proto::QrPairingPayload {
            addrs: vec!["::".to_owned()],
            ..payload.clone()
        },
        proto::QrPairingPayload {
            addrs: vec!["224.0.0.1".to_owned()],
            ..payload.clone()
        },
        proto::QrPairingPayload {
            addrs: vec!["macbook.local".to_owned()],
            ..payload
        },
    ];
    for bad in cases {
        let encoded = format!(
            "{QR_URI_PREFIX}{}",
            URL_SAFE_NO_PAD.encode(bad.encode_to_vec())
        );
        assert!(decode_qr_uri(&encoded).is_err());
        assert!(encode_qr_uri(&bad).is_err());
    }
}

#[test]
fn pairing_pin_validation_and_redaction() {
    let generated = PairingPin::generate().unwrap();
    assert_eq!(generated.as_str().len(), 6);
    assert!(generated.as_str().bytes().all(|b| b.is_ascii_digit()));
    assert!(!format!("{generated:?}").contains(generated.as_str()));

    assert!(PairingPin::parse("000000").is_ok());
    assert!(PairingPin::parse("999999").is_ok());
    for bad in ["", "12345", "1234567", "12345a", " 12345", "١٢٣٤٥٦"] {
        assert!(PairingPin::parse(bad).is_err());
    }
}

#[test]
fn reconnect_backoff_schedule_and_jitter_bounds() {
    let expected: [u128; 9] = [250, 500, 1000, 2000, 4000, 8000, 15000, 15000, 15000];
    for (idx, ms) in expected.iter().enumerate() {
        assert_eq!(
            ReconnectBackoff::base_delay_for(idx as u32).as_millis(),
            *ms
        );
    }
    let mut b = ReconnectBackoff::new();
    assert_eq!(b.next_delay_with_jitter(-1000).as_millis(), 200);
    assert_eq!(b.next_delay_with_jitter(0).as_millis(), 500);
    assert_eq!(b.next_delay_with_jitter(1000).as_millis(), 1200);
    assert_eq!(b.next_delay_with_jitter(9999).as_millis(), 2400);
    assert_eq!(b.attempt(), 4);
    b.reset();
    assert_eq!(b.attempt(), 0);
    let sample = b.next_delay().unwrap().as_millis();
    assert!((200..=300).contains(&sample));
}

#[test]
fn port_parsing_and_busy_udp_port_fallback() {
    assert_eq!(parse_quic_port_value(""), DEFAULT_QUIC_PORT);
    assert_eq!(parse_quic_port_value("abc"), DEFAULT_QUIC_PORT);
    assert_eq!(parse_quic_port_value("70000"), DEFAULT_QUIC_PORT);
    assert_eq!(parse_quic_port_value("0"), 0);
    assert_eq!(parse_quic_port_value(" 49123 "), 49123);

    let blocker = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let busy_port = blocker.local_addr().unwrap().port();
    let fallback = bind_udp_with_fallback(IpAddr::V4(Ipv4Addr::LOCALHOST), busy_port).unwrap();
    let bound_port = fallback.local_addr().unwrap().port();
    assert_ne!(bound_port, 0);
    assert_ne!(bound_port, busy_port);
}

#[test]
fn tls_pin_cache_constant_time_and_atomic_replace_remove() {
    let id_a = DeviceIdentity::generate().unwrap();
    let id_b = DeviceIdentity::generate().unwrap();
    let cache = TlsPinCache::new();
    assert!(cache.is_empty());
    assert!(!cache.verify_cert_pin(&id_a.cert_hash(), id_a.peer_id()));

    cache.upsert(id_a.peer_id(), id_a.cert_hash()).unwrap();
    assert_eq!(cache.len(), 1);
    assert!(cache.verify_cert_pin(&id_a.cert_hash(), id_a.peer_id()));
    assert!(!cache.verify_cert_pin(&id_b.cert_hash(), id_a.peer_id()));
    assert!(!cache.verify_cert_pin(&id_a.cert_hash(), id_b.peer_id()));

    // Replacing cert hash for same PeerId invalidates the old cert immediately.
    let new_hash = CertHash::from_bytes([0xAA; 32]);
    cache.upsert(id_a.peer_id(), new_hash).unwrap();
    assert!(!cache.verify_cert_pin(&id_a.cert_hash(), id_a.peer_id()));
    assert!(cache.verify_cert_pin(&new_hash, id_a.peer_id()));

    assert_eq!(cache.remove_peer(id_a.peer_id()).unwrap(), Some(new_hash));
    assert!(cache.is_empty());
    assert!(!cache.contains_peer(id_a.peer_id()));
}

#[tokio::test]
async fn coordinator_ttl_boundaries_and_lockout_matrix() {
    let clock = FakeClock::new(100);
    let coord = PairingCoordinator::with_clock(clock.clone());
    let id = DeviceIdentity::generate().unwrap();
    let info = sample_device_info(&id, "Mac");

    let offer = coord
        .open_qr(
            &info,
            id.cert_hash(),
            &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
            48900,
        )
        .await
        .unwrap();
    assert!(format!("{offer:?}").contains("[redacted]"));
    clock.advance(QR_TTL_MS - 1);
    assert!(matches!(coord.mode().await, PairingMode::Qr { .. }));
    clock.advance(1);
    assert_eq!(coord.mode().await, PairingMode::Idle);

    let _pin = coord.open_pin().await.unwrap();
    clock.advance(PIN_TTL_MS - 1);
    assert!(matches!(coord.mode().await, PairingMode::Pin { .. }));
    clock.advance(1);
    assert_eq!(coord.mode().await, PairingMode::Idle);

    // Exhaust 3 attempts across 5 lockout cycles -> 5, 10, 20, 30, 30 min.
    let mut sm = PairingStateMachine::new();
    let mut now = 0u64;
    for expected_ms in [
        PIN_LOCKOUT_SCHEDULE_MS[0],
        PIN_LOCKOUT_SCHEDULE_MS[1],
        PIN_LOCKOUT_SCHEDULE_MS[2],
        PIN_LOCKOUT_SCHEDULE_MS[3],
        PIN_LOCKOUT_SCHEDULE_MS[3],
    ] {
        sm.open_pin(now).unwrap();
        for _ in 0..PIN_MAX_ATTEMPTS - 1 {
            let rem = sm.begin_pin_attempt(now).unwrap();
            assert!(matches!(
                sm.finish_pin_attempt(now, false),
                Err(StateError::PinMismatch { attempts_remaining }) if attempts_remaining == rem
            ));
        }
        assert_eq!(sm.begin_pin_attempt(now).unwrap(), 0);
        let err = sm.finish_pin_attempt(now, false).unwrap_err();
        assert_eq!(err.pair_error_code(), PairErrorCode::LockedOut);
        assert_eq!(
            sm.mode(),
            PairingMode::LockedOut {
                until_ms: now + expected_ms
            }
        );
        sm.cancel(now);
        assert!(matches!(sm.open_qr(now), Err(StateError::LockedOut { .. })));
        assert!(matches!(
            sm.open_pin(now),
            Err(StateError::LockedOut { .. })
        ));
        now += expected_ms;
    }

    // Waiting 1 hour post-lockout resets escalation back to 5 min.
    now += PIN_LOCKOUT_RESET_IDLE_MS;
    sm.open_pin(now).unwrap();
    for _ in 0..PIN_MAX_ATTEMPTS {
        let _ = sm.begin_pin_attempt(now).unwrap();
        let _ = sm.finish_pin_attempt(now, false);
    }
    assert_eq!(
        sm.mode(),
        PairingMode::LockedOut {
            until_ms: now + PIN_LOCKOUT_SCHEDULE_MS[0]
        }
    );

    // Invalid QR open does not clobber existing Idle state.
    let err = coord.open_qr(&info, id.cert_hash(), &[], 48900).await;
    assert!(matches!(err, Err(NetError::InvalidQrPayload(_))));
    assert_eq!(coord.mode().await, PairingMode::Idle);
}
