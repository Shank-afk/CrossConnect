use std::path::Path;

use cc_protocol::hid::{
    HidKeyEvent, KEY_ESCAPE, KEY_LEFT_CTRL, KEY_LEFT_GUI, KEY_RIGHT_CTRL, KEY_RIGHT_GUI,
    MOD_LEFT_ALT, MOD_LEFT_CTRL, MOD_LEFT_GUI, MOD_LEFT_SHIFT, MOD_RIGHT_ALT, MOD_RIGHT_CTRL,
    MOD_RIGHT_GUI, MOD_RIGHT_SHIFT, MouseButtonEvent, USAGE_PAGE_CONSUMER, USAGE_PAGE_KEYBOARD,
    is_local_panic_hotkey, remap_cmd_ctrl,
};
use cc_protocol::identity::{IdentityError, PeerId};
use cc_protocol::paths::{
    PathError, sanitize_display_name, sanitize_file_name, validate_file_name,
    validate_relative_path, verify_canonical_within_root,
};
use cc_protocol::permissions::{
    PeerPermissions, PeerRole, PermissionError, SharedRootRule, StorageMode, StorageOp,
    check_clipboard, check_control_message, check_datagram, check_history_sync, check_list_roots,
    check_storage_op, check_stream,
};
use cc_protocol::state::{
    MESH_SESSION_CLOSE_GRACE_MS, MeshSessionClosed, MeshSessionEvent, MeshSessionTracker,
    PIN_LOCKOUT_RESET_IDLE_MS, PIN_TTL_MS, PairErrorCode, PairingMode, PairingStateMachine,
    QR_TTL_MS, StateError,
};
use cc_protocol::wire::{DatagramKind, MAX_CLIPBOARD_TOTAL_BYTES, StreamKind, proto};

#[test]
fn peer_id_spki_derivation_and_hex_round_trip() {
    assert_eq!(PeerId::from_spki_der(&[]), Err(IdentityError::EmptySpki));
    // SHA-256("abc") known FIPS vector.
    let pid = PeerId::from_spki_der(b"abc").unwrap();
    let expected = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    assert_eq!(pid.to_hex(), expected);
    assert_eq!(pid.to_string(), expected);
    assert_eq!(pid.short_hex(), "BA7816BF");
    assert_eq!(pid.display_short(), "BA78-16BF");

    assert_eq!(PeerId::from_hex(&expected.to_uppercase()), Ok(pid));
    assert_eq!(expected.parse::<PeerId>(), Ok(pid));
    assert_eq!(PeerId::from_slice(pid.as_bytes()), Ok(pid));
    assert!(matches!(
        PeerId::from_slice(&[0u8; 31]),
        Err(IdentityError::InvalidLength { actual: 31 })
    ));
    assert!(matches!(
        PeerId::from_slice(&[0u8; 33]),
        Err(IdentityError::InvalidLength { actual: 33 })
    ));
    assert!(matches!(
        PeerId::from_hex("abcd"),
        Err(IdentityError::InvalidHexLength { actual: 4 })
    ));
    let mut bad_hex = expected.to_owned();
    bad_hex.replace_range(4..5, "z");
    assert_eq!(
        PeerId::from_hex(&bad_hex),
        Err(IdentityError::InvalidHexChar { offset: 4 })
    );
}

#[test]
fn hid_validation_panic_hotkey_and_cmd_ctrl_remap() {
    let ev = HidKeyEvent {
        usage_page: USAGE_PAGE_KEYBOARD,
        usage_id: KEY_ESCAPE,
        pressed: true,
        modifiers_mask: MOD_LEFT_CTRL | MOD_LEFT_ALT | MOD_LEFT_SHIFT,
    };
    assert!(is_local_panic_hotkey(&ev));
    assert!(is_local_panic_hotkey(&HidKeyEvent {
        modifiers_mask: MOD_RIGHT_CTRL | MOD_RIGHT_ALT | MOD_RIGHT_SHIFT,
        ..ev
    }));
    assert!(!is_local_panic_hotkey(&HidKeyEvent {
        pressed: false,
        ..ev
    }));
    assert!(!is_local_panic_hotkey(&HidKeyEvent {
        modifiers_mask: MOD_LEFT_CTRL | MOD_LEFT_ALT,
        ..ev
    }));
    assert!(!is_local_panic_hotkey(&HidKeyEvent {
        usage_page: USAGE_PAGE_CONSUMER,
        ..ev
    }));

    let wire_key: proto::HidKeyEvent = ev.into();
    assert_eq!(HidKeyEvent::try_from(wire_key), Ok(ev));
    assert!(
        HidKeyEvent::try_from(proto::HidKeyEvent {
            usage_page: 0x1_0000,
            usage_id: 0,
            pressed: true,
            modifiers_mask: 0,
        })
        .is_err()
    );
    assert!(
        HidKeyEvent::try_from(proto::HidKeyEvent {
            usage_page: 0x07,
            usage_id: 0x04,
            pressed: true,
            modifiers_mask: 0x100,
        })
        .is_err()
    );

    let mb = MouseButtonEvent {
        button: 5,
        pressed: true,
    };
    assert_eq!(
        MouseButtonEvent::try_from(proto::MouseButtonEvent::from(mb)),
        Ok(mb)
    );
    assert!(
        MouseButtonEvent::try_from(proto::MouseButtonEvent {
            button: 0,
            pressed: true
        })
        .is_err()
    );
    assert!(
        MouseButtonEvent::try_from(proto::MouseButtonEvent {
            button: 6,
            pressed: true
        })
        .is_err()
    );

    let cmd = HidKeyEvent {
        usage_page: USAGE_PAGE_KEYBOARD,
        usage_id: KEY_LEFT_GUI,
        pressed: true,
        modifiers_mask: MOD_LEFT_GUI | MOD_RIGHT_CTRL,
    };
    assert_eq!(remap_cmd_ctrl(cmd, false), cmd);
    assert_eq!(
        remap_cmd_ctrl(cmd, true),
        HidKeyEvent {
            usage_id: KEY_LEFT_CTRL,
            modifiers_mask: MOD_LEFT_CTRL | MOD_RIGHT_GUI,
            ..cmd
        }
    );
    let rcmd = HidKeyEvent {
        usage_page: USAGE_PAGE_KEYBOARD,
        usage_id: KEY_RIGHT_GUI,
        pressed: false,
        modifiers_mask: MOD_LEFT_CTRL | MOD_LEFT_GUI,
    };
    assert_eq!(
        remap_cmd_ctrl(rcmd, true),
        HidKeyEvent {
            usage_id: KEY_RIGHT_CTRL,
            modifiers_mask: MOD_LEFT_CTRL | MOD_LEFT_GUI,
            ..rcmd
        }
    );
    let lctrl = HidKeyEvent {
        usage_page: USAGE_PAGE_KEYBOARD,
        usage_id: KEY_LEFT_CTRL,
        pressed: true,
        modifiers_mask: 0,
    };
    assert_eq!(remap_cmd_ctrl(lctrl, true).usage_id, KEY_LEFT_GUI);
    let rctrl = HidKeyEvent {
        usage_page: USAGE_PAGE_KEYBOARD,
        usage_id: KEY_RIGHT_CTRL,
        pressed: true,
        modifiers_mask: 0,
    };
    assert_eq!(remap_cmd_ctrl(rctrl, true).usage_id, KEY_RIGHT_GUI);
}

#[test]
fn permissions_guest_least_privilege_and_authz_checks() {
    let guest = PeerPermissions::default_for_local_role(PeerRole::Guest);
    assert!(!guest.allow_kvm);
    assert!(!guest.allow_mirror_extend);
    assert_eq!(guest.storage_mode, StorageMode::Off);
    assert!(!guest.allow_clipboard);
    assert!(!guest.allow_audio_gamepad);
    assert!(!guest.allow_sync_history);

    // Even if a Guest wire payload sets allow_sync_history = true, core forces it false.
    let escalated = PeerPermissions::from_proto(
        PeerRole::Guest,
        &proto::PeerPermissions {
            allow_kvm: false,
            allow_mirror_extend: false,
            storage_mode: proto::StorageMode::Off as i32,
            allow_clipboard: false,
            allow_audio_gamepad: false,
            allow_sync_history: true,
            remap_cmd_ctrl: false,
        },
        Vec::new(),
    );
    assert!(!escalated.allow_sync_history);
    assert_eq!(
        check_history_sync(PeerRole::Guest, &escalated),
        Err(PermissionError::HistorySyncForbidden(PeerRole::Guest))
    );
    let mut forced = guest.clone();
    forced.allow_sync_history = true;
    assert_eq!(
        check_history_sync(PeerRole::Guest, &forced),
        Err(PermissionError::HistorySyncForbidden(PeerRole::Guest))
    );
    assert!(!forced.to_proto(PeerRole::Guest).allow_sync_history);

    assert_eq!(
        check_stream(PeerRole::Guest, &guest, StreamKind::Pairing),
        Err(PermissionError::PairingStreamNotAllowed)
    );
    assert!(check_stream(PeerRole::Guest, &guest, StreamKind::Control).is_ok());
    assert!(check_stream(PeerRole::Guest, &guest, StreamKind::KvmReliable).is_err());
    assert!(check_stream(PeerRole::Guest, &guest, StreamKind::DisplayCtrl).is_err());
    assert!(check_stream(PeerRole::Guest, &guest, StreamKind::PeripheralCtrl).is_err());
    assert!(check_stream(PeerRole::Guest, &guest, StreamKind::Clipboard).is_err());
    assert!(check_stream(PeerRole::Guest, &guest, StreamKind::StorageRpc).is_err());
    assert!(check_stream(PeerRole::Guest, &guest, StreamKind::HistorySync).is_err());
    assert!(check_datagram(&guest, DatagramKind::MouseDelta).is_err());
    assert!(check_datagram(&guest, DatagramKind::H264Slice).is_err());
    assert!(check_datagram(&guest, DatagramKind::MicOpus).is_err());
    assert!(check_list_roots(&guest).is_err());

    let mut own = PeerPermissions::default_for_local_role(PeerRole::Own);
    own.shared_roots.push(SharedRootRule {
        root_id: "home".to_owned(),
        mode_override: Some(StorageMode::ReadOnly),
    });
    own.shared_roots.push(SharedRootRule {
        root_id: "drop".to_owned(),
        mode_override: None,
    });
    assert!(check_history_sync(PeerRole::Own, &own).is_ok());
    assert!(check_stream(PeerRole::Own, &own, StreamKind::HistorySync).is_ok());
    assert!(check_datagram(&own, DatagramKind::MouseAbs).is_ok());
    assert!(check_datagram(&own, DatagramKind::OpusAudio).is_ok());
    assert!(check_datagram(&own, DatagramKind::GamepadState).is_ok());
    assert!(check_datagram(&own, DatagramKind::MicOpus).is_ok());
    assert!(check_storage_op(&own, "home", StorageOp::Read).is_ok());
    assert!(check_storage_op(&own, "home", StorageOp::Write).is_err());
    assert!(check_storage_op(&own, "drop", StorageOp::Write).is_ok());
    assert!(check_storage_op(&own, "unknown", StorageOp::Read).is_err());

    // Root override can never widen peer-level ReadOnly to ReadWrite.
    let mut ro_peer = guest;
    ro_peer.storage_mode = StorageMode::ReadOnly;
    ro_peer.shared_roots.push(SharedRootRule {
        root_id: "shared".to_owned(),
        mode_override: Some(StorageMode::ReadWrite),
    });
    assert!(check_storage_op(&ro_peer, "shared", StorageOp::Read).is_ok());
    assert!(check_storage_op(&ro_peer, "shared", StorageOp::Write).is_err());

    // Concealed clipboard is ALWAYS blocked even for Own devices.
    assert_eq!(
        check_clipboard(&own, true, 16),
        Err(PermissionError::ConcealedClipboardBlocked)
    );
    assert!(check_clipboard(&own, false, MAX_CLIPBOARD_TOTAL_BYTES).is_ok());
    assert_eq!(
        check_clipboard(&own, false, MAX_CLIPBOARD_TOTAL_BYTES + 1),
        Err(PermissionError::ClipboardTooLarge(
            MAX_CLIPBOARD_TOTAL_BYTES + 1
        ))
    );

    let keyframe = proto::ControlMessage {
        body: Some(proto::control_message::Body::KeyframeRequest(
            proto::KeyframeRequest {
                stream_id: 1,
                last_good_frame_id: 0,
            },
        )),
    };
    let ping = proto::ControlMessage {
        body: Some(proto::control_message::Body::Ping(proto::Ping {
            seq: 1,
            sent_at_us: 1,
        })),
    };
    assert!(check_control_message(&own, &keyframe).is_ok());
    assert!(check_control_message(&ro_peer, &keyframe).is_err());
    assert!(check_control_message(&ro_peer, &ping).is_ok());
}

#[test]
fn paths_traversal_case_insensitive_blocklist_and_sanitization() {
    assert_eq!(validate_relative_path(""), Ok(Vec::new()));
    assert_eq!(validate_relative_path("."), Ok(Vec::new()));
    assert_eq!(
        validate_relative_path("Photos/2026/shot.png"),
        Ok(vec!["Photos".into(), "2026".into(), "shot.png".into()])
    );

    for bad in [
        "../secret",
        "docs/../../etc/passwd",
        "/etc/passwd",
        "docs\\secret",
        "C:Windows",
        "C:\\Users\\a",
        "ok\0bad",
        "doc\u{202E}gpj.exe",
        "bad\nname",
    ] {
        assert!(
            validate_relative_path(bad).is_err(),
            "should reject {bad:?}"
        );
    }

    for sensitive in [
        ".ssh/id_rsa",
        "sub/.SSH/authorized_keys",
        ".GNUPG/secring.gpg",
        ".aws/credentials",
        ".Kube/config",
        ".Config/GCLOUD/tokens.db",
        "Library/KEYCHAINS/login.keychain-db",
        ".local/Share/Keyrings/default",
        "AppData/Local/Google/Chrome/User Data/Default",
        "Android/Data/com.example/files",
        "Android/OBB/com.example",
        ".ENV",
        "proj/.env.production",
        "cert.PEM",
        "id.KEY",
        "id.key.",
        "cert.pem ",
        ".ssh./id_rsa",
        "sub/.env /token",
        "Library./Keychains /login",
        "backup/crossconnect.sqlite",
        "backup/crossconnect.sqlite-wal",
    ] {
        assert!(
            matches!(
                validate_relative_path(sensitive),
                Err(PathError::SensitivePathBlocked(_))
            ),
            "should block sensitive path {sensitive:?}"
        );
    }

    assert!(validate_file_name("report.pdf").is_ok());
    for bad in ["", ".", "..", "a/b", "a\\b", "a\0b", "C:x", ".Env", "k.key"] {
        assert!(
            validate_file_name(bad).is_err(),
            "should reject name {bad:?}"
        );
    }
    assert!(validate_file_name(&"a".repeat(256)).is_err());

    let root = Path::new("/allowed/root");
    let data_dir = Path::new("/allowed/root/app_data");
    assert!(
        verify_canonical_within_root(root, Path::new("/allowed/root/docs/a.txt"), Some(data_dir))
            .is_ok()
    );
    assert_eq!(
        verify_canonical_within_root(root, Path::new("/allowed/root_evil/a.txt"), None),
        Err(PathError::OutsideAllowedRoot)
    );
    assert_eq!(
        verify_canonical_within_root(root, Path::new("/etc/passwd"), None),
        Err(PathError::OutsideAllowedRoot)
    );
    assert!(matches!(
        verify_canonical_within_root(root, Path::new("/allowed/root/sub/.SSH/id_rsa"), None),
        Err(PathError::SensitivePathBlocked(_))
    ));
    assert!(matches!(
        verify_canonical_within_root(
            root,
            Path::new("/allowed/root/app_data/db.bak"),
            Some(data_dir)
        ),
        Err(PathError::SensitivePathBlocked(_))
    ));
    assert!(matches!(
        verify_canonical_within_root(
            root,
            Path::new("/allowed/root/APP_DATA/db.bak"),
            Some(data_dir)
        ),
        Err(PathError::SensitivePathBlocked(_))
    ));
    assert!(verify_canonical_within_root(root, root, Some(data_dir)).is_ok());
    assert!(matches!(
        verify_canonical_within_root(
            Path::new("/Users/alice/Library"),
            Path::new("/Users/alice/Library/Keychains/login.keychain-db"),
            None
        ),
        Err(PathError::SensitivePathBlocked(_))
    ));
    assert!(matches!(
        verify_canonical_within_root(
            Path::new("/Users/alice/.ssh"),
            Path::new("/Users/alice/.ssh/id_rsa"),
            None
        ),
        Err(PathError::SensitivePathBlocked(_))
    ));
    assert!(matches!(
        verify_canonical_within_root(
            Path::new("/sdcard/Android"),
            Path::new("/sdcard/Android/data/com.example/file"),
            None
        ),
        Err(PathError::SensitivePathBlocked(_))
    ));
    assert!(matches!(
        verify_canonical_within_root(
            Path::new("/Users/alice/id.key"),
            Path::new("/Users/alice/id.key"),
            None
        ),
        Err(PathError::SensitivePathBlocked(_))
    ));
    assert_eq!(
        verify_canonical_within_root(root, Path::new("/allowed/root/file\0.txt"), None),
        Err(PathError::ContainsNul)
    );
    assert!(matches!(
        verify_canonical_within_root(
            Path::new("/allowed/root/../root"),
            Path::new("/allowed/root/a.txt"),
            None
        ),
        Err(PathError::TraversalRejected(_))
    ));
    assert!(matches!(
        verify_canonical_within_root(
            root,
            Path::new("/allowed/root/a.txt"),
            Some(Path::new("/allowed/root/../data"))
        ),
        Err(PathError::TraversalRejected(_))
    ));

    assert_eq!(sanitize_file_name("a/b\\c\u{202E}d\0.txt"), "a_b_cd.txt");
    assert_eq!(sanitize_file_name(".."), "unnamed_file");
    assert_eq!(sanitize_file_name(" \u{202E} "), "unnamed_file");
    assert_eq!(sanitize_display_name("Mac\u{202E}\nBook", 48), "MacBook");
    assert_eq!(
        sanitize_display_name(
            "A\u{2066}B\u{2067}C\u{2068}D\u{2069}\u{061C}\u{200E}\u{200F}\u{0007}\tE",
            48
        ),
        "ABCDE"
    );
    let oversized = "x".repeat(120);
    assert_eq!(sanitize_display_name(&oversized, 48).len(), 48);
    // Multi-byte truncation stays valid UTF-8.
    let emoji = "\u{1F600}".repeat(20);
    assert!(sanitize_display_name(&emoji, 10).len() <= 10);
}

#[test]
fn pairing_state_machine_ttl_mode_lock_and_lockout_schedule() {
    let mut sm = PairingStateMachine::new();
    let t0 = 1_000;

    // QR TTL boundary (120 s), mode lock, single-use nonce, busy guard.
    sm.open_qr(t0).unwrap();
    assert_eq!(sm.begin_pin_attempt(t0 + 1), Err(StateError::ModeMismatch));
    assert_eq!(
        StateError::ModeMismatch.pair_error_code(),
        PairErrorCode::ModeMismatch
    );
    sm.begin_qr_request(t0 + 1).unwrap();
    assert_eq!(sm.begin_qr_request(t0 + 2), Err(StateError::Busy));
    // Mismatched nonce releases in-flight without burning the legitimate nonce.
    assert_eq!(
        sm.consume_qr_nonce(t0 + 3, false),
        Err(StateError::InvalidNonce)
    );
    sm.begin_qr_request(t0 + 4).unwrap();
    sm.consume_qr_nonce(t0 + 5, true).unwrap();
    assert_eq!(
        sm.consume_qr_nonce(t0 + 6, true),
        Err(StateError::InvalidNonce)
    );
    // Abort after nonce consumption closes the session so replay cannot reopen.
    sm.abort_in_flight(t0 + 7);
    assert_eq!(sm.mode(), PairingMode::Idle);

    // QR happy path: finish requires prior nonce consumption and returns to Idle.
    sm.open_qr(t0).unwrap();
    sm.begin_qr_request(t0 + 1).unwrap();
    assert_eq!(sm.finish_qr_pairing(t0 + 2), Err(StateError::InvalidNonce));
    sm.consume_qr_nonce(t0 + 3, true).unwrap();
    assert_eq!(sm.finish_qr_pairing(t0 + 4), Ok(()));
    assert_eq!(sm.mode(), PairingMode::Idle);

    // QR expires exactly at t0 + 120_000.
    sm.open_qr(t0).unwrap();
    assert!(sm.begin_qr_request(t0 + QR_TTL_MS - 1).is_ok());
    sm.abort_in_flight(t0 + QR_TTL_MS - 1);
    assert_eq!(
        sm.begin_qr_request(t0 + QR_TTL_MS),
        Err(StateError::Expired)
    );

    // PIN TTL boundary (90 s), mode lock, max_in_flight = 1, exponential lockout cap.
    sm.open_pin(t0).unwrap();
    assert_eq!(sm.begin_qr_request(t0 + 1), Err(StateError::ModeMismatch));
    assert_eq!(sm.begin_pin_attempt(t0 + PIN_TTL_MS - 1), Ok(2));
    // Concurrent attempt rejected while one is in flight.
    assert_eq!(
        sm.begin_pin_attempt(t0 + PIN_TTL_MS - 1),
        Err(StateError::Busy)
    );
    // Abort does NOT refund attempt; TTL expiry leaves Idle.
    sm.abort_in_flight(t0 + PIN_TTL_MS);
    assert_eq!(sm.mode(), PairingMode::Idle);

    // Escalation schedule: 5m -> 10m -> 20m -> 30m -> 30m cap.
    let mut now = 10_000;
    for expected_secs in [300u32, 600, 1200, 1800, 1800] {
        sm.open_pin(now).unwrap();
        assert_eq!(sm.begin_pin_attempt(now), Ok(2));
        assert_eq!(
            sm.finish_pin_attempt(now + 1, false),
            Err(StateError::PinMismatch {
                attempts_remaining: 2
            })
        );
        assert_eq!(sm.begin_pin_attempt(now + 2), Ok(1));
        // Disconnecting mid-attempt still consumes attempt #2.
        sm.abort_in_flight(now + 3);
        assert_eq!(sm.begin_pin_attempt(now + 4), Ok(0));
        assert_eq!(
            sm.finish_pin_attempt(now + 5, false),
            Err(StateError::LockedOut {
                remaining_seconds: expected_secs
            })
        );
        // Cancel cannot bypass active lockout; remaining_seconds rounds up.
        sm.cancel(now + 6);
        assert_eq!(
            sm.open_pin(now + 5 + u64::from(expected_secs) * 1_000 - 500),
            Err(StateError::LockedOut {
                remaining_seconds: 1
            })
        );
        // Clock rollback while locked out fails closed without underflow.
        assert!(matches!(sm.open_pin(0), Err(StateError::LockedOut { .. })));
        now += 5 + u64::from(expected_secs) * 1_000;
    }

    // Idle >= 1 hour after last lockout resets escalation back to 5 min (300 s).
    now += PIN_LOCKOUT_RESET_IDLE_MS;
    sm.open_pin(now).unwrap();
    for _ in 0..2 {
        sm.begin_pin_attempt(now).unwrap();
        let _ = sm.finish_pin_attempt(now, false);
    }
    assert_eq!(sm.begin_pin_attempt(now), Ok(0));
    // Aborting the 3rd attempt still triggers lockout immediately (5 min).
    sm.abort_in_flight(now);
    assert_eq!(
        sm.open_qr(now + 1),
        Err(StateError::LockedOut {
            remaining_seconds: 300
        })
    );

    // Exhausted 3rd attempt in flight cannot be bypassed via cancel(), open_pin(), or open_qr().
    now += 300_000;
    sm.open_pin(now).unwrap();
    for _ in 0..2 {
        sm.begin_pin_attempt(now).unwrap();
        let _ = sm.finish_pin_attempt(now, false);
    }
    assert_eq!(sm.begin_pin_attempt(now), Ok(0));
    sm.cancel(now);
    assert_eq!(
        sm.open_pin(now + 1),
        Err(StateError::LockedOut {
            remaining_seconds: 600
        })
    );
    now += 600_000;
    sm.open_pin(now).unwrap();
    for _ in 0..2 {
        sm.begin_pin_attempt(now).unwrap();
        let _ = sm.finish_pin_attempt(now, false);
    }
    assert_eq!(sm.begin_pin_attempt(now), Ok(0));
    assert_eq!(
        sm.open_pin(now + 1),
        Err(StateError::LockedOut {
            remaining_seconds: 1200
        })
    );
    now += 1 + 1_200_000;
    sm.open_pin(now).unwrap();
    for _ in 0..2 {
        sm.begin_pin_attempt(now).unwrap();
        let _ = sm.finish_pin_attempt(now, false);
    }
    assert_eq!(sm.begin_pin_attempt(now), Ok(0));
    assert_eq!(
        sm.open_qr(now + 1),
        Err(StateError::LockedOut {
            remaining_seconds: 1800
        })
    );

    // Successful pairing resets lockout escalation to 5 min.
    now += 1 + 1_800_000;
    sm.open_pin(now).unwrap();
    assert_eq!(sm.begin_pin_attempt(now), Ok(2));
    assert_eq!(sm.finish_pin_attempt(now + 1, true), Ok(()));
    sm.open_pin(now + 10).unwrap();
    for _ in 0..2 {
        sm.begin_pin_attempt(now + 10).unwrap();
        let _ = sm.finish_pin_attempt(now + 10, false);
    }
    sm.begin_pin_attempt(now + 10).unwrap();
    assert_eq!(
        sm.finish_pin_attempt(now + 10, false),
        Err(StateError::LockedOut {
            remaining_seconds: 300
        })
    );
}

#[test]
fn mesh_session_grace_timer_rejoin_and_rotation() {
    let mut tracker = MeshSessionTracker::new();
    let mut seq = 0u32;
    let mut next_id = || {
        seq += 1;
        format!("sess-{seq}")
    };

    assert_eq!(tracker.on_peer_disconnected(0), MeshSessionEvent::NoOp);
    assert_eq!(
        tracker.on_peer_connected(1_000, &mut next_id),
        MeshSessionEvent::Opened {
            session_id: "sess-1".into(),
            started_at_ms: 1_000
        }
    );
    assert_eq!(
        tracker.on_peer_connected(2_000, &mut next_id),
        MeshSessionEvent::PeerAdded {
            session_id: "sess-1".into(),
            active_peers: 2
        }
    );
    assert_eq!(
        tracker.on_peer_disconnected(3_000),
        MeshSessionEvent::PeerRemoved {
            session_id: "sess-1".into(),
            active_peers: 1
        }
    );
    assert_eq!(
        tracker.on_peer_disconnected(4_000),
        MeshSessionEvent::GraceStarted {
            session_id: "sess-1".into(),
            close_at_ms: 4_000 + MESH_SESSION_CLOSE_GRACE_MS
        }
    );

    // 1 ms before 600 s grace expires: stays open and reuses session id.
    assert_eq!(tracker.tick(4_000 + MESH_SESSION_CLOSE_GRACE_MS - 1), None);
    assert_eq!(
        tracker.on_peer_connected(4_000 + MESH_SESSION_CLOSE_GRACE_MS - 1, &mut next_id),
        MeshSessionEvent::Rejoined {
            session_id: "sess-1".into()
        }
    );

    // Disconnect again and reconnect at exact grace deadline -> rotates cleanly.
    let left_at = 700_000;
    let _ = tracker.on_peer_disconnected(left_at);
    let rot = tracker.on_peer_connected(left_at + MESH_SESSION_CLOSE_GRACE_MS, &mut next_id);
    assert_eq!(
        rot,
        MeshSessionEvent::Rotated {
            closed: MeshSessionClosed {
                session_id: "sess-1".into(),
                ended_at_ms: left_at + MESH_SESSION_CLOSE_GRACE_MS
            },
            opened_session_id: "sess-2".into(),
            started_at_ms: left_at + MESH_SESSION_CLOSE_GRACE_MS
        }
    );

    // Close via tick().
    let _ = tracker.on_peer_disconnected(2_000_000);
    assert_eq!(
        tracker.tick(2_000_000 + MESH_SESSION_CLOSE_GRACE_MS),
        Some(MeshSessionClosed {
            session_id: "sess-2".into(),
            ended_at_ms: 2_000_000 + MESH_SESSION_CLOSE_GRACE_MS
        })
    );
}
