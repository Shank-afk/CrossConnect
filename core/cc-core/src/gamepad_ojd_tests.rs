use super::*;
use crate::gamepad_ojd_proto::{
    compute_token_proof, encode_frame_line, parse_rumble_command, profile_to_ojd_persona,
};

#[test]
fn encodes_v1alpha7_frame_personas_proof_and_rumble() {
    assert_eq!(
        profile_to_ojd_persona(VirtualPadProfile::Xbox),
        "SDLCompatible"
    );
    assert_eq!(
        profile_to_ojd_persona(VirtualPadProfile::DualShock4),
        "InControlCompatible"
    );
    assert_eq!(
        profile_to_ojd_persona(VirtualPadProfile::DualSense),
        "DualSenseCompatible"
    );

    let auth = OjdAuthConfig::new(
        Some("CrossConnect".to_owned()),
        Some("super-secret".to_owned()),
    );
    let dbg = format!("{auth:?}");
    assert!(!dbg.contains("super-secret"));
    assert!(dbg.contains("[redacted]"));

    let proof = compute_token_proof("secret-token", "nonce-123");
    assert_eq!(proof.len(), 64);
    assert!(
        proof
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    );

    let frame = GamepadStateFrame {
        pad_id: 0,
        seq: 7,
        buttons: (1 << 0) | (1 << 11),
        axes: [16_383, -32_767, 0, 0],
        triggers: [255, 0],
    };
    let line = encode_frame_line(frame);
    let val: serde_json::Value = match serde_json::from_str(line.trim()) {
        Ok(v) => v,
        Err(e) => panic!("invalid frame json: {e}"),
    };
    assert_eq!(val["apiVersion"], "openjoystickdriver/v1alpha7");
    assert_eq!(val["kind"], "Frame");
    assert_eq!(val["buttons"][0], "South");
    assert_eq!(val["dpad"][0], "DpadUp");
    assert_eq!(val["axes"]["LeftTrigger"], 1.0);

    assert_eq!(
        parse_rumble_command(
            r#"{"apiVersion":"openjoystickdriver/v1alpha7","kind":"RumbleCommand","type":"SetRumble","intensities":{"lowFrequency":40000,"highFrequency":12000,"leftTrigger":0,"rightTrigger":0,"leftHaptic":0,"rightHaptic":0},"durationMilliseconds":250}"#
        ),
        Some((40_000, 12_000, 250))
    );
    assert_eq!(
        parse_rumble_command(
            r#"{"apiVersion":"openjoystickdriver/v1alpha7","kind":"RumbleCommand","type":"StopRumble"}"#
        ),
        Some((0, 0, 0))
    );
}

#[cfg(unix)]
#[test]
fn ojd_output_connects_streams_frames_forwards_rumble_and_guards_stale_reader() {
    use std::io::{BufRead as _, BufReader, Write as _};
    use std::os::unix::net::UnixListener;
    use std::sync::mpsc;

    struct DummyFallback;
    impl GamepadOutput for DummyFallback {
        fn supports_native_virtual_pad(&self) -> bool {
            false
        }
        fn status(&self) -> GamepadOutputStatus {
            GamepadOutputStatus::KbmFallback
        }
        fn update_state(&self, _state: GamepadStateFrame) -> PlatformResult<()> {
            Ok(())
        }
        fn set_rumble_callback(&self, _cb: RumbleCallback) -> PlatformResult<()> {
            Ok(())
        }
    }

    let sock_path = PathBuf::from(format!(
        "/tmp/cc_ojd_v7_{}_{}.sock",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.subsec_nanos())
    ));
    let _ = std::fs::remove_file(&sock_path);
    let Ok(listener) = UnixListener::bind(&sock_path) else {
        panic!("bind mock socket");
    };
    let expected_proof = compute_token_proof("my-tok", "test-nonce");
    let srv = std::thread::spawn(move || {
        let Ok((mut s, _)) = listener.accept() else {
            panic!("accept");
        };
        let _ = s.write_all(
            b"{\"apiVersion\":\"openjoystickdriver/v1alpha7\",\"kind\":\"Challenge\",\"nonce\":\"test-nonce\"}\n",
        );
        let Ok(r_sock) = s.try_clone() else {
            panic!("clone");
        };
        let mut r = BufReader::new(r_sock);
        let mut line = String::new();
        let _ = r.read_line(&mut line);
        assert!(line.contains("\"kind\":\"Hello\""));
        assert!(line.contains(&expected_proof));
        let _ = s.write_all(
            b"{\"apiVersion\":\"openjoystickdriver/v1alpha7\",\"kind\":\"Welcome\",\"version\":\"0.9.3\",\"scopes\":[\"Control\"]}\n",
        );
        line.clear();
        let _ = r.read_line(&mut line);
        assert!(line.contains("\"kind\":\"FeedRequest\""));
        assert!(line.contains("\"as\":\"SDLCompatible\""));
        let _ = s.write_all(
            b"{\"apiVersion\":\"openjoystickdriver/v1alpha7\",\"kind\":\"FeedSession\",\"as\":\"SDLCompatible\"}\n",
        );
        let _ = s.write_all(
            b"{\"apiVersion\":\"openjoystickdriver/v1alpha7\",\"kind\":\"RumbleCommand\",\"type\":\"SetRumble\",\"intensities\":{\"lowFrequency\":25000,\"highFrequency\":5000,\"leftTrigger\":0,\"rightTrigger\":0,\"leftHaptic\":0,\"rightHaptic\":0},\"durationMilliseconds\":120}\n",
        );
        line.clear();
        let _ = r.read_line(&mut line);
        assert!(line.contains("\"kind\":\"Frame\""));
        std::thread::sleep(Duration::from_millis(80));
    });

    let (tx, rx) = mpsc::channel();
    let out = OjdGamepadOutput::with_socket_path(Arc::new(DummyFallback), sock_path.clone());
    assert_eq!(
        out.status(),
        GamepadOutputStatus::CompanionPermissionRequired
    );
    let _ = out.set_rumble_callback(Box::new(move |pad, lo, hi, dur| {
        let _ = tx.send((pad, lo, hi, dur));
    }));
    out.set_token_auth(Some("CrossConnect".to_owned()), Some("my-tok".to_owned()));

    let frame = GamepadStateFrame {
        pad_id: 0,
        seq: 1,
        buttons: 1,
        axes: [0; 4],
        triggers: [0; 2],
    };
    // First call kicks off async `ojd-connect` without blocking caller.
    let _ = out.update_state(frame);
    let deadline = Instant::now() + Duration::from_secs(2);
    while out.status() != GamepadOutputStatus::NativeReady && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(out.status(), GamepadOutputStatus::NativeReady);
    assert_eq!(out.mode_label(), "ojd_ready");
    assert!(out.update_state(frame).is_ok());

    let got = rx.recv_timeout(Duration::from_secs(1));
    assert_eq!(got.ok(), Some((0, 25_000, 5_000, 120)));

    // Simulate a newer session id before releasing old reader thread so it cannot clobber status.
    out.active_session_id.fetch_add(1, Ordering::AcqRel);
    let _ = srv.join();
    std::thread::sleep(Duration::from_millis(30));
    assert_eq!(out.status(), GamepadOutputStatus::NativeReady);
    let _ = std::fs::remove_file(&sock_path);
}
