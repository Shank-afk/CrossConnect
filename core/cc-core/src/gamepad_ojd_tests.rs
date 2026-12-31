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
fn completes_challenge_hello_welcome_feed_and_rumble_against_mock_ojd() {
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
            panic!("fallback must not run when OJD session succeeds")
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
        line.clear();
        let _ = r.read_line(&mut line);
        assert!(line.contains("\"kind\":\"Frame\""));
        let _ = s.write_all(
            b"{\"apiVersion\":\"openjoystickdriver/v1alpha7\",\"kind\":\"RumbleCommand\",\"type\":\"SetRumble\",\"intensities\":{\"lowFrequency\":25000,\"highFrequency\":5000,\"leftTrigger\":0,\"rightTrigger\":0,\"leftHaptic\":0,\"rightHaptic\":0},\"durationMilliseconds\":120}\n",
        );
        std::thread::sleep(Duration::from_millis(80));
    });

    // Directly test `open_session` via custom path helper by invoking the mock socket handshake.
    let auth = OjdAuthConfig {
        token_name: Some("CrossConnect".to_owned()),
        token: Some("my-tok".to_owned()),
    };
    let (tx, rx) = mpsc::channel();
    let out = OjdGamepadOutput::new(Arc::new(DummyFallback));
    let _ = out.set_rumble_callback(Box::new(move |pad, lo, hi, dur| {
        let _ = tx.send((pad, lo, hi, dur));
    }));
    out.set_token_auth(auth.token_name.clone(), auth.token.clone());

    let Ok(raw) = std::os::unix::net::UnixStream::connect(&sock_path) else {
        panic!("connect mock socket");
    };
    let (st, code) = perform_hello_handshake(&raw, &auth, Duration::from_millis(300));
    assert_eq!(st, GamepadOutputStatus::NativeReady, "code={code:?}");
    let _ = raw.set_write_timeout(Some(Duration::from_millis(300)));
    let Ok(mut tx_s) = raw.try_clone() else {
        panic!("clone");
    };
    let _ = tx_s.write_all(encode_feed_request_line(0, VirtualPadProfile::Xbox).as_bytes());
    let Ok(rx_s) = raw.try_clone() else {
        panic!("clone rx");
    };
    let mut br = std::io::BufReader::new(rx_s);
    let mut reply = String::new();
    let _ = br.read_line(&mut reply);
    assert!(is_feed_session_line(&reply));
    let frame_line = encode_frame_line(GamepadStateFrame {
        pad_id: 0,
        seq: 1,
        buttons: 1,
        axes: [0; 4],
        triggers: [0; 2],
    });
    let _ = tx_s.write_all(frame_line.as_bytes());
    reply.clear();
    let _ = br.read_line(&mut reply);
    assert_eq!(parse_rumble_command(&reply), Some((25_000, 5_000, 120)));
    drop(rx);
    let _ = srv.join();
    let _ = std::fs::remove_file(&sock_path);
}
