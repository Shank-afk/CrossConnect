use super::*;

#[test]
fn parses_crossconnect_log_levels_and_off() {
    assert_eq!(parse_log_level(None), Some(Level::INFO));
    assert_eq!(parse_log_level(Some("off")), None);
    assert_eq!(parse_log_level(Some("cc_core=off")), None);
    assert_eq!(parse_log_level(Some("debug")), Some(Level::DEBUG));
    assert_eq!(parse_log_level(Some("warn")), Some(Level::WARN));
    assert_eq!(parse_log_level(Some("cc_core=trace")), Some(Level::TRACE));
    assert_eq!(parse_log_level(Some("unknown")), Some(Level::INFO));
}

#[test]
fn drops_forbidden_fields_and_redacts_pin_key_val_grouped_and_base64() {
    let ((), lines) = capture_logs_with_level(Level::DEBUG, || {
        tracing::debug!(
            subsystem = "pair",
            event = "test_event",
            peer_id = "A7F3C91E",
            pin = "482917",
            private_key = "deadbeefdeadbeefdeadbeefdeadbeef",
            clipboard = "super-secret-password",
            abs_path = "/Users/shanks/.ssh/id_rsa",
            "pin=482917 grouped=482 917 key=deadbeefdeadbeefdeadbeefdeadbeef b64=AbCdEfGhIjKlMnOpQrStUvWx0123+/== path=/Users/shanks/.ssh/id_rsa crossconnect/1"
        );
    });
    assert_eq!(lines.len(), 1);
    let line = &lines[0];
    assert!(line.contains("subsystem=pair"));
    assert!(line.contains("peer_id=A7F3C91E"));
    assert!(line.contains("crossconnect/1"));
    assert!(line.contains("dropped_fields=pin,private_key,clipboard,abs_path"));
    assert!(!line.contains("482917"));
    assert!(!line.contains("482 917"));
    assert!(!line.contains("deadbeef"));
    assert!(!line.contains("AbCdEfGh"));
    assert!(!line.contains("super-secret-password"));
    assert!(!line.contains(".ssh"));
}

#[test]
fn preserves_structured_audio_stats_without_dropped_fields() {
    let ((), lines) = capture_logs_with_level(Level::DEBUG, || {
        tracing::debug!(
            subsystem = "audio",
            event = "audio_tx_stats",
            tx_frames = 28_600u64,
            tx_errs = 0u64,
            targets = 2u64,
            pkt_bytes = 384u64,
            rx_frames = 9_750u64,
            write_errs = 0u64,
            peak_i16 = 11_534u64,
            clock_offset_ms = 3i64,
            play_delta_ms = -2i64,
            local_enabled = true,
            local_delay_ms = 80u64,
            last_err = "none",
            "audio stats"
        );
    });
    assert_eq!(lines.len(), 1);
    let line = &lines[0];
    assert!(line.contains("tx_frames=28600"));
    assert!(line.contains("rx_frames=9750"));
    assert!(line.contains("peak_i16=11534"));
    assert!(line.contains("last_err=none"));
    assert!(!line.contains("dropped_fields="));
}

#[test]
fn preserves_structured_bulk_stats_without_pin_redaction() {
    let ((), lines) = capture_logs_with_level(Level::DEBUG, || {
        tracing::debug!(
            subsystem = "storage",
            event = "bulk_send_stats",
            bytes_per_sec = 24_190_000u64,
            recv_bytes = 4_194_304u64,
            send_bytes = 4_194_304u64,
            rtt_ms = 131u64,
            cwnd = 885_123u64,
            lost_packets = 12u64,
            congestion_events = 3u64,
            mtu = 1452u64,
            sent_packets = 104_821u64,
            "FILE_BULK send stats"
        );
    });
    assert_eq!(lines.len(), 1);
    let line = &lines[0];
    assert!(line.contains("cwnd=885123"));
    assert!(line.contains("sent_packets=104821"));
    assert!(line.contains("bytes_per_sec=24190000"));
    assert!(line.contains("recv_bytes=4194304"));
    assert!(line.contains("send_bytes=4194304"));
    assert!(line.contains("mtu=1452"));
    assert!(!line.contains("[redacted]"));
}

#[test]
fn respects_level_gating_and_off_subscriber() {
    let ((), lines) = capture_logs_with_level(Level::INFO, || {
        tracing::debug!(subsystem = "quic", event = "hidden_debug");
        tracing::info!(subsystem = "quic", event = "visible_info");
    });
    assert_eq!(lines.len(), 1);
    assert!(lines[0].contains("visible_info"));

    let sink: LogSink = Arc::new(Mutex::new(Vec::new()));
    let off_sub = AllowlistSubscriber::with_sink(None, sink.clone());
    tracing::subscriber::with_default(off_sub, || {
        tracing::error!(subsystem = "quic", event = "silenced_error");
    });
    assert!(sink.lock().is_ok_and(|g| g.is_empty()));
}
