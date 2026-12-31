use bytes::{Bytes, BytesMut};
use cc_protocol::wire::{
    ClipboardAction, ClipboardChunkValidator, Datagram, DatagramKind, GamepadStateDatagram,
    H264_SLICE_HEADER_LEN, H264SliceDatagram, MAX_CLIPBOARD_FRAME_BYTES, MAX_CLIPBOARD_TOTAL_BYTES,
    MAX_DATAGRAM_BYTES, MAX_OPUS_DATAGRAM_BYTES, MouseAbsDatagram, MouseDeltaDatagram,
    OPUS_AUDIO_HEADER_LEN, OpusDatagram, StreamKind, WireError, decode_frame, decode_stream_kind,
    encode_file_bulk_start, encode_frame, encode_stream_header, proto, try_decode_frame,
    validate_clipboard_header, validate_file_bulk_tail, validate_frame_len,
};
use prost::Message;

#[test]
fn stream_kind_round_trip_and_unknown_rejection() {
    let all = [
        (0x01, StreamKind::Pairing, 5, true),
        (0x10, StreamKind::Control, 10, false),
        (0x11, StreamKind::KvmReliable, 10, false),
        (0x12, StreamKind::PeripheralCtrl, 5, false),
        (0x20, StreamKind::Clipboard, 0, false),
        (0x30, StreamKind::StorageRpc, 0, false),
        (0x31, StreamKind::StorageRange, -2, false),
        (0x32, StreamKind::FileBulk, -10, false),
        (0x40, StreamKind::HistorySync, -5, false),
        (0x50, StreamKind::DisplayCtrl, 5, false),
    ];
    for (byte, kind, prio, pairing_only) in all {
        assert_eq!(decode_stream_kind(byte), Ok(kind));
        assert_eq!(kind.as_u8(), byte);
        assert_eq!(kind.priority(), prio);
        assert_eq!(kind.is_pairing_only(), pairing_only);
        let mut buf = BytesMut::new();
        encode_stream_header(kind, &mut buf);
        assert_eq!(&buf[..], &[byte]);
    }
    for bad in [0x00, 0x02, 0x0F, 0x13, 0x33, 0x7F, 0xFF] {
        assert_eq!(
            decode_stream_kind(bad),
            Err(WireError::UnknownStreamKind(bad))
        );
    }
}

#[test]
fn stream_frame_round_trip_concatenation_and_malformed_protobuf() {
    let ping = proto::ControlMessage {
        body: Some(proto::control_message::Body::Ping(proto::Ping {
            seq: 42,
            sent_at_us: 123_456,
        })),
    };
    let pong = proto::ControlMessage {
        body: Some(proto::control_message::Body::Pong(proto::Pong {
            seq: 42,
            echoed_sent_at_us: 123_456,
            responder_time_us: 123_500,
        })),
    };
    let mut buf = BytesMut::new();
    encode_frame(StreamKind::Control, &ping, &mut buf).unwrap();
    encode_frame(StreamKind::Control, &pong, &mut buf).unwrap();

    // Incomplete prefix yields Ok(None).
    assert_eq!(
        try_decode_frame::<proto::ControlMessage>(StreamKind::Control, &buf[..3]),
        Ok(None)
    );
    // Incomplete body yields Ok(None).
    assert_eq!(
        try_decode_frame::<proto::ControlMessage>(StreamKind::Control, &buf[..5]),
        Ok(None)
    );
    assert!(decode_frame::<proto::ControlMessage>(StreamKind::Control, &buf[..5]).is_err());

    // Exact single-frame decode rejects trailing bytes from concatenated second frame.
    assert!(matches!(
        decode_frame::<proto::ControlMessage>(StreamKind::Control, &buf),
        Err(WireError::TrailingBytes(_))
    ));

    // Sequential try_decode_frame decodes both frames cleanly.
    let (m1, n1) = try_decode_frame::<proto::ControlMessage>(StreamKind::Control, &buf)
        .unwrap()
        .unwrap();
    assert_eq!(m1, ping);
    let m2: proto::ControlMessage = decode_frame(StreamKind::Control, &buf[n1..]).unwrap();
    assert_eq!(m2, pong);

    // Malformed protobuf wire bytes (truncated varint) fail explicitly.
    let mut bad = BytesMut::new();
    bad.extend_from_slice(&2u32.to_be_bytes());
    bad.extend_from_slice(&[0x08, 0xFF]);
    assert!(matches!(
        decode_frame::<proto::ControlMessage>(StreamKind::Control, &bad),
        Err(WireError::ProtobufDecode(_))
    ));
}

#[test]
fn stream_frame_len_pre_allocation_guard() {
    // Reject u32::MAX immediately on just 4 bytes before allocating.
    let max_prefix = u32::MAX.to_be_bytes();
    assert!(matches!(
        try_decode_frame::<proto::KvmEvent>(StreamKind::KvmReliable, &max_prefix),
        Err(WireError::FrameTooLarge {
            kind: StreamKind::KvmReliable,
            ..
        })
    ));

    let kvm_max = StreamKind::KvmReliable.max_frame_len();
    assert_eq!(
        validate_frame_len(StreamKind::KvmReliable, kvm_max as u32),
        Ok(kvm_max)
    );
    assert!(matches!(
        validate_frame_len(StreamKind::KvmReliable, (kvm_max + 1) as u32),
        Err(WireError::FrameTooLarge {
            kind: StreamKind::KvmReliable,
            ..
        })
    ));

    // Encoding an oversized message is rejected before appending to buffer.
    let oversized = proto::KvmEvent {
        seq: 1,
        timestamp_us: 1,
        source_peripheral_id: "x".repeat(kvm_max + 16),
        body: None,
    };
    let mut out = BytesMut::new();
    assert!(matches!(
        encode_frame(StreamKind::KvmReliable, &oversized, &mut out),
        Err(WireError::FrameTooLarge { .. })
    ));
    assert!(out.is_empty());
}

#[test]
fn file_bulk_start_and_tail_validation() {
    let header = proto::FileStreamHeader {
        event_id: "evt-1".to_owned(),
        start_offset: 128,
        total_bytes: 512,
    };
    let mut buf = BytesMut::new();
    encode_file_bulk_start(&header, &mut buf).unwrap();
    assert_eq!(decode_stream_kind(buf[0]), Ok(StreamKind::FileBulk));
    let decoded: proto::FileStreamHeader = decode_frame(StreamKind::FileBulk, &buf[1..]).unwrap();
    assert_eq!(decoded, header);
    assert_eq!(validate_file_bulk_tail(&decoded), Ok(384));

    // Zero remaining bytes on exact resume is valid.
    let done = proto::FileStreamHeader {
        event_id: "evt-2".to_owned(),
        start_offset: 100,
        total_bytes: 100,
    };
    assert_eq!(validate_file_bulk_tail(&done), Ok(0));

    // Reject empty event_id and start_offset > total_bytes.
    let empty_id = proto::FileStreamHeader {
        event_id: String::new(),
        start_offset: 0,
        total_bytes: 10,
    };
    assert!(matches!(
        validate_file_bulk_tail(&empty_id),
        Err(WireError::InvalidFileBulkHeader(_))
    ));
    let bad_offset = proto::FileStreamHeader {
        event_id: "evt-3".to_owned(),
        start_offset: 11,
        total_bytes: 10,
    };
    assert!(matches!(
        validate_file_bulk_tail(&bad_offset),
        Err(WireError::InvalidFileBulkHeader(_))
    ));

    // Reject oversized FILE_BULK header frame (> 16 KiB).
    let huge = proto::FileStreamHeader {
        event_id: "e".repeat(20_000),
        start_offset: 0,
        total_bytes: 0,
    };
    let mut out = BytesMut::new();
    assert!(matches!(
        encode_file_bulk_start(&huge, &mut out),
        Err(WireError::FrameTooLarge {
            kind: StreamKind::FileBulk,
            ..
        })
    ));
}

#[test]
fn clipboard_header_and_chunk_validator_bounds() {
    let base = proto::ClipboardHeader {
        item_id: "cb-1".to_owned(),
        origin_peer_id: vec![0xAA; 32],
        clipboard_seq: 1,
        mime_type: "text/plain;charset=utf-8".to_owned(),
        total_bytes: 10,
        sha256: vec![0xBB; 32],
        concealed: false,
        is_screenshot: false,
    };
    assert_eq!(
        validate_clipboard_header(&base),
        Ok(ClipboardAction::Accept)
    );
    let concealed = proto::ClipboardHeader {
        concealed: true,
        ..base.clone()
    };
    assert_eq!(
        validate_clipboard_header(&concealed),
        Ok(ClipboardAction::SkipConcealed)
    );
    let empty = proto::ClipboardHeader {
        total_bytes: 0,
        ..base.clone()
    };
    assert_eq!(
        validate_clipboard_header(&empty),
        Ok(ClipboardAction::EmptyNoOp)
    );
    let too_big = proto::ClipboardHeader {
        total_bytes: MAX_CLIPBOARD_TOTAL_BYTES + 1,
        ..base
    };
    assert!(matches!(
        validate_clipboard_header(&too_big),
        Err(WireError::InvalidClipboardFrame(_))
    ));

    let mut v = ClipboardChunkValidator::new(10).unwrap();
    // Empty non-EOF chunk rejected (prevents progress-free DoS loop).
    assert!(
        v.push(&proto::ClipboardChunk {
            offset: 0,
            data: Vec::new(),
            eof: false,
        })
        .is_err()
    );
    v.push(&proto::ClipboardChunk {
        offset: 0,
        data: vec![1; 4],
        eof: false,
    })
    .unwrap();
    // u64::MAX offset rejected cleanly without overflow.
    assert!(
        v.push(&proto::ClipboardChunk {
            offset: u64::MAX,
            data: vec![2; 1],
            eof: true,
        })
        .is_err()
    );
    // Gap rejected.
    assert!(
        v.push(&proto::ClipboardChunk {
            offset: 5,
            data: vec![2; 5],
            eof: true,
        })
        .is_err()
    );
    // Early EOF rejected.
    assert!(
        v.push(&proto::ClipboardChunk {
            offset: 4,
            data: vec![2; 3],
            eof: true,
        })
        .is_err()
    );
    // Oversized chunk rejected.
    assert!(
        v.push(&proto::ClipboardChunk {
            offset: 4,
            data: vec![2; MAX_CLIPBOARD_FRAME_BYTES + 1],
            eof: false,
        })
        .is_err()
    );
    // Missing EOF on final byte rejected.
    assert!(
        v.push(&proto::ClipboardChunk {
            offset: 4,
            data: vec![2; 6],
            eof: false,
        })
        .is_err()
    );
    // Valid final chunk completes stream; subsequent chunk rejected.
    v.push(&proto::ClipboardChunk {
        offset: 4,
        data: vec![2; 6],
        eof: true,
    })
    .unwrap();
    assert!(v.is_complete());
    assert!(
        v.push(&proto::ClipboardChunk {
            offset: 10,
            data: Vec::new(),
            eof: true,
        })
        .is_err()
    );

    // Exact 16 MiB item across 64 x 256 KiB chunks succeeds.
    let mut full = ClipboardChunkValidator::new(MAX_CLIPBOARD_TOTAL_BYTES).unwrap();
    let chunk_count = MAX_CLIPBOARD_TOTAL_BYTES / MAX_CLIPBOARD_FRAME_BYTES as u64;
    for i in 0..chunk_count {
        full.push(&proto::ClipboardChunk {
            offset: i * MAX_CLIPBOARD_FRAME_BYTES as u64,
            data: vec![0x42; MAX_CLIPBOARD_FRAME_BYTES],
            eof: i + 1 == chunk_count,
        })
        .unwrap();
    }
    assert!(full.is_complete());
}

#[test]
fn datagram_all_six_adr013_kinds_and_bounds() {
    let mut buf = BytesMut::new();

    // 1. MOUSE_DELTA (13 B)
    let md = Datagram::MouseDelta(MouseDeltaDatagram {
        seq: 0x1234,
        dx: -120,
        dy: 340,
        scroll_x: -5,
        scroll_y: 12,
        buttons: 0b0001_0001,
        flags: 0x02,
    });
    md.encode(1500, &mut buf).unwrap();
    assert_eq!(buf.len(), 13);
    assert_eq!(Datagram::decode(&buf, 1500), Ok(md.clone()));
    assert!(Datagram::decode(&buf[..12], 1500).is_err());
    let mut extra = buf.clone();
    extra.extend_from_slice(&[0]);
    assert!(Datagram::decode(&extra, 1500).is_err());
    assert!(Datagram::decode(&buf, 12).is_err());
    let mut too_small_out = BytesMut::new();
    assert!(md.encode(12, &mut too_small_out).is_err());
    assert!(too_small_out.is_empty());

    // 2. MOUSE_ABS (9 B)
    buf.clear();
    let ma = Datagram::MouseAbs(MouseAbsDatagram {
        seq: 77,
        x_norm: 0,
        y_norm: 65535,
        buttons: 2,
        display_idx: 1,
    });
    ma.encode(1200, &mut buf).unwrap();
    assert_eq!(buf.len(), 9);
    assert_eq!(Datagram::decode(&buf, 1200), Ok(ma));
    assert!(Datagram::decode(&buf[..8], 1200).is_err());

    // 3. GAMEPAD_STATE (18 B)
    buf.clear();
    let gp = Datagram::GamepadState(GamepadStateDatagram {
        pad_id: 1,
        seq: 9001,
        buttons: 0xDEAD_BEEF,
        axes: [-32768, 0, 12345, 32767],
        triggers: [0, 255],
    });
    gp.encode(1200, &mut buf).unwrap();
    assert_eq!(buf.len(), 18);
    assert_eq!(Datagram::decode(&buf, 1200), Ok(gp));
    assert!(Datagram::decode(&buf[..17], 1200).is_err());

    // 4. OPUS_AUDIO (409 B VBR frame + max 640 B boundary)
    let opus_400 = Datagram::OpusAudio(OpusDatagram {
        stream_id: 3,
        seq: 11,
        pts_ms: 48_000,
        flags: 0x01,
        payload: Bytes::from(vec![0x5A; 400]),
    });
    buf.clear();
    opus_400.encode(1200, &mut buf).unwrap();
    assert_eq!(buf.len(), 409);
    assert_eq!(buf[0], 0x44);
    assert_eq!(Datagram::decode(&buf, 1200), Ok(opus_400.clone()));
    assert_eq!(
        Datagram::decode_bytes(buf.clone().freeze(), 1200),
        Ok(opus_400)
    );
    // Oversized buffer rejected before payload copy.
    let oversized_opus = vec![0x44; 10_000];
    assert!(matches!(
        Datagram::decode(&oversized_opus, 1200),
        Err(WireError::InvalidDatagramLength { .. })
    ));

    let opus_max = Datagram::OpusAudio(OpusDatagram {
        stream_id: 1,
        seq: 1,
        pts_ms: 20,
        flags: 0,
        payload: Bytes::from(vec![0x77; MAX_OPUS_DATAGRAM_BYTES - OPUS_AUDIO_HEADER_LEN]),
    });
    buf.clear();
    opus_max.encode(1500, &mut buf).unwrap();
    assert_eq!(buf.len(), MAX_OPUS_DATAGRAM_BYTES);
    assert_eq!(Datagram::decode(&buf, 1500), Ok(opus_max));

    let opus_over = Datagram::OpusAudio(OpusDatagram {
        stream_id: 1,
        seq: 1,
        pts_ms: 20,
        flags: 0,
        payload: Bytes::from(vec![
            0x77;
            MAX_OPUS_DATAGRAM_BYTES - OPUS_AUDIO_HEADER_LEN + 1
        ]),
    });
    buf.clear();
    assert!(opus_over.encode(1500, &mut buf).is_err());
    assert!(buf.is_empty());

    // 5. MIC_OPUS reuses OPUS_AUDIO header layout with kind 0x06
    let mic = Datagram::MicOpus(OpusDatagram {
        stream_id: 5,
        seq: 99,
        pts_ms: 1200,
        flags: 0x02,
        payload: Bytes::from(vec![0x33; 400]),
    });
    buf.clear();
    mic.encode(1200, &mut buf).unwrap();
    assert_eq!(buf.len(), 409);
    assert_eq!(buf[0], 0x46);
    assert_eq!(Datagram::decode(&buf, 1200), Ok(mic));
    assert!(Datagram::decode(&buf, 200).is_err());

    // Empty Opus / MicOpus payload rejected.
    let empty_mic = Datagram::MicOpus(OpusDatagram {
        stream_id: 0,
        seq: 0,
        pts_ms: 0,
        flags: 0,
        payload: Bytes::new(),
    });
    assert!(matches!(
        empty_mic.encode(1200, &mut BytesMut::new()),
        Err(WireError::EmptyDatagramPayload(DatagramKind::MicOpus))
    ));

    // 6. H264_SLICE (clamped to min(mtu, 1200))
    let max_h264_payload = MAX_DATAGRAM_BYTES - H264_SLICE_HEADER_LEN;
    let h264 = Datagram::H264Slice(H264SliceDatagram {
        stream_id: 2,
        frame_id: 1001,
        slice_idx: 1,
        slice_cnt: 3,
        flags: 0x0F,
        pts_us: 999_999,
        payload: Bytes::from(vec![0xAB; max_h264_payload]),
    });
    buf.clear();
    h264.encode(1500, &mut buf).unwrap();
    assert_eq!(buf.len(), MAX_DATAGRAM_BYTES);
    assert_eq!(buf[0], 0x45);
    assert_eq!(Datagram::decode(&buf, 1500), Ok(h264));
    assert!(Datagram::decode(&buf, 1000).is_err());

    let h264_over = Datagram::H264Slice(H264SliceDatagram {
        stream_id: 2,
        frame_id: 1001,
        slice_idx: 0,
        slice_cnt: 1,
        flags: 0,
        pts_us: 0,
        payload: Bytes::from(vec![0xAB; max_h264_payload + 1]),
    });
    assert!(h264_over.encode(1500, &mut BytesMut::new()).is_err());

    let h264_bad_slice = Datagram::H264Slice(H264SliceDatagram {
        stream_id: 2,
        frame_id: 1,
        slice_idx: 2,
        slice_cnt: 2,
        flags: 0,
        pts_us: 0,
        payload: Bytes::from_static(&[0x01]),
    });
    assert!(matches!(
        h264_bad_slice.encode(1200, &mut BytesMut::new()),
        Err(WireError::InvalidH264SliceIndex {
            slice_idx: 2,
            slice_cnt: 2
        })
    ));

    // Reject empty, wrong version, and unknown kind.
    assert!(matches!(
        Datagram::decode(&[], 1200),
        Err(WireError::TruncatedDatagram { .. })
    ));
    assert!(matches!(
        Datagram::decode(&[0x01], 1200),
        Err(WireError::UnsupportedDatagramVersion(0))
    ));
    assert!(matches!(
        Datagram::decode(&[0x81], 1200),
        Err(WireError::UnsupportedDatagramVersion(2))
    ));
    assert!(matches!(
        Datagram::decode(&[0x40], 1200),
        Err(WireError::UnknownDatagramKind(0x00))
    ));
    assert!(matches!(
        Datagram::decode(&[0x47], 1200),
        Err(WireError::UnknownDatagramKind(0x07))
    ));
    assert!(matches!(
        Datagram::decode(&[0x7F], 1200),
        Err(WireError::UnknownDatagramKind(0x3F))
    ));

    // Also verify prost-generated enum/message round-trip for QrPairingPayload.
    let qr = proto::QrPairingPayload {
        version: 1,
        peer_id: vec![1; 32],
        cert_sha256: vec![2; 32],
        pairing_nonce: vec![3; 16],
        display_name: "Mac".to_owned(),
        os_kind: proto::OsKind::Macos as i32,
        addrs: vec!["192.168.1.10".to_owned()],
        quic_port: 48900,
        expires_at_unix_s: 1_700_000_000,
    };
    let encoded = qr.encode_to_vec();
    assert_eq!(proto::QrPairingPayload::decode(&encoded[..]).unwrap(), qr);
}
