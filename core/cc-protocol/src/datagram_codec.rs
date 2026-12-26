//! Internal binary datagram encode/decode helpers (`ADR-013`).

use bytes::{Buf, BufMut, Bytes, BytesMut};

use crate::datagram::{
    Datagram, DatagramKind, GAMEPAD_STATE_LEN, GamepadStateDatagram, H264_SLICE_HEADER_LEN,
    H264SliceDatagram, MAX_DATAGRAM_BYTES, MAX_OPUS_DATAGRAM_BYTES, MOUSE_ABS_LEN, MOUSE_DELTA_LEN,
    MouseAbsDatagram, MouseDeltaDatagram, OPUS_AUDIO_HEADER_LEN, OpusDatagram,
};
use crate::wire::WireError;

pub(crate) fn parse_header_and_mtu(
    buf: &[u8],
    path_mtu: usize,
) -> Result<(DatagramKind, usize), WireError> {
    let Some(&header) = buf.first() else {
        return Err(WireError::TruncatedDatagram {
            expected: 1,
            actual: 0,
        });
    };
    let kind = DatagramKind::from_header_byte(header)?;
    let mtu_cap = path_mtu.min(MAX_DATAGRAM_BYTES);
    Ok((kind, mtu_cap))
}

pub(crate) fn decode_mouse_delta(mut buf: &[u8], mtu_cap: usize) -> Result<Datagram, WireError> {
    expect_exact_len(buf.len(), MOUSE_DELTA_LEN)?;
    check_mtu(MOUSE_DELTA_LEN, mtu_cap)?;
    buf.advance(1);
    Ok(Datagram::MouseDelta(MouseDeltaDatagram {
        seq: buf.get_u16(),
        dx: buf.get_i16(),
        dy: buf.get_i16(),
        scroll_x: buf.get_i16(),
        scroll_y: buf.get_i16(),
        buttons: buf.get_u8(),
        flags: buf.get_u8(),
    }))
}

pub(crate) fn decode_mouse_abs(mut buf: &[u8], mtu_cap: usize) -> Result<Datagram, WireError> {
    expect_exact_len(buf.len(), MOUSE_ABS_LEN)?;
    check_mtu(MOUSE_ABS_LEN, mtu_cap)?;
    buf.advance(1);
    Ok(Datagram::MouseAbs(MouseAbsDatagram {
        seq: buf.get_u16(),
        x_norm: buf.get_u16(),
        y_norm: buf.get_u16(),
        buttons: buf.get_u8(),
        display_idx: buf.get_u8(),
    }))
}

pub(crate) fn decode_gamepad_state(mut buf: &[u8], mtu_cap: usize) -> Result<Datagram, WireError> {
    expect_exact_len(buf.len(), GAMEPAD_STATE_LEN)?;
    check_mtu(GAMEPAD_STATE_LEN, mtu_cap)?;
    buf.advance(1);
    Ok(Datagram::GamepadState(GamepadStateDatagram {
        pad_id: buf.get_u8(),
        seq: buf.get_u16(),
        buttons: buf.get_u32(),
        axes: [buf.get_i16(), buf.get_i16(), buf.get_i16(), buf.get_i16()],
        triggers: [buf.get_u8(), buf.get_u8()],
    }))
}

pub(crate) struct OpusHeader {
    stream_id: u8,
    seq: u16,
    pts_ms: u32,
    flags: u8,
}

impl OpusHeader {
    pub(crate) const fn with_payload(self, payload: Bytes) -> OpusDatagram {
        OpusDatagram {
            stream_id: self.stream_id,
            seq: self.seq,
            pts_ms: self.pts_ms,
            flags: self.flags,
            payload,
        }
    }
}

pub(crate) struct H264Header {
    stream_id: u8,
    frame_id: u32,
    slice_idx: u16,
    slice_cnt: u16,
    flags: u8,
    pts_us: u32,
}

impl H264Header {
    pub(crate) const fn with_payload(self, payload: Bytes) -> H264SliceDatagram {
        H264SliceDatagram {
            stream_id: self.stream_id,
            frame_id: self.frame_id,
            slice_idx: self.slice_idx,
            slice_cnt: self.slice_cnt,
            flags: self.flags,
            pts_us: self.pts_us,
            payload,
        }
    }
}

pub(crate) fn check_mtu(total: usize, mtu_cap: usize) -> Result<(), WireError> {
    if total > mtu_cap {
        return Err(WireError::InvalidDatagramLength {
            expected: format!("<= {mtu_cap}"),
            actual: total,
        });
    }
    Ok(())
}

fn expect_exact_len(actual: usize, expected: usize) -> Result<(), WireError> {
    if actual < expected {
        return Err(WireError::TruncatedDatagram { expected, actual });
    }
    if actual > expected {
        return Err(WireError::InvalidDatagramLength {
            expected: expected.to_string(),
            actual,
        });
    }
    Ok(())
}

pub(crate) fn encode_opus(
    kind: DatagramKind,
    p: &OpusDatagram,
    mtu_cap: usize,
    out: &mut BytesMut,
) -> Result<(), WireError> {
    if p.payload.is_empty() {
        return Err(WireError::EmptyDatagramPayload(kind));
    }
    let cap = MAX_OPUS_DATAGRAM_BYTES.min(mtu_cap);
    let total = OPUS_AUDIO_HEADER_LEN.checked_add(p.payload.len()).ok_or(
        WireError::InvalidDatagramLength {
            expected: format!("<= {cap}"),
            actual: usize::MAX,
        },
    )?;
    check_mtu(total, cap)?;
    out.reserve(total);
    out.put_u8(kind.header_byte());
    out.put_u8(p.stream_id);
    out.put_u16(p.seq);
    out.put_u32(p.pts_ms);
    out.put_u8(p.flags);
    out.put_slice(&p.payload);
    Ok(())
}

pub(crate) fn parse_opus(
    kind: DatagramKind,
    mut buf: &[u8],
    mtu_cap: usize,
) -> Result<(OpusHeader, &[u8]), WireError> {
    if buf.len() < OPUS_AUDIO_HEADER_LEN {
        return Err(WireError::TruncatedDatagram {
            expected: OPUS_AUDIO_HEADER_LEN,
            actual: buf.len(),
        });
    }
    check_mtu(buf.len(), MAX_OPUS_DATAGRAM_BYTES.min(mtu_cap))?;
    buf.advance(1);
    let hdr = OpusHeader {
        stream_id: buf.get_u8(),
        seq: buf.get_u16(),
        pts_ms: buf.get_u32(),
        flags: buf.get_u8(),
    };
    if buf.is_empty() {
        return Err(WireError::EmptyDatagramPayload(kind));
    }
    Ok((hdr, buf))
}

pub(crate) fn encode_h264(
    p: &H264SliceDatagram,
    mtu_cap: usize,
    out: &mut BytesMut,
) -> Result<(), WireError> {
    if p.payload.is_empty() {
        return Err(WireError::EmptyDatagramPayload(DatagramKind::H264Slice));
    }
    if p.slice_cnt == 0 || p.slice_idx >= p.slice_cnt {
        return Err(WireError::InvalidH264SliceIndex {
            slice_idx: p.slice_idx,
            slice_cnt: p.slice_cnt,
        });
    }
    let total = H264_SLICE_HEADER_LEN.checked_add(p.payload.len()).ok_or(
        WireError::InvalidDatagramLength {
            expected: format!("<= {mtu_cap}"),
            actual: usize::MAX,
        },
    )?;
    check_mtu(total, mtu_cap)?;
    out.reserve(total);
    out.put_u8(DatagramKind::H264Slice.header_byte());
    out.put_u8(p.stream_id);
    out.put_u32(p.frame_id);
    out.put_u16(p.slice_idx);
    out.put_u16(p.slice_cnt);
    out.put_u8(p.flags);
    out.put_u32(p.pts_us);
    out.put_slice(&p.payload);
    Ok(())
}

pub(crate) fn parse_h264(mut buf: &[u8], mtu_cap: usize) -> Result<(H264Header, &[u8]), WireError> {
    if buf.len() < H264_SLICE_HEADER_LEN {
        return Err(WireError::TruncatedDatagram {
            expected: H264_SLICE_HEADER_LEN,
            actual: buf.len(),
        });
    }
    check_mtu(buf.len(), mtu_cap)?;
    buf.advance(1);
    let hdr = H264Header {
        stream_id: buf.get_u8(),
        frame_id: buf.get_u32(),
        slice_idx: buf.get_u16(),
        slice_cnt: buf.get_u16(),
        flags: buf.get_u8(),
        pts_us: buf.get_u32(),
    };
    if hdr.slice_cnt == 0 || hdr.slice_idx >= hdr.slice_cnt {
        return Err(WireError::InvalidH264SliceIndex {
            slice_idx: hdr.slice_idx,
            slice_cnt: hdr.slice_cnt,
        });
    }
    if buf.is_empty() {
        return Err(WireError::EmptyDatagramPayload(DatagramKind::H264Slice));
    }
    Ok((hdr, buf))
}
