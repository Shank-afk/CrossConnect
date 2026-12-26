//! Compact binary datagram codecs (`ADR-013`).

use bytes::{BufMut, Bytes, BytesMut};

use crate::datagram_codec::{
    check_mtu, decode_gamepad_state, decode_mouse_abs, decode_mouse_delta, encode_h264,
    encode_opus, parse_h264, parse_header_and_mtu, parse_opus,
};
use crate::wire::WireError;

/// Compact datagram header version bits (`[version:2 | kind:6]`, `ADR-013`).
pub const DATAGRAM_VERSION: u8 = 0b01;

/// Upper bound on any QUIC datagram payload to avoid IPv4/IPv6 fragmentation.
pub const MAX_DATAGRAM_BYTES: usize = 1200;

/// Upper bound on `OPUS_AUDIO` and `MIC_OPUS` datagrams (9 B header + Opus frame).
pub const MAX_OPUS_DATAGRAM_BYTES: usize = 640;

/// Fixed total byte lengths and header sizes for compact datagrams.
pub const MOUSE_DELTA_LEN: usize = 13;
pub const MOUSE_ABS_LEN: usize = 9;
pub const GAMEPAD_STATE_LEN: usize = 18;
pub const OPUS_AUDIO_HEADER_LEN: usize = 9;
pub const H264_SLICE_HEADER_LEN: usize = 15;

/// Compact binary datagram discriminators (`ADR-013`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum DatagramKind {
    MouseDelta = 0x01,
    MouseAbs = 0x02,
    GamepadState = 0x03,
    OpusAudio = 0x04,
    H264Slice = 0x05,
    MicOpus = 0x06,
}

impl DatagramKind {
    /// Returns the 1-byte header combining [`DATAGRAM_VERSION`] and this kind.
    #[must_use]
    pub const fn header_byte(self) -> u8 {
        (DATAGRAM_VERSION << 6) | (self as u8)
    }

    /// Decodes `[version:2 | kind:6]` rejecting unknown versions or kinds.
    pub fn from_header_byte(byte: u8) -> Result<Self, WireError> {
        let version = byte >> 6;
        if version != DATAGRAM_VERSION {
            return Err(WireError::UnsupportedDatagramVersion(version));
        }
        match byte & 0x3F {
            0x01 => Ok(Self::MouseDelta),
            0x02 => Ok(Self::MouseAbs),
            0x03 => Ok(Self::GamepadState),
            0x04 => Ok(Self::OpusAudio),
            0x05 => Ok(Self::H264Slice),
            0x06 => Ok(Self::MicOpus),
            other => Err(WireError::UnknownDatagramKind(other)),
        }
    }
}

/// Relative mouse movement and scroll datagram (`13` bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MouseDeltaDatagram {
    pub seq: u16,
    pub dx: i16,
    pub dy: i16,
    pub scroll_x: i16,
    pub scroll_y: i16,
    pub buttons: u8,
    pub flags: u8,
}

/// Absolute normalized pointer datagram (`9` bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MouseAbsDatagram {
    pub seq: u16,
    pub x_norm: u16,
    pub y_norm: u16,
    pub buttons: u8,
    pub display_idx: u8,
}

/// Gamepad state datagram (`18` bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GamepadStateDatagram {
    pub pad_id: u8,
    pub seq: u16,
    pub buttons: u32,
    pub axes: [i16; 4],
    pub triggers: [u8; 2],
}

/// Opus audio frame datagram shared by `OPUS_AUDIO` and Phase 5 `MIC_OPUS` (`<= 640` bytes).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpusDatagram {
    pub stream_id: u8,
    pub seq: u16,
    pub pts_ms: u32,
    pub flags: u8,
    pub payload: Bytes,
}

/// H.264 slice datagram (`15` B header + NAL slice, `<= min(mtu, 1200)` bytes).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct H264SliceDatagram {
    pub stream_id: u8,
    pub frame_id: u32,
    pub slice_idx: u16,
    pub slice_cnt: u16,
    pub flags: u8,
    pub pts_us: u32,
    pub payload: Bytes,
}

/// Decoded compact binary datagram (`ADR-013`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Datagram {
    MouseDelta(MouseDeltaDatagram),
    MouseAbs(MouseAbsDatagram),
    GamepadState(GamepadStateDatagram),
    OpusAudio(OpusDatagram),
    H264Slice(H264SliceDatagram),
    MicOpus(OpusDatagram),
}

impl Datagram {
    /// Returns the datagram's [`DatagramKind`].
    #[must_use]
    pub const fn kind(&self) -> DatagramKind {
        match self {
            Self::MouseDelta(_) => DatagramKind::MouseDelta,
            Self::MouseAbs(_) => DatagramKind::MouseAbs,
            Self::GamepadState(_) => DatagramKind::GamepadState,
            Self::OpusAudio(_) => DatagramKind::OpusAudio,
            Self::H264Slice(_) => DatagramKind::H264Slice,
            Self::MicOpus(_) => DatagramKind::MicOpus,
        }
    }

    /// Encodes this datagram into `out`, enforcing `min(path_mtu, 1200)` and kind limits.
    pub fn encode(&self, path_mtu: usize, out: &mut BytesMut) -> Result<(), WireError> {
        let mtu_cap = path_mtu.min(MAX_DATAGRAM_BYTES);
        match self {
            Self::MouseDelta(p) => {
                check_mtu(MOUSE_DELTA_LEN, mtu_cap)?;
                out.reserve(MOUSE_DELTA_LEN);
                out.put_u8(DatagramKind::MouseDelta.header_byte());
                out.put_u16(p.seq);
                out.put_i16(p.dx);
                out.put_i16(p.dy);
                out.put_i16(p.scroll_x);
                out.put_i16(p.scroll_y);
                out.put_u8(p.buttons);
                out.put_u8(p.flags);
            }
            Self::MouseAbs(p) => {
                check_mtu(MOUSE_ABS_LEN, mtu_cap)?;
                out.reserve(MOUSE_ABS_LEN);
                out.put_u8(DatagramKind::MouseAbs.header_byte());
                out.put_u16(p.seq);
                out.put_u16(p.x_norm);
                out.put_u16(p.y_norm);
                out.put_u8(p.buttons);
                out.put_u8(p.display_idx);
            }
            Self::GamepadState(p) => {
                check_mtu(GAMEPAD_STATE_LEN, mtu_cap)?;
                out.reserve(GAMEPAD_STATE_LEN);
                out.put_u8(DatagramKind::GamepadState.header_byte());
                out.put_u8(p.pad_id);
                out.put_u16(p.seq);
                out.put_u32(p.buttons);
                for axis in p.axes {
                    out.put_i16(axis);
                }
                out.put_slice(&p.triggers);
            }
            Self::OpusAudio(p) => encode_opus(DatagramKind::OpusAudio, p, mtu_cap, out)?,
            Self::MicOpus(p) => encode_opus(DatagramKind::MicOpus, p, mtu_cap, out)?,
            Self::H264Slice(p) => encode_h264(p, mtu_cap, out)?,
        }
        Ok(())
    }

    /// Decodes a datagram from `buf`, rejecting unknown version/kind and length
    /// violations before allocating payload storage.
    pub fn decode(buf: &[u8], path_mtu: usize) -> Result<Self, WireError> {
        let (kind, mtu_cap) = parse_header_and_mtu(buf, path_mtu)?;
        match kind {
            DatagramKind::MouseDelta => decode_mouse_delta(buf, mtu_cap),
            DatagramKind::MouseAbs => decode_mouse_abs(buf, mtu_cap),
            DatagramKind::GamepadState => decode_gamepad_state(buf, mtu_cap),
            DatagramKind::OpusAudio => {
                let (hdr, payload) = parse_opus(kind, buf, mtu_cap)?;
                Ok(Self::OpusAudio(
                    hdr.with_payload(Bytes::copy_from_slice(payload)),
                ))
            }
            DatagramKind::MicOpus => {
                let (hdr, payload) = parse_opus(kind, buf, mtu_cap)?;
                Ok(Self::MicOpus(
                    hdr.with_payload(Bytes::copy_from_slice(payload)),
                ))
            }
            DatagramKind::H264Slice => {
                let (hdr, payload) = parse_h264(buf, mtu_cap)?;
                Ok(Self::H264Slice(
                    hdr.with_payload(Bytes::copy_from_slice(payload)),
                ))
            }
        }
    }

    /// Zero-copy decode from a [`Bytes`] buffer.
    pub fn decode_bytes(buf: Bytes, path_mtu: usize) -> Result<Self, WireError> {
        let (kind, mtu_cap) = parse_header_and_mtu(&buf, path_mtu)?;
        match kind {
            DatagramKind::MouseDelta => decode_mouse_delta(&buf, mtu_cap),
            DatagramKind::MouseAbs => decode_mouse_abs(&buf, mtu_cap),
            DatagramKind::GamepadState => decode_gamepad_state(&buf, mtu_cap),
            DatagramKind::OpusAudio => {
                let (hdr, _) = parse_opus(kind, &buf, mtu_cap)?;
                Ok(Self::OpusAudio(
                    hdr.with_payload(buf.slice(OPUS_AUDIO_HEADER_LEN..)),
                ))
            }
            DatagramKind::MicOpus => {
                let (hdr, _) = parse_opus(kind, &buf, mtu_cap)?;
                Ok(Self::MicOpus(
                    hdr.with_payload(buf.slice(OPUS_AUDIO_HEADER_LEN..)),
                ))
            }
            DatagramKind::H264Slice => {
                let (hdr, _) = parse_h264(&buf, mtu_cap)?;
                Ok(Self::H264Slice(
                    hdr.with_payload(buf.slice(H264_SLICE_HEADER_LEN..)),
                ))
            }
        }
    }
}
