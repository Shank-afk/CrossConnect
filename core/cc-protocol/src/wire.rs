//! Generated Protobuf schema types plus stream framing codecs.
//!
//! Compact binary datagram codecs (`ADR-013`) live in the internal `datagram` module and are
//! re-exported here so callers can import all wire types from `cc_protocol::wire`.

use bytes::{BufMut, BytesMut};
use prost::Message;

pub use crate::datagram::{
    DATAGRAM_VERSION, Datagram, DatagramKind, GAMEPAD_STATE_LEN, GamepadStateDatagram,
    H264_SLICE_HEADER_LEN, H264SliceDatagram, MAX_DATAGRAM_BYTES, MAX_OPUS_DATAGRAM_BYTES,
    MOUSE_ABS_LEN, MOUSE_DELTA_LEN, MouseAbsDatagram, MouseDeltaDatagram, OPUS_AUDIO_HEADER_LEN,
    OpusDatagram,
};

/// Generated `crossconnect.v1` Protobuf types from `core/proto/crossconnect.proto`.
#[allow(
    clippy::doc_markdown,
    clippy::derive_partial_eq_without_eq,
    clippy::large_enum_variant,
    missing_docs
)]
pub mod proto {
    include!(concat!(env!("OUT_DIR"), "/crossconnect.v1.rs"));
}

/// Clipboard and bulk-file transfer framing limits.
pub const MAX_CLIPBOARD_FRAME_BYTES: usize = 256 * 1024;
pub const MAX_CLIPBOARD_TOTAL_BYTES: u64 = 16 * 1024 * 1024;
pub const FILE_BULK_HEADER_MAX_FRAME_BYTES: usize = 16 * 1024;
pub const FILE_BULK_DEFAULT_CHUNK_BYTES: usize = 64 * 1024;
pub const FILE_BULK_MAX_CHUNK_BYTES: usize = 1024 * 1024;

/// Errors returned by stream and datagram framing validation or codecs.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum WireError {
    /// Stream opened with an unrecognized `StreamKind` byte.
    #[error("unknown stream kind: {0:#04x}")]
    UnknownStreamKind(u8),

    /// Frame length exceeded the per-stream maximum before buffer allocation.
    #[error("frame length {length} exceeds limit {max} for stream kind {kind:?}")]
    FrameTooLarge {
        /// Stream kind whose cap was exceeded.
        kind: StreamKind,
        /// Declared or encoded frame length.
        length: usize,
        /// Maximum allowed length.
        max: usize,
    },

    /// Buffer had trailing unexpected bytes after a single frame.
    #[error("unexpected trailing bytes in frame: {0}")]
    TrailingBytes(usize),

    /// Protobuf payload failed to decode.
    #[error("protobuf decode failed: {0}")]
    ProtobufDecode(String),

    /// Protobuf payload failed to encode.
    #[error("protobuf encode failed: {0}")]
    ProtobufEncode(String),

    /// Datagram version bits did not match [`DATAGRAM_VERSION`].
    #[error("unsupported datagram version: {0}")]
    UnsupportedDatagramVersion(u8),

    /// Datagram kind bits were not recognized.
    #[error("unknown datagram kind: {0:#04x}")]
    UnknownDatagramKind(u8),

    /// Datagram shorter than required header or fixed payload length.
    #[error("truncated datagram: expected at least {expected} bytes, got {actual}")]
    TruncatedDatagram {
        /// Minimum required bytes.
        expected: usize,
        /// Actual packet length.
        actual: usize,
    },

    /// Fixed-size datagram had extra bytes or variable datagram exceeded its limit.
    #[error("invalid datagram length {actual} (expected {expected})")]
    InvalidDatagramLength {
        /// Expected exact or maximum length description.
        expected: String,
        /// Actual length.
        actual: usize,
    },

    /// Variable-length media datagram carried zero payload bytes.
    #[error("datagram kind {0:?} requires a non-empty payload")]
    EmptyDatagramPayload(DatagramKind),

    /// `H264_SLICE` had `slice_cnt == 0` or `slice_idx >= slice_cnt`.
    #[error("invalid H264 slice index {slice_idx} for slice_cnt {slice_cnt}")]
    InvalidH264SliceIndex {
        /// Slice index from header.
        slice_idx: u16,
        /// Total slices declared for the frame.
        slice_cnt: u16,
    },

    /// Clipboard item violated size cap, offset progression, or EOF invariant.
    #[error("invalid clipboard frame: {0}")]
    InvalidClipboardFrame(&'static str),

    /// `FILE_BULK` header violated `event_id` or `start_offset <= total_bytes`.
    #[error("invalid FILE_BULK header: {0}")]
    InvalidFileBulkHeader(&'static str),
}

/// QUIC stream type byte written once at the start of every stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum StreamKind {
    Pairing = 0x01,
    Control = 0x10,
    KvmReliable = 0x11,
    PeripheralCtrl = 0x12,
    Clipboard = 0x20,
    StorageRpc = 0x30,
    StorageRange = 0x31,
    FileBulk = 0x32,
    HistorySync = 0x40,
    DisplayCtrl = 0x50,
}

impl StreamKind {
    /// Returns the raw 1-byte wire discriminator.
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    /// Maximum allowed length-prefixed Protobuf frame size in bytes.
    #[must_use]
    pub const fn max_frame_len(self) -> usize {
        match self {
            Self::Pairing | Self::DisplayCtrl => 16 * 1024,
            Self::FileBulk => FILE_BULK_HEADER_MAX_FRAME_BYTES,
            Self::Control => 64 * 1024,
            Self::KvmReliable | Self::PeripheralCtrl => 4 * 1024,
            Self::Clipboard | Self::StorageRpc | Self::StorageRange | Self::HistorySync => {
                MAX_CLIPBOARD_FRAME_BYTES
            }
        }
    }

    /// QUIC send priority matching `docs/ARCHITECTURE.md` §5.4.
    #[must_use]
    pub const fn priority(self) -> i32 {
        match self {
            Self::Control | Self::KvmReliable => 10,
            Self::Pairing | Self::PeripheralCtrl | Self::DisplayCtrl => 5,
            Self::Clipboard | Self::StorageRpc => 0,
            Self::StorageRange => -2,
            Self::HistorySync => -5,
            Self::FileBulk => -10,
        }
    }

    /// Returns `true` only for `PAIRING`, which runs exclusively on `crossconnect-pair/1`.
    #[must_use]
    pub const fn is_pairing_only(self) -> bool {
        matches!(self, Self::Pairing)
    }
}

impl TryFrom<u8> for StreamKind {
    type Error = WireError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0x01 => Ok(Self::Pairing),
            0x10 => Ok(Self::Control),
            0x11 => Ok(Self::KvmReliable),
            0x12 => Ok(Self::PeripheralCtrl),
            0x20 => Ok(Self::Clipboard),
            0x30 => Ok(Self::StorageRpc),
            0x31 => Ok(Self::StorageRange),
            0x32 => Ok(Self::FileBulk),
            0x40 => Ok(Self::HistorySync),
            0x50 => Ok(Self::DisplayCtrl),
            other => Err(WireError::UnknownStreamKind(other)),
        }
    }
}

/// Writes the 1-byte `StreamKind` prefix at the start of a new QUIC stream.
pub fn encode_stream_header(kind: StreamKind, out: &mut BytesMut) {
    out.put_u8(kind.as_u8());
}

/// Parses the 1-byte `StreamKind` prefix.
pub fn decode_stream_kind(byte: u8) -> Result<StreamKind, WireError> {
    StreamKind::try_from(byte)
}

/// Pre-allocation guard validating a wire `FrameLen` before allocating a receive buffer.
pub fn validate_frame_len(kind: StreamKind, frame_len: u32) -> Result<usize, WireError> {
    let length = usize::try_from(frame_len).map_err(|_| WireError::FrameTooLarge {
        kind,
        length: usize::MAX,
        max: kind.max_frame_len(),
    })?;
    let max = kind.max_frame_len();
    if length > max {
        return Err(WireError::FrameTooLarge { kind, length, max });
    }
    Ok(length)
}

/// Encodes a length-prefixed Protobuf frame (`[u32be len][body]`) for `kind`.
pub fn encode_frame<M: Message>(
    kind: StreamKind,
    msg: &M,
    out: &mut BytesMut,
) -> Result<(), WireError> {
    let encoded_len = msg.encoded_len();
    let max = kind.max_frame_len();
    if encoded_len > max {
        return Err(WireError::FrameTooLarge {
            kind,
            length: encoded_len,
            max,
        });
    }
    let len_u32 = u32::try_from(encoded_len).map_err(|_| WireError::FrameTooLarge {
        kind,
        length: encoded_len,
        max,
    })?;
    out.reserve(4 + encoded_len);
    out.put_u32(len_u32);
    msg.encode(out)
        .map_err(|err| WireError::ProtobufEncode(err.to_string()))
}

/// Attempts to decode one length-prefixed Protobuf frame from the front of `buf`.
///
/// Validates `FrameLen` immediately upon reading the 4-byte prefix so callers
/// reject oversized frames before waiting for or allocating the payload body.
pub fn try_decode_frame<M: Message + Default>(
    kind: StreamKind,
    buf: &[u8],
) -> Result<Option<(M, usize)>, WireError> {
    if buf.len() < 4 {
        return Ok(None);
    }
    let frame_len = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]);
    let body_len = validate_frame_len(kind, frame_len)?;
    let total_len = 4usize
        .checked_add(body_len)
        .ok_or(WireError::FrameTooLarge {
            kind,
            length: usize::MAX,
            max: kind.max_frame_len(),
        })?;
    if buf.len() < total_len {
        return Ok(None);
    }
    let msg =
        M::decode(&buf[4..total_len]).map_err(|err| WireError::ProtobufDecode(err.to_string()))?;
    Ok(Some((msg, total_len)))
}

/// Decodes exactly one length-prefixed Protobuf frame, rejecting truncation or trailing bytes.
pub fn decode_frame<M: Message + Default>(kind: StreamKind, buf: &[u8]) -> Result<M, WireError> {
    let Some((msg, consumed)) = try_decode_frame(kind, buf)? else {
        return Err(WireError::ProtobufDecode("incomplete frame".to_owned()));
    };
    if consumed != buf.len() {
        return Err(WireError::TrailingBytes(buf.len() - consumed));
    }
    Ok(msg)
}

pub use crate::wire_transfer::{
    ClipboardAction, ClipboardChunkValidator, encode_file_bulk_start, validate_clipboard_header,
    validate_file_bulk_tail,
};
