//! Shared async helpers for `StreamKind` headers and bounded Protobuf framing.

use std::time::Duration;

use bytes::BytesMut;
use cc_protocol::ERR_PROTOCOL_VIOLATION;
use cc_protocol::wire::{StreamKind, decode_stream_kind, encode_frame, validate_frame_len};
use prost::Message;
use quinn::{RecvStream, SendStream, VarInt};

use crate::error::NetError;

/// Writes the 1-byte `StreamKind` prefix at the start of a QUIC stream.
pub(crate) async fn write_stream_header(
    send: &mut SendStream,
    kind: StreamKind,
) -> Result<(), NetError> {
    send.write_all(&[kind.as_u8()])
        .await
        .map_err(|err| NetError::Transport(format!("stream header write failed: {err}")))
}

/// Reads and validates the 1-byte `StreamKind` prefix, resetting on unknown bytes.
pub(crate) async fn read_stream_kind(recv: &mut RecvStream) -> Result<StreamKind, NetError> {
    let mut byte = [0u8; 1];
    recv.read_exact(&mut byte)
        .await
        .map_err(|err| NetError::Transport(format!("stream header read failed: {err}")))?;
    match decode_stream_kind(byte[0]) {
        Ok(kind) => Ok(kind),
        Err(err) => {
            let _ = recv.stop(VarInt::from_u32(ERR_PROTOCOL_VIOLATION));
            Err(cc_protocol::ProtocolError::from(err).into())
        }
    }
}

/// Encodes and writes one length-prefixed Protobuf frame for `kind`.
pub(crate) async fn write_proto_frame<M: Message>(
    send: &mut SendStream,
    kind: StreamKind,
    msg: &M,
) -> Result<(), NetError> {
    let mut buf = BytesMut::new();
    encode_frame(kind, msg, &mut buf).map_err(cc_protocol::ProtocolError::from)?;
    send.write_all(&buf)
        .await
        .map_err(|err| NetError::Transport(format!("frame write failed: {err}")))
}

/// Reads and decodes one length-prefixed Protobuf frame, validating `FrameLen`
/// before allocating any payload buffer.
pub(crate) async fn read_proto_frame<M: Message + Default>(
    recv: &mut RecvStream,
    kind: StreamKind,
) -> Result<M, NetError> {
    let mut len_buf = [0u8; 4];
    recv.read_exact(&mut len_buf)
        .await
        .map_err(|err| NetError::Transport(format!("frame length read failed: {err}")))?;
    let frame_len = u32::from_be_bytes(len_buf);
    let body_len = match validate_frame_len(kind, frame_len) {
        Ok(len) => len,
        Err(err) => {
            let _ = recv.stop(VarInt::from_u32(ERR_PROTOCOL_VIOLATION));
            return Err(cc_protocol::ProtocolError::from(err).into());
        }
    };
    let mut body = vec![0u8; body_len];
    recv.read_exact(&mut body)
        .await
        .map_err(|err| NetError::Transport(format!("frame body read failed: {err}")))?;
    M::decode(&body[..]).map_err(|err| {
        let _ = recv.stop(VarInt::from_u32(ERR_PROTOCOL_VIOLATION));
        NetError::Protocol(cc_protocol::wire::WireError::ProtobufDecode(err.to_string()).into())
    })
}

/// Runs a framing future under a strict timeout.
pub(crate) async fn with_timeout<T>(
    dur: Duration,
    fut: impl std::future::Future<Output = Result<T, NetError>>,
) -> Result<T, NetError> {
    tokio::time::timeout(dur, fut)
        .await
        .map_err(|_| NetError::Timeout)?
}
