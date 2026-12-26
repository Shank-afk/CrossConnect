//! `PairError` wire conversion, flushing, and protocol-violation teardown helpers.

use std::time::Duration;

use cc_protocol::ERR_PROTOCOL_VIOLATION;
use cc_protocol::state::{PairErrorCode, StateError};
use cc_protocol::wire::StreamKind;
use cc_protocol::wire::proto::{self, PairMessage, pair_message};
use quinn::{SendStream, VarInt};

use crate::error::NetError;
use crate::framing::write_proto_frame;

const ERROR_FLUSH_TIMEOUT: Duration = Duration::from_millis(500);

pub(crate) fn state_err_to_net(err: StateError) -> NetError {
    let code = err.pair_error_code();
    match err {
        StateError::PinMismatch { attempts_remaining } => NetError::PairRejected {
            code,
            attempts_remaining,
            lockout_seconds: 0,
        },
        StateError::LockedOut { remaining_seconds } => NetError::PairRejected {
            code,
            attempts_remaining: 0,
            lockout_seconds: remaining_seconds,
        },
        _ => NetError::PairRejected {
            code,
            attempts_remaining: 0,
            lockout_seconds: 0,
        },
    }
}

async fn flush_and_finish_stream(send: &mut SendStream) {
    let _ = send.finish();
    // Wait briefly for peer ACK/close so dropping the Connection right after
    // returning Err does not abort the in-flight PairError frame.
    let _ = tokio::time::timeout(ERROR_FLUSH_TIMEOUT, send.stopped()).await;
}

pub(crate) async fn send_pair_error(send: &mut SendStream, err: &StateError) -> NetError {
    let net_err = state_err_to_net(err.clone());
    let (attempts_remaining, lockout_seconds) = match &net_err {
        NetError::PairRejected {
            attempts_remaining,
            lockout_seconds,
            ..
        } => (*attempts_remaining, *lockout_seconds),
        _ => (0, 0),
    };
    let msg = PairMessage {
        body: Some(pair_message::Body::Error(proto::PairError {
            code: err.pair_error_code().as_str().to_owned(),
            attempts_remaining,
            lockout_seconds,
        })),
    };
    if write_proto_frame(send, StreamKind::Pairing, &msg)
        .await
        .is_ok()
    {
        flush_and_finish_stream(send).await;
    }
    net_err
}

pub(crate) async fn send_pair_error_code(send: &mut SendStream, code: PairErrorCode) -> NetError {
    let msg = PairMessage {
        body: Some(pair_message::Body::Error(proto::PairError {
            code: code.as_str().to_owned(),
            attempts_remaining: 0,
            lockout_seconds: 0,
        })),
    };
    if write_proto_frame(send, StreamKind::Pairing, &msg)
        .await
        .is_ok()
    {
        flush_and_finish_stream(send).await;
    }
    NetError::PairRejected {
        code,
        attempts_remaining: 0,
        lockout_seconds: 0,
    }
}

pub(crate) fn close_on_protocol_violation(
    conn: &quinn::Connection,
    send: &mut SendStream,
    err: &NetError,
) {
    if matches!(err, NetError::Protocol(_)) {
        let code = VarInt::from_u32(ERR_PROTOCOL_VIOLATION);
        let _ = send.reset(code);
        conn.close(code, b"protocol violation");
    }
}

pub(crate) fn parse_pair_error(err: &proto::PairError) -> NetError {
    let code = match err.code.as_str() {
        "EXPIRED" => PairErrorCode::Expired,
        "INVALID_NONCE" => PairErrorCode::InvalidNonce,
        "PIN_MISMATCH" => PairErrorCode::PinMismatch,
        "LOCKED_OUT" => PairErrorCode::LockedOut,
        "BUSY" => PairErrorCode::Busy,
        "MODE_MISMATCH" => PairErrorCode::ModeMismatch,
        _ => PairErrorCode::Rejected,
    };
    NetError::PairRejected {
        code,
        attempts_remaining: err.attempts_remaining,
        lockout_seconds: err.lockout_seconds,
    }
}
