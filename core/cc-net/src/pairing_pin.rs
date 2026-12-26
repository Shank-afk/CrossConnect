//! 6-digit PIN pairing using SPAKE2 (Ed25519) + TLS exporter channel binding (`ADR-012`).

use std::future::Future;

use cc_protocol::identity::PeerId;
use cc_protocol::permissions::PeerRole;
use cc_protocol::state::{PairErrorCode, StateError};
use cc_protocol::wire::StreamKind;
use cc_protocol::wire::proto::{self, PairMessage, pair_message};
use spake2::{Ed25519Group, Identity, Password, Spake2};
use subtle::ConstantTimeEq;
use tracing::{info, warn};
use zeroize::Zeroizing;

use crate::error::NetError;
use crate::framing::{
    read_proto_frame, read_stream_kind, with_timeout, write_proto_frame, write_stream_header,
};
use crate::identity::CertHash;
use crate::pairing_common::{
    PairedPeerRecord, PairingCoordinator, close_on_protocol_violation, pairing_timeout,
    parse_pair_error, send_pair_error, send_pair_error_code,
};
use crate::pairing_confirm::{
    exchange_confirm_initiator, exchange_confirm_responder, extract_peer_ed25519_cert,
};
use crate::pairing_pin_crypto::{
    MAC_LEN, compute_confirm_mac, derive_confirm_key, export_channel_binding,
};

pub use crate::pairing_pin_crypto::{HKDF_INFO, PIN_LEN, PairingPin, TLS_EXPORTER_LABEL};

/// Fixed SPAKE2 identity tag for the initiator (`start_a`).
pub const SPAKE2_ID_INIT: &[u8] = b"cc-init";

/// Fixed SPAKE2 identity tag for the responder (`start_b`).
pub const SPAKE2_ID_RESP: &[u8] = b"cc-resp";

const MAX_PAKE_MSG_BYTES: usize = 256;

/// Runs the responder-side SPAKE2 PIN pairing protocol over `crossconnect-pair/1`.
///
/// Enforces mode-lock (`QR` rejected with `MODE_MISMATCH`), `max_in_flight = 1`,
/// atomic attempt decrement BEFORE replying with `PairPinPake`, no `DeviceInfo`
/// before mutual MAC proof, and strictly local `PeerRole` persistence.
pub async fn handle_pin_pair_responder<F, Fut>(
    conn: &quinn::Connection,
    coordinator: &PairingCoordinator,
    local_cert_hash: CertHash,
    local_info: &proto::DeviceInfo,
    approve: F,
) -> Result<PairedPeerRecord, NetError>
where
    F: FnOnce(proto::DeviceInfo, PeerId, CertHash) -> Fut,
    Fut: Future<Output = Option<PeerRole>>,
{
    let (mut send, mut recv) = with_timeout(pairing_timeout(), async {
        conn.accept_bi()
            .await
            .map_err(|err| NetError::Transport(format!("accept pairing stream failed: {err}")))
    })
    .await?;

    let kind = match with_timeout(pairing_timeout(), read_stream_kind(&mut recv)).await {
        Ok(kind) => kind,
        Err(err) => {
            close_on_protocol_violation(conn, &mut send, &err);
            return Err(err);
        }
    };
    if kind != StreamKind::Pairing {
        return Err(send_pair_error_code(&mut send, PairErrorCode::Rejected).await);
    }

    let first_msg: PairMessage = match with_timeout(
        pairing_timeout(),
        read_proto_frame(&mut recv, StreamKind::Pairing),
    )
    .await
    {
        Ok(msg) => msg,
        Err(err) => {
            close_on_protocol_violation(conn, &mut send, &err);
            return Err(err);
        }
    };

    let init_pake = match first_msg.body {
        Some(pair_message::Body::Pake(pake)) => pake,
        Some(pair_message::Body::QrRequest(_)) => {
            let err = coordinator.reject_wrong_mode().await;
            warn!(
                subsystem = "pair",
                event = "pin_mode_mismatch",
                code = err.pair_error_code().as_str(),
                "rejected QR pairing message while in PIN mode"
            );
            return Err(send_pair_error(&mut send, &err).await);
        }
        _ => return Err(send_pair_error_code(&mut send, PairErrorCode::Rejected).await),
    };

    if init_pake.message.is_empty() || init_pake.message.len() > MAX_PAKE_MSG_BYTES {
        return Err(send_pair_error_code(&mut send, PairErrorCode::Rejected).await);
    }

    // Anti-parallel-guessing invariant: decrement attempts_remaining and reserve
    // max_in_flight = 1 BEFORE emitting responder PairPinPake.
    let (_attempts_remaining, active_pin) = match coordinator.begin_pin_attempt().await {
        Ok(val) => val,
        Err(err) => {
            warn!(
                subsystem = "pair",
                event = "pin_attempt_blocked",
                code = err.pair_error_code().as_str(),
                "PIN pairing attempt denied"
            );
            return Err(send_pair_error(&mut send, &err).await);
        }
    };

    let ctx = ResponderPinCtx {
        conn,
        coordinator,
        server_cert_hash: local_cert_hash,
        local_info,
        pin: &active_pin,
        init_pake_msg: &init_pake.message,
    };
    let mut slot_released = false;
    let res = complete_pin_responder(&ctx, &mut send, &mut recv, &mut slot_released, approve).await;
    if res.is_err() && !slot_released {
        coordinator.abort_in_flight().await;
    }
    res
}

struct ResponderPinCtx<'a> {
    conn: &'a quinn::Connection,
    coordinator: &'a PairingCoordinator,
    server_cert_hash: CertHash,
    local_info: &'a proto::DeviceInfo,
    pin: &'a PairingPin,
    init_pake_msg: &'a [u8],
}

async fn complete_pin_responder<F, Fut>(
    ctx: &ResponderPinCtx<'_>,
    send: &mut quinn::SendStream,
    recv: &mut quinn::RecvStream,
    slot_released: &mut bool,
    approve: F,
) -> Result<PairedPeerRecord, NetError>
where
    F: FnOnce(proto::DeviceInfo, PeerId, CertHash) -> Fut,
    Fut: Future<Output = Option<PeerRole>>,
{
    let (cert_der, parsed) = extract_peer_ed25519_cert(ctx.conn)?;
    let client_cert_hash = parsed.cert_hash;

    let (spake_state, resp_pake_msg) = Spake2::<Ed25519Group>::start_b(
        &Password::new(ctx.pin.as_str().as_bytes()),
        &Identity::new(SPAKE2_ID_INIT),
        &Identity::new(SPAKE2_ID_RESP),
    );

    let shared_key = match spake_state.finish(ctx.init_pake_msg) {
        Ok(key) => Zeroizing::new(key),
        Err(_) => {
            *slot_released = true;
            return Err(fail_pin_attempt(ctx.coordinator, send).await);
        }
    };

    // No DeviceInfo emitted until mutual HMAC succeeds.
    let pake_reply = PairMessage {
        body: Some(pair_message::Body::Pake(proto::PairPinPake {
            message: resp_pake_msg,
        })),
    };
    write_proto_frame(send, StreamKind::Pairing, &pake_reply).await?;

    let exporter = export_channel_binding(ctx.conn, &client_cert_hash, &ctx.server_cert_hash)?;
    let k_conf = derive_confirm_key(&exporter, &shared_key)?;
    drop(shared_key);

    let confirm_msg: PairMessage = with_timeout(
        pairing_timeout(),
        read_proto_frame(recv, StreamKind::Pairing),
    )
    .await?;
    let init_confirm = match confirm_msg.body {
        Some(pair_message::Body::PinConfirm(confirm)) => confirm,
        _ => {
            *slot_released = true;
            return Err(fail_pin_attempt(ctx.coordinator, send).await);
        }
    };

    let expected_init_mac = compute_confirm_mac(
        &k_conf,
        b"init",
        &client_cert_hash,
        &ctx.server_cert_hash,
        &exporter,
    )?;
    let mac_valid = init_confirm.mac.len() == MAC_LEN
        && bool::from(expected_init_mac.ct_eq(init_confirm.mac.as_slice()));

    if !mac_valid {
        *slot_released = true;
        let net_err = fail_pin_attempt(ctx.coordinator, send).await;
        warn!(
            subsystem = "pair",
            event = "pin_mac_mismatch",
            "PIN confirmation MAC verification failed; no DeviceInfo disclosed"
        );
        return Err(net_err);
    }

    // Complete the PIN state machine immediately after mutual MAC verification
    // (before emitting resp_confirm or DeviceInfo) so active_pin is zeroized at
    // once and a post-MAC user reject or TTL expiry never triggers a bogus lockout.
    *slot_released = true;
    if let Err(err) = ctx.coordinator.finish_pin_attempt(true).await {
        return Err(send_pair_error(send, &err).await);
    }

    let resp_mac = compute_confirm_mac(
        &k_conf,
        b"resp",
        &ctx.server_cert_hash,
        &client_cert_hash,
        &exporter,
    )?;
    drop(k_conf);
    drop(exporter);

    let resp_confirm = PairMessage {
        body: Some(pair_message::Body::PinConfirm(proto::PairPinConfirm {
            mac: resp_mac.to_vec(),
        })),
    };
    write_proto_frame(send, StreamKind::Pairing, &resp_confirm).await?;

    let record =
        exchange_confirm_responder(send, recv, ctx.local_info, cert_der, parsed, approve).await?;
    info!(
        subsystem = "pair",
        event = "pin_pair_completed",
        peer_id = %record.peer_id.short_hex(),
        local_role = ?record.local_role,
        "PIN pairing completed"
    );
    Ok(record)
}

async fn fail_pin_attempt(
    coordinator: &PairingCoordinator,
    send: &mut quinn::SendStream,
) -> NetError {
    let err =
        coordinator
            .finish_pin_attempt(false)
            .await
            .err()
            .unwrap_or(StateError::PinMismatch {
                attempts_remaining: 0,
            });
    send_pair_error(send, &err).await
}

/// Runs the initiator-side SPAKE2 PIN pairing protocol over `crossconnect-pair/1`.
pub async fn run_pin_pair_initiator<F, Fut>(
    conn: &quinn::Connection,
    local_cert_hash: CertHash,
    pin: &PairingPin,
    local_info: &proto::DeviceInfo,
    approve: F,
) -> Result<PairedPeerRecord, NetError>
where
    F: FnOnce(proto::DeviceInfo, PeerId, CertHash) -> Fut,
    Fut: Future<Output = Option<PeerRole>>,
{
    let (cert_der, parsed) = extract_peer_ed25519_cert(conn)?;
    let server_cert_hash = parsed.cert_hash;

    let (mut send, mut recv) = conn
        .open_bi()
        .await
        .map_err(|err| NetError::Transport(format!("open pairing stream failed: {err}")))?;
    let _ = send.set_priority(StreamKind::Pairing.priority());
    write_stream_header(&mut send, StreamKind::Pairing).await?;

    let (spake_state, init_pake_msg) = Spake2::<Ed25519Group>::start_a(
        &Password::new(pin.as_str().as_bytes()),
        &Identity::new(SPAKE2_ID_INIT),
        &Identity::new(SPAKE2_ID_RESP),
    );
    let pake_req = PairMessage {
        body: Some(pair_message::Body::Pake(proto::PairPinPake {
            message: init_pake_msg,
        })),
    };
    write_proto_frame(&mut send, StreamKind::Pairing, &pake_req).await?;

    let reply: PairMessage = with_timeout(
        pairing_timeout(),
        read_proto_frame(&mut recv, StreamKind::Pairing),
    )
    .await?;
    let resp_pake = match reply.body {
        Some(pair_message::Body::Pake(pake)) => pake,
        Some(pair_message::Body::Error(err)) => return Err(parse_pair_error(&err)),
        _ => {
            return Err(NetError::Pairing(
                "expected PairPinPake reply from responder".to_owned(),
            ));
        }
    };
    if resp_pake.message.is_empty() || resp_pake.message.len() > MAX_PAKE_MSG_BYTES {
        return Err(NetError::Pairing("invalid responder PAKE size".to_owned()));
    }

    let shared_key = Zeroizing::new(
        spake_state
            .finish(&resp_pake.message)
            .map_err(|_| NetError::Pairing("SPAKE2 finish failed".to_owned()))?,
    );
    let exporter = export_channel_binding(conn, &local_cert_hash, &server_cert_hash)?;
    let k_conf = derive_confirm_key(&exporter, &shared_key)?;
    drop(shared_key);

    let init_mac = compute_confirm_mac(
        &k_conf,
        b"init",
        &local_cert_hash,
        &server_cert_hash,
        &exporter,
    )?;
    let confirm_req = PairMessage {
        body: Some(pair_message::Body::PinConfirm(proto::PairPinConfirm {
            mac: init_mac.to_vec(),
        })),
    };
    write_proto_frame(&mut send, StreamKind::Pairing, &confirm_req).await?;

    let confirm_reply: PairMessage = with_timeout(
        pairing_timeout(),
        read_proto_frame(&mut recv, StreamKind::Pairing),
    )
    .await?;
    let resp_confirm = match confirm_reply.body {
        Some(pair_message::Body::PinConfirm(confirm)) => confirm,
        Some(pair_message::Body::Error(err)) => return Err(parse_pair_error(&err)),
        _ => {
            return Err(NetError::Pairing(
                "expected PairPinConfirm from responder".to_owned(),
            ));
        }
    };
    let expected_resp_mac = compute_confirm_mac(
        &k_conf,
        b"resp",
        &server_cert_hash,
        &local_cert_hash,
        &exporter,
    )?;
    drop(k_conf);
    drop(exporter);

    if resp_confirm.mac.len() != MAC_LEN
        || !bool::from(expected_resp_mac.ct_eq(resp_confirm.mac.as_slice()))
    {
        return Err(NetError::PairRejected {
            code: PairErrorCode::PinMismatch,
            attempts_remaining: 0,
            lockout_seconds: 0,
        });
    }

    let record =
        exchange_confirm_initiator(&mut send, &mut recv, local_info, cert_der, parsed, approve)
            .await?;
    info!(
        subsystem = "pair",
        event = "pin_pair_completed",
        peer_id = %record.peer_id.short_hex(),
        local_role = ?record.local_role,
        "PIN pairing completed"
    );
    Ok(record)
}
