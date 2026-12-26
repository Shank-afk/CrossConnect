//! Post-proof mutual `PairConfirm` exchange and certificate extraction helpers.

use std::future::Future;
use std::time::Duration;

use cc_protocol::PROTOCOL_VERSION;
use cc_protocol::identity::PeerId;
use cc_protocol::paths::MAX_MDNS_DISPLAY_NAME_BYTES;
use cc_protocol::permissions::{PeerPermissions, PeerRole};
use cc_protocol::state::PairErrorCode;
use cc_protocol::wire::StreamKind;
use cc_protocol::wire::proto::{self, PairMessage, pair_message};
use quinn::{RecvStream, SendStream};
use rustls::pki_types::CertificateDer;

use crate::error::NetError;
use crate::framing::{read_proto_frame, with_timeout, write_proto_frame};
use crate::identity::{CertHash, ParsedEd25519Cert, parse_ed25519_cert};
use crate::pairing_common::{
    PairedPeerRecord, pairing_confirm_timeout, pairing_timeout, parse_pair_error,
    send_pair_error_code,
};

pub(crate) fn extract_peer_ed25519_cert(
    conn: &quinn::Connection,
) -> Result<(Vec<u8>, ParsedEd25519Cert), NetError> {
    let identity = conn
        .peer_identity()
        .ok_or_else(|| NetError::InvalidCertificate("missing peer TLS identity".to_owned()))?;
    let chain = identity
        .downcast::<Vec<CertificateDer<'static>>>()
        .map_err(|_| NetError::InvalidCertificate("unexpected peer identity type".to_owned()))?;
    if chain.len() != 1 {
        return Err(NetError::InvalidCertificate(
            "expected exactly one self-signed peer certificate".to_owned(),
        ));
    }
    let der = chain[0].as_ref().to_vec();
    let parsed = parse_ed25519_cert(&der)?;
    Ok((der, parsed))
}

pub(crate) fn validate_device_info(
    info: &mut proto::DeviceInfo,
    cert_peer_id: PeerId,
) -> Result<(), NetError> {
    if info.protocol_version != PROTOCOL_VERSION {
        return Err(NetError::Pairing(format!(
            "unsupported peer protocol_version: {} (expected {PROTOCOL_VERSION})",
            info.protocol_version
        )));
    }
    if info.peer_id != cert_peer_id.as_bytes() {
        return Err(NetError::Pairing(
            "DeviceInfo.peer_id does not match authenticated certificate SPKI".to_owned(),
        ));
    }
    info.display_name =
        cc_protocol::paths::sanitize_display_name(&info.display_name, MAX_MDNS_DISPLAY_NAME_BYTES);
    Ok(())
}

/// Executes the 3-frame post-proof mutual `PairConfirm` exchange on the responder side.
///
/// Always assigns `local_role` strictly from `approve`; remote `assigned_role` is
/// recorded only in `remote_assigned_role_hint`.
pub(crate) async fn exchange_confirm_responder<F, Fut>(
    send: &mut SendStream,
    recv: &mut RecvStream,
    local_info: &proto::DeviceInfo,
    cert_der: Vec<u8>,
    parsed: ParsedEd25519Cert,
    approve: F,
) -> Result<PairedPeerRecord, NetError>
where
    F: FnOnce(proto::DeviceInfo, PeerId, CertHash) -> Fut,
    Fut: Future<Output = Option<PeerRole>>,
{
    let initial = PairMessage {
        body: Some(pair_message::Body::FinalConfirm(proto::PairConfirm {
            accepted: true,
            assigned_role: proto::PeerRole::Unspecified as i32,
            device_info: Some(local_info.clone()),
        })),
    };
    write_proto_frame(send, StreamKind::Pairing, &initial).await?;

    // Post-proof confirmation waits for human review (up to 60 s + 5 s grace).
    let msg: PairMessage = with_timeout(
        pairing_confirm_timeout(),
        read_proto_frame(recv, StreamKind::Pairing),
    )
    .await?;
    let init_confirm = match msg.body {
        Some(pair_message::Body::FinalConfirm(confirm)) => confirm,
        Some(pair_message::Body::Error(err)) => return Err(parse_pair_error(&err)),
        _ => return Err(send_pair_error_code(send, PairErrorCode::Rejected).await),
    };
    if !init_confirm.accepted {
        return Err(send_pair_error_code(send, PairErrorCode::Rejected).await);
    }
    let remote_assigned_role_hint = PeerRole::from_proto(init_confirm.assigned_role());
    let Some(mut remote_info) = init_confirm.device_info else {
        return Err(send_pair_error_code(send, PairErrorCode::Rejected).await);
    };
    validate_device_info(&mut remote_info, parsed.peer_id)?;

    let Some(local_role) = approve(remote_info.clone(), parsed.peer_id, parsed.cert_hash).await
    else {
        return Err(send_pair_error_code(send, PairErrorCode::Rejected).await);
    };

    let commit = PairMessage {
        body: Some(pair_message::Body::FinalConfirm(proto::PairConfirm {
            accepted: true,
            assigned_role: local_role.to_proto() as i32,
            device_info: Some(local_info.clone()),
        })),
    };
    write_proto_frame(send, StreamKind::Pairing, &commit).await?;
    let _ = send.finish();
    // Briefly await initiator's stream FIN so callers closing `conn` right after
    // return do not discard the in-flight `commit` frame.
    let mut drain = [0u8; 1];
    let _ = tokio::time::timeout(Duration::from_secs(2), recv.read(&mut drain)).await;

    Ok(PairedPeerRecord {
        peer_id: parsed.peer_id,
        cert_der,
        cert_hash: parsed.cert_hash,
        remote_device_info: remote_info,
        local_role,
        local_permissions: PeerPermissions::default_for_local_role(local_role),
        remote_assigned_role_hint,
    })
}

/// Executes the 3-frame post-proof mutual `PairConfirm` exchange on the initiator side.
///
/// Always assigns `local_role` strictly from `approve`; remote `assigned_role` is
/// recorded only in `remote_assigned_role_hint`.
pub(crate) async fn exchange_confirm_initiator<F, Fut>(
    send: &mut SendStream,
    recv: &mut RecvStream,
    local_info: &proto::DeviceInfo,
    cert_der: Vec<u8>,
    parsed: ParsedEd25519Cert,
    approve: F,
) -> Result<PairedPeerRecord, NetError>
where
    F: FnOnce(proto::DeviceInfo, PeerId, CertHash) -> Fut,
    Fut: Future<Output = Option<PeerRole>>,
{
    let msg: PairMessage = with_timeout(
        pairing_timeout(),
        read_proto_frame(recv, StreamKind::Pairing),
    )
    .await?;
    let resp_initial = match msg.body {
        Some(pair_message::Body::FinalConfirm(confirm)) => confirm,
        Some(pair_message::Body::Error(err)) => return Err(parse_pair_error(&err)),
        _ => {
            return Err(NetError::Pairing(
                "expected PairConfirm from responder".to_owned(),
            ));
        }
    };
    if !resp_initial.accepted {
        return Err(NetError::PairRejected {
            code: PairErrorCode::Rejected,
            attempts_remaining: 0,
            lockout_seconds: 0,
        });
    }
    let Some(mut remote_info) = resp_initial.device_info else {
        return Err(NetError::Pairing(
            "missing DeviceInfo in responder PairConfirm".to_owned(),
        ));
    };
    validate_device_info(&mut remote_info, parsed.peer_id)?;

    let Some(local_role) = approve(remote_info.clone(), parsed.peer_id, parsed.cert_hash).await
    else {
        return Err(send_pair_error_code(send, PairErrorCode::Rejected).await);
    };

    let init_confirm = PairMessage {
        body: Some(pair_message::Body::FinalConfirm(proto::PairConfirm {
            accepted: true,
            assigned_role: local_role.to_proto() as i32,
            device_info: Some(local_info.clone()),
        })),
    };
    write_proto_frame(send, StreamKind::Pairing, &init_confirm).await?;

    // Responder waits for its local user to review and tap Confirm (up to 60 s + 5 s grace).
    let commit_msg: PairMessage = with_timeout(
        pairing_confirm_timeout(),
        read_proto_frame(recv, StreamKind::Pairing),
    )
    .await?;
    let commit = match commit_msg.body {
        Some(pair_message::Body::FinalConfirm(confirm)) => confirm,
        Some(pair_message::Body::Error(err)) => return Err(parse_pair_error(&err)),
        _ => {
            return Err(NetError::Pairing(
                "expected final PairConfirm commit".to_owned(),
            ));
        }
    };
    if !commit.accepted {
        return Err(NetError::PairRejected {
            code: PairErrorCode::Rejected,
            attempts_remaining: 0,
            lockout_seconds: 0,
        });
    }
    let remote_assigned_role_hint = PeerRole::from_proto(commit.assigned_role());
    if let Some(mut info) = commit.device_info {
        validate_device_info(&mut info, parsed.peer_id)?;
    }
    let _ = send.finish();

    Ok(PairedPeerRecord {
        peer_id: parsed.peer_id,
        cert_der,
        cert_hash: parsed.cert_hash,
        remote_device_info: remote_info,
        local_role,
        local_permissions: PeerPermissions::default_for_local_role(local_role),
        remote_assigned_role_hint,
    })
}
