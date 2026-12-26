//! QR code pairing (`cc://pair/v1?`, 128-bit single-use nonce, 120 s monotonic TTL, `ADR-012`).

use core::fmt;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use cc_protocol::PROTOCOL_VERSION;
use cc_protocol::identity::PeerId;
use cc_protocol::permissions::PeerRole;
use cc_protocol::state::PairErrorCode;
use cc_protocol::wire::StreamKind;
use cc_protocol::wire::proto::{self, OsKind, PairMessage, pair_message};
use prost::Message as _;
use tracing::{info, warn};
use zeroize::Zeroizing;

use crate::discovery::sanitize_display_name;
use crate::error::NetError;
use crate::framing::{
    read_proto_frame, read_stream_kind, with_timeout, write_proto_frame, write_stream_header,
};
use crate::identity::CertHash;
use crate::pairing_common::{
    PairedPeerRecord, PairingCoordinator, close_on_protocol_violation, pairing_timeout,
    send_pair_error, send_pair_error_code,
};
use crate::pairing_confirm::{
    exchange_confirm_initiator, exchange_confirm_responder, extract_peer_ed25519_cert,
};

/// Canonical URI prefix for QR pairing payloads.
pub const QR_URI_PREFIX: &str = "cc://pair/v1?";

/// Byte length of the single-use CSPRNG QR pairing nonce (128 bits).
pub const QR_NONCE_LEN: usize = 16;

/// Upper bound on encoded QR URI string length before decoding.
pub const MAX_QR_URI_BYTES: usize = 4096;

/// Generated QR pairing offer containing the protobuf payload and encoded URI.
#[derive(Clone)]
pub struct QrPairingOffer {
    /// Raw protobuf payload (contains single-use nonce; do not log).
    pub payload: proto::QrPairingPayload,
    /// Encoded `cc://pair/v1?<base64url>` string for QR rendering (do not log).
    pub uri: String,
}

impl fmt::Debug for QrPairingOffer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("QrPairingOffer")
            .field("version", &self.payload.version)
            .field("quic_port", &self.payload.quic_port)
            .field("addrs_count", &self.payload.addrs.len())
            .field("nonce", &"[redacted]")
            .field("uri", &"[redacted]")
            .finish()
    }
}

/// Decoded and validated QR pairing offer on the initiator side.
///
/// `expires_at_unix_s_hint` is strictly a UI hint — responder's monotonic TTL
/// is authoritative so device clock skew never falsely rejects a fresh QR code.
#[derive(Clone)]
pub struct ValidatedQrOffer {
    /// Expected responder `PeerId` (`SHA-256(SPKI DER)`).
    pub peer_id: PeerId,
    /// Exact certificate SHA-256 pinned in TLS 1.3 `ServerCertVerifier`.
    pub cert_hash: CertHash,
    /// Single-use 128-bit pairing nonce.
    pub pairing_nonce: Zeroizing<[u8; QR_NONCE_LEN]>,
    /// Sanitized display name hint.
    pub display_name: String,
    /// Responder OS kind hint.
    pub os_kind: OsKind,
    /// Parsed IP-literal candidate socket addresses.
    pub socket_addrs: Vec<SocketAddr>,
    /// UI-only expiration hint in Unix seconds (never used to reject).
    pub expires_at_unix_s_hint: u64,
}

impl fmt::Debug for ValidatedQrOffer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ValidatedQrOffer")
            .field("peer_id", &self.peer_id)
            .field("cert_hash", &self.cert_hash)
            .field("display_name", &self.display_name)
            .field("os_kind", &self.os_kind)
            .field("addrs_count", &self.socket_addrs.len())
            .field("pairing_nonce", &"[redacted]")
            .finish()
    }
}

/// Encodes a [`proto::QrPairingPayload`] as `cc://pair/v1?<base64url>`.
pub fn encode_qr_uri(payload: &proto::QrPairingPayload) -> Result<String, NetError> {
    let _ = validate_qr_payload(payload)?;
    let bytes = payload.encode_to_vec();
    let encoded = URL_SAFE_NO_PAD.encode(bytes);
    let uri = format!("{QR_URI_PREFIX}{encoded}");
    if uri.len() > MAX_QR_URI_BYTES {
        return Err(NetError::InvalidQrPayload(
            "encoded QR URI exceeds size limit".to_owned(),
        ));
    }
    Ok(uri)
}

/// Decodes and validates a `cc://pair/v1?<base64url>` URI.
///
/// Ignores `expires_at_unix_s` for acceptance/rejection so skewed wall clocks
/// cannot reject fresh QR codes.
pub fn decode_qr_uri(uri: &str) -> Result<ValidatedQrOffer, NetError> {
    if uri.len() > MAX_QR_URI_BYTES {
        return Err(NetError::InvalidQrPayload(
            "QR URI exceeds maximum allowed length".to_owned(),
        ));
    }
    let Some(b64) = uri.strip_prefix(QR_URI_PREFIX) else {
        return Err(NetError::InvalidQrPayload(
            "missing cc://pair/v1? prefix".to_owned(),
        ));
    };
    if b64.is_empty() {
        return Err(NetError::InvalidQrPayload("empty QR payload".to_owned()));
    }
    let raw = URL_SAFE_NO_PAD
        .decode(b64)
        .map_err(|err| NetError::InvalidQrPayload(format!("invalid base64url: {err}")))?;
    let payload = proto::QrPairingPayload::decode(raw.as_slice())
        .map_err(|err| NetError::InvalidQrPayload(format!("invalid protobuf payload: {err}")))?;

    validate_qr_payload(&payload)
}

fn validate_qr_payload(payload: &proto::QrPairingPayload) -> Result<ValidatedQrOffer, NetError> {
    if payload.version != PROTOCOL_VERSION {
        return Err(NetError::InvalidQrPayload(format!(
            "unsupported QR payload version: {}",
            payload.version
        )));
    }
    let peer_id = PeerId::from_slice(&payload.peer_id).map_err(cc_protocol::ProtocolError::from)?;
    let cert_hash = CertHash::from_slice(&payload.cert_sha256)?;
    let nonce_arr: [u8; QR_NONCE_LEN] = payload
        .pairing_nonce
        .as_slice()
        .try_into()
        .map_err(|_| NetError::InvalidQrPayload("pairing_nonce must be 16 bytes".to_owned()))?;
    let quic_port = u16::try_from(payload.quic_port)
        .ok()
        .filter(|&p| p != 0)
        .ok_or_else(|| NetError::InvalidQrPayload("quic_port must be 1..=65535".to_owned()))?;
    if payload.addrs.is_empty() {
        return Err(NetError::InvalidQrPayload(
            "QR payload must include at least one IP literal".to_owned(),
        ));
    }
    let mut socket_addrs = Vec::with_capacity(payload.addrs.len());
    for addr_str in &payload.addrs {
        let ip: IpAddr = addr_str.parse().map_err(|_| {
            NetError::InvalidQrPayload("QR addrs entries must be IP literals".to_owned())
        })?;
        if ip.is_unspecified()
            || ip.is_multicast()
            || matches!(ip, IpAddr::V4(v4) if v4.is_broadcast())
        {
            return Err(NetError::InvalidQrPayload(
                "QR addrs entries must be unicast peer addresses".to_owned(),
            ));
        }
        socket_addrs.push(SocketAddr::new(ip, quic_port));
    }

    Ok(ValidatedQrOffer {
        peer_id,
        cert_hash,
        pairing_nonce: Zeroizing::new(nonce_arr),
        display_name: sanitize_display_name(&payload.display_name),
        os_kind: payload.os_kind(),
        socket_addrs,
        expires_at_unix_s_hint: payload.expires_at_unix_s,
    })
}

/// Runs the responder-side QR pairing protocol over an accepted `crossconnect-pair/1` connection.
///
/// Rejects PIN messages (`MODE_MISMATCH`), enforces single-use nonce and 120 s monotonic
/// TTL before disclosing `DeviceInfo`, and persists strictly the local role returned by `approve`.
pub async fn handle_qr_pair_responder<F, Fut>(
    conn: &quinn::Connection,
    coordinator: &PairingCoordinator,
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

    let qr_req = match first_msg.body {
        Some(pair_message::Body::QrRequest(req)) => req,
        Some(pair_message::Body::Pake(_) | pair_message::Body::PinConfirm(_)) => {
            let err = coordinator.reject_wrong_mode().await;
            warn!(
                subsystem = "pair",
                event = "qr_mode_mismatch",
                code = err.pair_error_code().as_str(),
                "rejected PIN pairing message while in QR mode"
            );
            return Err(send_pair_error(&mut send, &err).await);
        }
        _ => {
            return Err(send_pair_error_code(&mut send, PairErrorCode::Rejected).await);
        }
    };

    if let Err(err) = coordinator
        .begin_qr_and_verify_nonce(&qr_req.pairing_nonce)
        .await
    {
        warn!(
            subsystem = "pair",
            event = "qr_nonce_rejected",
            code = err.pair_error_code().as_str(),
            "QR pairing request rejected before DeviceInfo exchange"
        );
        return Err(send_pair_error(&mut send, &err).await);
    }

    let (cert_der, parsed) = match extract_peer_ed25519_cert(conn) {
        Ok(val) => val,
        Err(err) => {
            coordinator.abort_in_flight().await;
            return Err(err);
        }
    };

    let result =
        exchange_confirm_responder(&mut send, &mut recv, local_info, cert_der, parsed, approve)
            .await;

    match result {
        Ok(record) => {
            let _ = coordinator.finish_qr().await;
            info!(
                subsystem = "pair",
                event = "qr_pair_completed",
                peer_id = %record.peer_id.short_hex(),
                local_role = ?record.local_role,
                "QR pairing completed"
            );
            Ok(record)
        }
        Err(err) => {
            coordinator.abort_in_flight().await;
            Err(err)
        }
    }
}

/// Runs the initiator-side QR pairing protocol over a `crossconnect-pair/1` connection
/// whose TLS server verifier already pinned `offer.cert_hash`.
pub async fn run_qr_pair_initiator<F, Fut>(
    conn: &quinn::Connection,
    offer: &ValidatedQrOffer,
    local_info: &proto::DeviceInfo,
    approve: F,
) -> Result<PairedPeerRecord, NetError>
where
    F: FnOnce(proto::DeviceInfo, PeerId, CertHash) -> Fut,
    Fut: Future<Output = Option<PeerRole>>,
{
    let (cert_der, parsed) = extract_peer_ed25519_cert(conn)?;
    if parsed.peer_id != offer.peer_id {
        return Err(NetError::InvalidCertificate(
            "QR peer_id does not match responder certificate SPKI".to_owned(),
        ));
    }

    let (mut send, mut recv) = conn
        .open_bi()
        .await
        .map_err(|err| NetError::Transport(format!("open pairing stream failed: {err}")))?;
    let _ = send.set_priority(StreamKind::Pairing.priority());
    write_stream_header(&mut send, StreamKind::Pairing).await?;

    let req = PairMessage {
        body: Some(pair_message::Body::QrRequest(proto::PairQrRequest {
            pairing_nonce: offer.pairing_nonce.to_vec(),
        })),
    };
    write_proto_frame(&mut send, StreamKind::Pairing, &req).await?;

    let record =
        exchange_confirm_initiator(&mut send, &mut recv, local_info, cert_der, parsed, approve)
            .await?;
    info!(
        subsystem = "pair",
        event = "qr_pair_completed",
        peer_id = %record.peer_id.short_hex(),
        local_role = ?record.local_role,
        "QR pairing completed"
    );
    Ok(record)
}
