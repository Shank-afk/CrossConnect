//! Initiator-side pairing connection helpers (`connect_pair_qr`, `connect_pair_pin`).

use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use cc_protocol::QUIC_PAIR_SNI;
use cc_protocol::identity::PeerId;
use cc_protocol::permissions::PeerRole;
use cc_protocol::wire::proto;
use quinn::{Endpoint, VarInt};

use crate::error::NetError;
use crate::identity::{CertHash, DeviceIdentity};
use crate::pairing_common::PairedPeerRecord;
use crate::pairing_pin::{PairingPin, run_pin_pair_initiator};
use crate::pairing_qr::{ValidatedQrOffer, run_qr_pair_initiator};
use crate::tls::{build_pair_pin_client_config, build_pair_qr_client_config};

/// Connects to a pairing responder with `offer.cert_hash` pinned and executes QR pairing.
pub async fn connect_pair_qr<F, Fut>(
    identity: &DeviceIdentity,
    addr: SocketAddr,
    offer: &ValidatedQrOffer,
    local_info: &proto::DeviceInfo,
    approve: F,
) -> Result<PairedPeerRecord, NetError>
where
    F: FnOnce(proto::DeviceInfo, PeerId, CertHash) -> Fut,
    Fut: Future<Output = Option<PeerRole>>,
{
    connect_pair_qr_any(
        identity,
        std::slice::from_ref(&addr),
        offer,
        local_info,
        Duration::from_secs(10),
        approve,
    )
    .await
}

/// Tries every candidate QR address sequentially with `per_addr_timeout` for the QUIC/TLS
/// handshake, then executes QR pairing over the first reachable responder endpoint.
pub async fn connect_pair_qr_any<F, Fut>(
    identity: &DeviceIdentity,
    addrs: &[SocketAddr],
    offer: &ValidatedQrOffer,
    local_info: &proto::DeviceInfo,
    per_addr_timeout: Duration,
    approve: F,
) -> Result<PairedPeerRecord, NetError>
where
    F: FnOnce(proto::DeviceInfo, PeerId, CertHash) -> Fut,
    Fut: Future<Output = Option<PeerRole>>,
{
    connect_pair_qr_any_with_addr(
        identity,
        addrs,
        offer,
        local_info,
        per_addr_timeout,
        approve,
    )
    .await
    .map(|(record, _)| record)
}

/// Same as [`connect_pair_qr_any`], returning the reachable responder address
/// (preserving any IPv6 `scope_id`) for post-pair dialing.
pub async fn connect_pair_qr_any_with_addr<F, Fut>(
    identity: &DeviceIdentity,
    addrs: &[SocketAddr],
    offer: &ValidatedQrOffer,
    local_info: &proto::DeviceInfo,
    per_addr_timeout: Duration,
    approve: F,
) -> Result<(PairedPeerRecord, SocketAddr), NetError>
where
    F: FnOnce(proto::DeviceInfo, PeerId, CertHash) -> Fut,
    Fut: Future<Output = Option<PeerRole>>,
{
    if addrs.is_empty() {
        return Err(NetError::InvalidQrPayload(
            "QR payload contains no valid peer address".to_owned(),
        ));
    }
    let client_cfg = build_pair_qr_client_config(identity, offer.cert_hash)?;
    let mut last_err = NetError::Timeout;
    let mut connected = None;
    for &addr in addrs {
        let endpoint = match ephemeral_client_endpoint(addr.ip(), client_cfg.clone()) {
            Ok(ep) => ep,
            Err(err) => {
                last_err = err;
                continue;
            }
        };
        let connecting = match endpoint.connect(addr, QUIC_PAIR_SNI) {
            Ok(c) => c,
            Err(err) => {
                endpoint.close(VarInt::from_u32(0), b"retry");
                last_err = NetError::Transport(format!("QR connect failed: {err}"));
                continue;
            }
        };
        match tokio::time::timeout(per_addr_timeout, connecting).await {
            Ok(Ok(conn)) => {
                connected = Some((endpoint, conn));
                break;
            }
            Ok(Err(err)) => {
                endpoint.close(VarInt::from_u32(0), b"retry");
                last_err = NetError::Transport(format!("QR TLS handshake failed: {err}"));
            }
            Err(_) => {
                endpoint.close(VarInt::from_u32(0), b"timeout");
                last_err = NetError::Timeout;
            }
        }
    }
    let Some((endpoint, conn)) = connected else {
        return Err(last_err);
    };
    let peer_addr = conn.remote_address();
    let res = run_qr_pair_initiator(&conn, offer, local_info, approve).await;
    conn.close(VarInt::from_u32(0), b"done");
    endpoint.close(VarInt::from_u32(0), b"done");
    res.map(|record| (record, peer_addr))
}

/// Connects to a pairing responder over ephemeral mTLS and executes SPAKE2 PIN pairing.
pub async fn connect_pair_pin<F, Fut>(
    identity: &DeviceIdentity,
    addr: SocketAddr,
    pin: &PairingPin,
    local_info: &proto::DeviceInfo,
    approve: F,
) -> Result<PairedPeerRecord, NetError>
where
    F: FnOnce(proto::DeviceInfo, PeerId, CertHash) -> Fut,
    Fut: Future<Output = Option<PeerRole>>,
{
    connect_pair_pin_with_addr(identity, addr, pin, local_info, approve)
        .await
        .map(|(record, _)| record)
}

/// Same as [`connect_pair_pin`], returning the responder address
/// (preserving any IPv6 `scope_id`) for post-pair dialing.
pub async fn connect_pair_pin_with_addr<F, Fut>(
    identity: &DeviceIdentity,
    addr: SocketAddr,
    pin: &PairingPin,
    local_info: &proto::DeviceInfo,
    approve: F,
) -> Result<(PairedPeerRecord, SocketAddr), NetError>
where
    F: FnOnce(proto::DeviceInfo, PeerId, CertHash) -> Fut,
    Fut: Future<Output = Option<PeerRole>>,
{
    let client_cfg = build_pair_pin_client_config(identity)?;
    let endpoint = ephemeral_client_endpoint(addr.ip(), client_cfg)?;
    let conn = endpoint
        .connect(addr, QUIC_PAIR_SNI)
        .map_err(|err| NetError::Transport(format!("PIN connect failed: {err}")))?
        .await
        .map_err(|err| NetError::Transport(format!("PIN TLS handshake failed: {err}")))?;
    let peer_addr = conn.remote_address();
    let res = run_pin_pair_initiator(&conn, identity.cert_hash(), pin, local_info, approve).await;
    conn.close(VarInt::from_u32(0), b"done");
    endpoint.close(VarInt::from_u32(0), b"done");
    res.map(|record| (record, peer_addr))
}

fn ephemeral_client_endpoint(
    target_ip: IpAddr,
    client_cfg: quinn::ClientConfig,
) -> Result<Endpoint, NetError> {
    let bind_ip = match target_ip {
        IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
    };
    let mut endpoint = Endpoint::client(SocketAddr::new(bind_ip, 0))
        .map_err(|err| NetError::Transport(format!("ephemeral client bind failed: {err}")))?;
    endpoint.set_default_client_config(client_cfg);
    Ok(endpoint)
}
