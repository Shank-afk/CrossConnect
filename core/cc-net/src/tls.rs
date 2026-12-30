//! TLS 1.3 mTLS configuration and constant-time Ed25519 certificate pin cache (`quinn` + `rustls`).
//!
//! `rustls 0.23.48` deprecated `ring::default_provider()` due to lack of post-quantum
//! algorithms. CrossConnect deliberately keeps `ring 0.17.14` for Phase 1-4 per
//! `references/rust/crates-and-crypto.md` §2 to avoid dual crypto providers across
//! `quinn`, `rustls`, and `rcgen`. The single `#[allow(deprecated)]` is scoped here.

use std::collections::HashMap;
use std::sync::{Arc, RwLock, RwLockReadGuard, RwLockWriteGuard};

use cc_protocol::identity::PeerId;
use cc_protocol::{QUIC_ALPN_APP, QUIC_ALPN_PAIR};
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use quinn::{ClientConfig, ServerConfig, TransportConfig, VarInt};
use rustls::client::danger::ServerCertVerifier;
use rustls::crypto::CryptoProvider;
use rustls::server::danger::ClientCertVerifier;
use subtle::{Choice, ConstantTimeEq};
use tracing::error;

use crate::error::NetError;
use crate::identity::{CertHash, DeviceIdentity};
use crate::reconnect::{
    IDLE_TIMEOUT, KEEPALIVE_INTERVAL, PAIRING_IDLE_TIMEOUT, PAIRING_KEEPALIVE_INTERVAL,
};
use crate::tls_verifiers::{
    FixedSniCertResolver, PairingEphemeralClientVerifier, PairingEphemeralServerVerifier,
    PinnedPeerClientVerifier, PinnedPeerServerVerifier,
};

/// Datagram receive/send buffer sizes for `crossconnect/1` (512 KiB).
pub const APP_DATAGRAM_BUFFER_BYTES: usize = 524_288;

/// Maximum concurrent bidirectional streams on `crossconnect/1`.
pub const APP_MAX_BIDI_STREAMS: u32 = 64;

/// Maximum concurrent unidirectional streams on `crossconnect/1`.
pub const APP_MAX_UNI_STREAMS: u32 = 16;

/// Returns the single process-wide `ring`-backed `rustls` crypto provider.
#[allow(deprecated)]
#[must_use]
pub(crate) fn ring_crypto_provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// Thread-safe in-memory pin cache mapping paired `PeerId`s to their pinned certificate SHA-256.
///
/// Lock-ordering invariant: when acquiring both `TlsPinCache` and `AppTransport::active`,
/// always acquire `TlsPinCache` FIRST to prevent deadlock and eliminate revoke race windows.
#[derive(Debug, Clone, Default)]
pub struct TlsPinCache {
    inner: Arc<RwLock<HashMap<PeerId, CertHash>>>,
}

impl TlsPinCache {
    /// Creates an empty pin cache.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Inserts or updates the pinned certificate hash for `peer_id`.
    pub fn upsert(&self, peer_id: PeerId, cert_hash: CertHash) -> Result<(), NetError> {
        let mut map = self.write_guard()?;
        map.insert(peer_id, cert_hash);
        Ok(())
    }

    /// Atomically removes `peer_id` from the pin cache and returns its old pin hash, if any.
    pub fn remove_peer(&self, peer_id: PeerId) -> Result<Option<CertHash>, NetError> {
        let mut map = self.write_guard()?;
        Ok(map.remove(&peer_id))
    }

    /// Verifies `(peer_id, cert_hash)` against all cached entries using a full constant-time scan.
    #[must_use]
    pub fn verify_cert_pin(&self, cert_hash: &CertHash, peer_id: PeerId) -> bool {
        let Ok(map) = self.read_guard() else {
            return false;
        };
        verify_pin_map(&map, cert_hash, peer_id)
    }

    /// Returns `true` if `peer_id` currently has a pinned certificate.
    #[must_use]
    pub fn contains_peer(&self, peer_id: PeerId) -> bool {
        self.read_guard()
            .is_ok_and(|map| map.contains_key(&peer_id))
    }

    /// Number of currently pinned peers.
    #[must_use]
    pub fn len(&self) -> usize {
        self.read_guard().map_or(0, |map| map.len())
    }

    /// Returns `true` if no peers are pinned.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub(crate) fn read_guard(
        &self,
    ) -> Result<RwLockReadGuard<'_, HashMap<PeerId, CertHash>>, NetError> {
        self.inner.read().map_err(|_| {
            error!(
                subsystem = "quic",
                event = "pin_cache_poisoned",
                "TlsPinCache read lock poisoned; failing closed"
            );
            NetError::Tls("pin cache lock poisoned".to_owned())
        })
    }

    pub(crate) fn write_guard(
        &self,
    ) -> Result<RwLockWriteGuard<'_, HashMap<PeerId, CertHash>>, NetError> {
        self.inner.write().map_err(|_| {
            error!(
                subsystem = "quic",
                event = "pin_cache_poisoned",
                "TlsPinCache write lock poisoned; failing closed"
            );
            NetError::Tls("pin cache lock poisoned".to_owned())
        })
    }
}

pub(crate) fn verify_pin_map(
    map: &HashMap<PeerId, CertHash>,
    cert_hash: &CertHash,
    peer_id: PeerId,
) -> bool {
    let mut matched = Choice::from(0u8);
    let peer_bytes = peer_id.as_bytes();
    for (stored_peer, stored_hash) in map {
        let hash_eq = stored_hash.ct_eq(cert_hash);
        let peer_eq = stored_peer.as_bytes().ct_eq(peer_bytes);
        matched |= hash_eq & peer_eq;
    }
    bool::from(matched)
}

/// Builds the authenticated `crossconnect/1` QUIC client config (mandatory mTLS, pin cache, 0-RTT off).
pub fn build_app_client_config(
    identity: &DeviceIdentity,
    pins: TlsPinCache,
) -> Result<ClientConfig, NetError> {
    let verifier = Arc::new(PinnedPeerServerVerifier::from_cache(pins));
    build_quic_client_config(identity, verifier, QUIC_ALPN_APP, app_transport_config()?)
}

/// Builds the authenticated `crossconnect/1` QUIC server config (mandatory mTLS, pin cache, 0-RTT off).
pub fn build_app_server_config(
    identity: &DeviceIdentity,
    pins: TlsPinCache,
) -> Result<ServerConfig, NetError> {
    let verifier = Arc::new(PinnedPeerClientVerifier::new(pins));
    build_quic_server_config(identity, verifier, QUIC_ALPN_APP, app_transport_config()?)
}

/// Builds the QR pairing `crossconnect-pair/1` client config (pins exact QR `cert_sha256`, datagrams off).
pub fn build_pair_qr_client_config(
    identity: &DeviceIdentity,
    expected_cert_hash: CertHash,
) -> Result<ClientConfig, NetError> {
    let verifier = Arc::new(PinnedPeerServerVerifier::from_exact(expected_cert_hash));
    build_quic_client_config(
        identity,
        verifier,
        QUIC_ALPN_PAIR,
        pairing_transport_config()?,
    )
}

/// Builds the PIN pairing `crossconnect-pair/1` client config (ephemeral unpinned mTLS, datagrams off).
pub fn build_pair_pin_client_config(identity: &DeviceIdentity) -> Result<ClientConfig, NetError> {
    let verifier = Arc::new(PairingEphemeralServerVerifier::new());
    build_quic_client_config(
        identity,
        verifier,
        QUIC_ALPN_PAIR,
        pairing_transport_config()?,
    )
}

/// Builds the pairing `crossconnect-pair/1` server config (ephemeral mTLS, datagrams off, 1 bidi / 0 uni).
pub fn build_pair_server_config(identity: &DeviceIdentity) -> Result<ServerConfig, NetError> {
    let verifier = Arc::new(PairingEphemeralClientVerifier::new());
    build_quic_server_config(
        identity,
        verifier,
        QUIC_ALPN_PAIR,
        pairing_transport_config()?,
    )
}

/// Returns the `TransportConfig` for authenticated `crossconnect/1` sessions.
pub fn app_transport_config() -> Result<TransportConfig, NetError> {
    let mut cfg = TransportConfig::default();
    let idle = IDLE_TIMEOUT
        .try_into()
        .map_err(|err| NetError::Tls(format!("invalid idle timeout: {err}")))?;
    cfg.keep_alive_interval(Some(KEEPALIVE_INTERVAL));
    cfg.max_idle_timeout(Some(idle));
    cfg.max_concurrent_bidi_streams(VarInt::from_u32(APP_MAX_BIDI_STREAMS));
    cfg.max_concurrent_uni_streams(VarInt::from_u32(APP_MAX_UNI_STREAMS));
    // Larger stream flow-control window avoids stalls on high-jitter 5 GHz Wi-Fi
    // while `FILE_BULK` priority (-10) keeps KVM/control streams responsive.
    // Leave connection `receive_window` (`VarInt::MAX`) and `send_window` (10 MB)
    // at quinn's higher defaults.
    cfg.stream_receive_window(VarInt::from_u32(8 * 1024 * 1024));
    cfg.datagram_receive_buffer_size(Some(APP_DATAGRAM_BUFFER_BYTES));
    cfg.datagram_send_buffer_size(APP_DATAGRAM_BUFFER_BYTES);
    Ok(cfg)
}

/// Returns the locked-down `TransportConfig` for `crossconnect-pair/1` sessions.
///
/// Disables datagrams (`datagram_receive_buffer_size(None)`), caps streams to
/// 1 bidirectional / 0 unidirectional, sets a 10 s idle timeout against dead peers,
/// and sends 3 s keepalives so live post-proof confirmation waits survive up to 60 s.
pub fn pairing_transport_config() -> Result<TransportConfig, NetError> {
    let mut cfg = TransportConfig::default();
    let idle = PAIRING_IDLE_TIMEOUT
        .try_into()
        .map_err(|err| NetError::Tls(format!("invalid pairing idle timeout: {err}")))?;
    cfg.keep_alive_interval(Some(PAIRING_KEEPALIVE_INTERVAL));
    cfg.max_idle_timeout(Some(idle));
    cfg.max_concurrent_bidi_streams(VarInt::from_u32(1));
    cfg.max_concurrent_uni_streams(VarInt::from_u32(0));
    cfg.datagram_receive_buffer_size(None);
    cfg.datagram_send_buffer_size(0);
    Ok(cfg)
}

fn build_quic_client_config(
    identity: &DeviceIdentity,
    verifier: Arc<dyn ServerCertVerifier>,
    alpn: &[u8],
    transport: TransportConfig,
) -> Result<ClientConfig, NetError> {
    let provider = ring_crypto_provider();
    let mut tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|err| NetError::Tls(format!("failed to select TLS 1.3: {err}")))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_client_auth_cert(identity.rustls_cert_chain(), identity.rustls_private_key())
        .map_err(|err| NetError::Tls(format!("invalid client identity cert/key: {err}")))?;
    tls.alpn_protocols = vec![alpn.to_vec()];
    // Replay & revocation protection: strictly disable 0-RTT and TLS 1.3 resumption
    // so every reconnect re-verifies pinned certificates against live TlsPinCache.
    tls.enable_early_data = false;
    tls.resumption = rustls::client::Resumption::disabled();

    let quic_crypto = QuicClientConfig::try_from(tls)
        .map_err(|err| NetError::Tls(format!("failed to build QUIC client crypto: {err}")))?;
    let mut client = ClientConfig::new(Arc::new(quic_crypto));
    client.transport_config(Arc::new(transport));
    Ok(client)
}

fn build_quic_server_config(
    identity: &DeviceIdentity,
    verifier: Arc<dyn ClientCertVerifier>,
    alpn: &[u8],
    transport: TransportConfig,
) -> Result<ServerConfig, NetError> {
    let provider = ring_crypto_provider();
    let resolver = Arc::new(FixedSniCertResolver::new(identity, &provider)?);
    let mut tls = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|err| NetError::Tls(format!("failed to select TLS 1.3: {err}")))?
        .with_client_cert_verifier(verifier)
        .with_cert_resolver(resolver);
    tls.alpn_protocols = vec![alpn.to_vec()];
    // Replay & revocation protection: strictly disable 0-RTT and TLS 1.3 tickets/resumption
    // so revoked peers can never bypass verify_client_cert via a cached session ticket.
    tls.max_early_data_size = 0;
    tls.send_tls13_tickets = 0;
    tls.max_tls13_tickets = 0;
    tls.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});

    let quic_crypto = QuicServerConfig::try_from(tls)
        .map_err(|err| NetError::Tls(format!("failed to build QUIC server crypto: {err}")))?;
    let mut server = ServerConfig::with_crypto(Arc::new(quic_crypto));
    server.transport_config(Arc::new(transport));
    Ok(server)
}
