//! QUIC endpoints (`crossconnect/1` and isolated `crossconnect-pair/1`),
//! busy-port fallback (`ADR-014`), and atomic revoke teardown.

use std::collections::HashMap;
use std::io::ErrorKind;
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::sync::{Arc, RwLock};

use cc_protocol::identity::PeerId;
use cc_protocol::{DEFAULT_QUIC_PORT, ERR_PEER_REVOKED, QUIC_PAIR_SNI};
use quinn::{Endpoint, EndpointConfig, VarInt, default_runtime};
use socket2::SockRef;
use tracing::{info, warn};

use crate::error::NetError;
use crate::identity::{CertHash, DeviceIdentity};
use crate::pairing_common::PairingCoordinator;
use crate::pairing_confirm::extract_peer_ed25519_cert;
use crate::tls::{
    TlsPinCache, build_app_client_config, build_app_server_config, build_pair_server_config,
    verify_pin_map,
};

pub use crate::peer_conn::{PING_TIMEOUT, PeerConnection, clamp_datagram_size};
pub use crate::transport_pair::{
    connect_pair_pin, connect_pair_pin_with_addr, connect_pair_qr, connect_pair_qr_any,
    connect_pair_qr_any_with_addr,
};

/// Environment variable overriding [`DEFAULT_QUIC_PORT`].
pub const ENV_QUIC_PORT: &str = "CC_QUIC_PORT";

/// Reads `CC_QUIC_PORT` and falls back to [`DEFAULT_QUIC_PORT`] (`48900`) when unset or invalid.
#[must_use]
pub fn configured_quic_port() -> u16 {
    let Ok(raw) = std::env::var(ENV_QUIC_PORT) else {
        return DEFAULT_QUIC_PORT;
    };
    parse_quic_port_value(&raw)
}

/// Pure parser for `CC_QUIC_PORT` strings (allows explicit `"0"` for ephemeral bind).
#[must_use]
pub fn parse_quic_port_value(raw: &str) -> u16 {
    match raw.trim().parse::<u16>() {
        Ok(port) => port,
        Err(_) => {
            warn!(
                subsystem = "quic",
                event = "invalid_port_env",
                "invalid CC_QUIC_PORT value; using default 48900"
            );
            DEFAULT_QUIC_PORT
        }
    }
}

/// Binds a UDP socket to `(bind_ip, preferred_port)`, falling back to ephemeral port `0`
/// automatically if `preferred_port` is already occupied (`ADR-014`).
pub fn bind_udp_with_fallback(bind_ip: IpAddr, preferred_port: u16) -> Result<UdpSocket, NetError> {
    let addr = SocketAddr::new(bind_ip, preferred_port);
    match UdpSocket::bind(addr) {
        Ok(socket) => Ok(socket),
        Err(err) if preferred_port != 0 && err.kind() == ErrorKind::AddrInUse => {
            warn!(
                subsystem = "quic",
                event = "port_busy_fallback",
                preferred_port,
                "configured UDP port is busy; falling back to ephemeral port 0"
            );
            Ok(UdpSocket::bind(SocketAddr::new(bind_ip, 0))?)
        }
        Err(err) => Err(NetError::Io(err)),
    }
}

/// Authenticated `crossconnect/1` QUIC endpoint with atomic revoke tracking.
pub struct AppTransport {
    endpoint: Endpoint,
    identity: DeviceIdentity,
    pins: TlsPinCache,
    active: Arc<RwLock<HashMap<PeerId, Vec<quinn::Connection>>>>,
}

/// Request 4 MiB UDP socket buffers so mobile kernels (e.g. Android 229 KB default)
/// do not drop QUIC bursts during multi-GB transfers.
const APP_UDP_BUFFER_BYTES: usize = 4 * 1024 * 1024;

fn tune_app_udp_buffers(socket: &UdpSocket) {
    let sock_ref = SockRef::from(socket);
    let _ = sock_ref.set_recv_buffer_size(APP_UDP_BUFFER_BYTES);
    let _ = sock_ref.set_send_buffer_size(APP_UDP_BUFFER_BYTES);
    let rcv = sock_ref.recv_buffer_size().unwrap_or(0);
    let snd = sock_ref.send_buffer_size().unwrap_or(0);
    info!(
        subsystem = "quic",
        event = "udp_buffers_tuned",
        recv_bytes = rcv,
        send_bytes = snd,
        "configured app UDP socket buffers"
    );
}

impl AppTransport {
    /// Binds the authenticated `crossconnect/1` endpoint (with busy-port fallback to `0`).
    pub fn bind(
        bind_ip: IpAddr,
        preferred_port: u16,
        identity: DeviceIdentity,
        pins: TlsPinCache,
    ) -> Result<Self, NetError> {
        let socket = bind_udp_with_fallback(bind_ip, preferred_port)?;
        tune_app_udp_buffers(&socket);
        let server_cfg = build_app_server_config(&identity, pins.clone())?;
        let client_cfg = build_app_client_config(&identity, pins.clone())?;
        let runtime = default_runtime()
            .ok_or_else(|| NetError::Transport("no active Tokio runtime for quinn".to_owned()))?;
        let mut endpoint =
            Endpoint::new(EndpointConfig::default(), Some(server_cfg), socket, runtime)
                .map_err(|err| NetError::Transport(format!("endpoint init failed: {err}")))?;
        endpoint.set_default_client_config(client_cfg);
        let addr = endpoint.local_addr()?;
        info!(
            subsystem = "quic",
            event = "app_endpoint_bound",
            peer_id = %identity.peer_id().short_hex(),
            port = addr.port(),
            "crossconnect/1 endpoint listening"
        );
        Ok(Self {
            endpoint,
            identity,
            pins,
            active: Arc::new(RwLock::new(HashMap::new())),
        })
    }

    /// Returns the local bound UDP socket address.
    pub fn local_addr(&self) -> Result<SocketAddr, NetError> {
        Ok(self.endpoint.local_addr()?)
    }

    /// Returns the local device identity.
    #[must_use]
    pub const fn identity(&self) -> &DeviceIdentity {
        &self.identity
    }

    /// Returns the shared [`TlsPinCache`].
    #[must_use]
    pub const fn pins(&self) -> &TlsPinCache {
        &self.pins
    }

    /// Connects to a paired peer at `addr` using fixed SNI `"crossconnect.local"`.
    pub async fn connect_peer(&self, addr: SocketAddr) -> Result<PeerConnection, NetError> {
        let connecting = self
            .endpoint
            .connect(addr, QUIC_PAIR_SNI)
            .map_err(|err| NetError::Transport(format!("connect failed: {err}")))?;
        let conn = connecting
            .await
            .map_err(|err| NetError::Transport(format!("handshake failed: {err}")))?;
        self.register_verified_connection(conn)
    }

    /// Accepts one incoming `crossconnect/1` connection, returning handshake errors directly.
    pub async fn accept_peer_once(&self) -> Result<PeerConnection, NetError> {
        let Some(incoming) = self.endpoint.accept().await else {
            return Err(NetError::Closed);
        };
        let conn = incoming
            .await
            .map_err(|err| NetError::Transport(format!("incoming handshake rejected: {err}")))?;
        self.register_verified_connection(conn)
    }

    /// Atomically removes `peer_id` from `TlsPinCache` and closes all active connections
    /// with `ERR_PEER_REVOKED (0x1004)`.
    pub fn revoke_peer(&self, peer_id: PeerId) -> Result<Option<CertHash>, NetError> {
        // Lock order: pins FIRST, then active (matches register_verified_connection).
        let removed_pin = {
            let mut pin_map = self.pins.write_guard()?;
            let old = pin_map.remove(&peer_id);
            if let Ok(mut active_map) = self.active.write()
                && let Some(conns) = active_map.remove(&peer_id)
            {
                for conn in conns {
                    conn.close(VarInt::from_u32(ERR_PEER_REVOKED), b"peer revoked");
                }
            }
            old
        };
        info!(
            subsystem = "quic",
            event = "peer_revoked",
            peer_id = %peer_id.short_hex(),
            had_pin = removed_pin.is_some(),
            "revoked peer pin and terminated active QUIC connections"
        );
        Ok(removed_pin)
    }

    /// Counts live (non-closed) tracked connections for `peer_id`.
    #[must_use]
    pub fn active_connection_count(&self, peer_id: PeerId) -> usize {
        let Ok(mut map) = self.active.write() else {
            return 0;
        };
        let Some(conns) = map.get_mut(&peer_id) else {
            return 0;
        };
        conns.retain(|c| c.close_reason().is_none());
        conns.len()
    }

    /// Closes the underlying QUIC endpoint.
    pub fn close(&self) {
        self.endpoint.close(VarInt::from_u32(0), b"shutdown");
    }

    fn register_verified_connection(
        &self,
        conn: quinn::Connection,
    ) -> Result<PeerConnection, NetError> {
        let (_, parsed) = extract_peer_ed25519_cert(&conn)?;
        // Atomic post-handshake re-check under pins -> active lock order closes any
        // revoke-during-handshake race window completely.
        let pin_guard = self.pins.read_guard()?;
        if !verify_pin_map(&pin_guard, &parsed.cert_hash, parsed.peer_id) {
            drop(pin_guard);
            conn.close(VarInt::from_u32(ERR_PEER_REVOKED), b"peer revoked");
            return Err(NetError::Revoked);
        }
        if let Ok(mut active_map) = self.active.write() {
            let entry = active_map.entry(parsed.peer_id).or_default();
            entry.retain(|c| c.close_reason().is_none());
            entry.push(conn.clone());
        }
        drop(pin_guard);

        Ok(PeerConnection::new(parsed.peer_id, parsed.cert_hash, conn))
    }
}

/// Dedicated isolated `crossconnect-pair/1` QUIC endpoint (datagrams off, 1 bidi / 0 uni).
pub struct PairingEndpoint {
    endpoint: Endpoint,
    identity: DeviceIdentity,
    coordinator: Arc<PairingCoordinator>,
}

impl PairingEndpoint {
    /// Binds the dedicated pairing endpoint (only live while pairing UI is open).
    pub fn bind(
        bind_ip: IpAddr,
        preferred_port: u16,
        identity: DeviceIdentity,
        coordinator: Arc<PairingCoordinator>,
    ) -> Result<Self, NetError> {
        let socket = bind_udp_with_fallback(bind_ip, preferred_port)?;
        let server_cfg = build_pair_server_config(&identity)?;
        let runtime = default_runtime()
            .ok_or_else(|| NetError::Transport("no active Tokio runtime for quinn".to_owned()))?;
        let endpoint = Endpoint::new(EndpointConfig::default(), Some(server_cfg), socket, runtime)
            .map_err(|err| NetError::Transport(format!("pairing endpoint init failed: {err}")))?;
        Ok(Self {
            endpoint,
            identity,
            coordinator,
        })
    }

    /// Returns the local bound UDP socket address for pairing.
    pub fn local_addr(&self) -> Result<SocketAddr, NetError> {
        Ok(self.endpoint.local_addr()?)
    }

    /// Returns the responder pairing coordinator.
    #[must_use]
    pub const fn coordinator(&self) -> &Arc<PairingCoordinator> {
        &self.coordinator
    }

    /// Returns the local identity certificate hash.
    #[must_use]
    pub const fn cert_hash(&self) -> CertHash {
        self.identity.cert_hash()
    }

    /// Accepts one incoming `crossconnect-pair/1` QUIC connection.
    pub async fn accept_incoming(&self) -> Result<quinn::Connection, NetError> {
        let Some(incoming) = self.endpoint.accept().await else {
            return Err(NetError::Closed);
        };
        incoming
            .await
            .map_err(|err| NetError::Transport(format!("pairing TLS handshake failed: {err}")))
    }

    /// Closes the pairing endpoint immediately.
    pub fn close(&self) {
        self.endpoint.close(VarInt::from_u32(0), b"pairing closed");
    }
}
