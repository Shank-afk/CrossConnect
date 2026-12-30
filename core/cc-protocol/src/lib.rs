//! Pure, OS- and network-agnostic protocol definitions for CrossConnect.

#![forbid(unsafe_code)]

mod datagram;
mod datagram_codec;
pub mod hid;
pub mod identity;
mod mesh_session;
pub mod mime;
pub mod paths;
pub mod permissions;
pub mod state;
mod state_types;
pub mod wire;
mod wire_transfer;

/// Canonical CrossConnect wire protocol version.
pub const PROTOCOL_VERSION: u32 = 1;

/// Default QUIC UDP port (overridable via `CC_QUIC_PORT`).
pub const DEFAULT_QUIC_PORT: u16 = 48900;

/// ALPN identifier for authenticated peer-to-peer application sessions.
pub const QUIC_ALPN_APP: &[u8] = b"crossconnect/1";

/// ALPN identifier for dedicated pairing sessions (datagrams disabled).
pub const QUIC_ALPN_PAIR: &[u8] = b"crossconnect-pair/1";

/// Fixed SNI constant used during QUIC TLS 1.3 handshakes.
pub const QUIC_PAIR_SNI: &str = "crossconnect.local";

/// QUIC application error code sent when a stream violates framing/protocol rules.
pub const ERR_PROTOCOL_VIOLATION: u32 = 0x1002;

/// QUIC application error code sent when a paired peer is unpaired/revoked.
pub const ERR_PEER_REVOKED: u32 = 0x1004;

/// Top-level error type produced by pure protocol validation and codecs.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ProtocolError {
    /// Wire protocol version mismatch.
    #[error("unsupported protocol version: {0}")]
    UnsupportedVersion(u32),

    /// Stream or datagram framing failure.
    #[error(transparent)]
    Wire(#[from] wire::WireError),

    /// Peer identity parsing or validation failure.
    #[error(transparent)]
    Identity(#[from] identity::IdentityError),

    /// Authorization denied by local peer permissions.
    #[error(transparent)]
    Permission(#[from] permissions::PermissionError),

    /// Relative path, canonical root, or sensitive-path policy violation.
    #[error(transparent)]
    Path(#[from] paths::PathError),

    /// Pairing or session state-machine rejection.
    #[error(transparent)]
    State(#[from] state::StateError),

    /// Invalid HID keyboard or mouse button value.
    #[error(transparent)]
    Hid(#[from] hid::HidError),
}

/// Returns the crate version compiled into `cc-protocol`.
#[must_use]
pub const fn crate_version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}
