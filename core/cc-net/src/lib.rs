//! CrossConnect networking, identity, LAN discovery, pairing, and QUIC transport crate.

pub mod discovery;
pub mod error;
pub mod framing;
pub mod identity;
mod identity_der;
mod pairing_common;
mod pairing_confirm;
pub mod pairing_pin;
mod pairing_pin_crypto;
pub mod pairing_qr;
mod pairing_wire;
mod peer_conn;
pub mod reconnect;
pub mod tls;
mod tls_verifiers;
pub mod transport;
mod transport_pair;

pub use error::NetError;
pub use pairing_common::{
    DEFAULT_PAIR_ROLE, InstantClock, MonotonicClock, PairedPeerRecord, PairingCoordinator,
};
pub use pairing_pin::PairingPin;
pub use peer_conn::{PeerConnection, now_unix_us};

/// Verifies the single `ring`-backed `rustls` crypto provider can be instantiated
/// and returns its identifier.
#[must_use]
pub fn crypto_provider_name() -> &'static str {
    let provider = tls::ring_crypto_provider();
    let _algs = provider.signature_verification_algorithms;
    "ring"
}

/// Returns the default QUIC UDP port from `cc-protocol`.
#[must_use]
pub const fn default_quic_port() -> u16 {
    cc_protocol::DEFAULT_QUIC_PORT
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ring_crypto_provider_is_available() {
        assert_eq!(crypto_provider_name(), "ring");
        assert_eq!(default_quic_port(), 48900);
    }
}
