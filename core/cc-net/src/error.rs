//! Library error types for `cc-net`.

use cc_protocol::state::PairErrorCode;

/// Errors produced by identity, discovery, TLS, pairing, and QUIC transport modules.
#[derive(Debug, thiserror::Error)]
pub enum NetError {
    /// Pure wire, state-machine, or identity validation failure from `cc-protocol`.
    #[error(transparent)]
    Protocol(#[from] cc_protocol::ProtocolError),

    /// Device identity generation, seed parsing, or keypair error.
    #[error("identity error: {0}")]
    Identity(String),

    /// Peer X.509 certificate failed strict Ed25519 DER or pinning validation.
    #[error("invalid certificate: {0}")]
    InvalidCertificate(String),

    /// mDNS service advertisement, browsing, or shutdown error.
    #[error("discovery error: {0}")]
    Discovery(String),

    /// TLS 1.3 or QUIC endpoint configuration error.
    #[error("tls error: {0}")]
    Tls(String),

    /// Pairing handshake protocol or cryptographic verification failure.
    #[error("pairing error: {0}")]
    Pairing(String),

    /// Pairing was rejected with a structured wire `PairErrorCode`.
    #[error(
        "pairing rejected ({code:?}, attempts_remaining={attempts_remaining}, lockout_seconds={lockout_seconds})"
    )]
    PairRejected {
        /// Canonical error code matching `PairError.code`.
        code: PairErrorCode,
        /// Remaining PIN attempts (0 when locked out or non-PIN error).
        attempts_remaining: u32,
        /// Remaining lockout seconds (0 when not locked out).
        lockout_seconds: u32,
    },

    /// QR pairing URI failed format, base64url, protobuf, or field validation.
    #[error("invalid QR pairing payload: {0}")]
    InvalidQrPayload(String),

    /// QUIC connection, stream, or datagram transport error.
    #[error("transport error: {0}")]
    Transport(String),

    /// Standard I/O failure (e.g., UDP socket bind).
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),

    /// OS CSPRNG failure.
    #[error("csprng error: {0}")]
    Rng(String),

    /// Key derivation or MAC failure.
    #[error("crypto error: {0}")]
    Crypto(String),

    /// Peer connection was closed cleanly or lost.
    #[error("connection closed")]
    Closed,

    /// Network or pairing operation exceeded its timeout.
    #[error("operation timed out")]
    Timeout,

    /// Peer was revoked/unpaired before or during the session.
    #[error("peer revoked")]
    Revoked,
}
