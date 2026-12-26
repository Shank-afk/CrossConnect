//! Pairing/history constants, wire error codes, and `PairingMode` types.

/// QR pairing session monotonic TTL (120 seconds).
pub const QR_TTL_MS: u64 = 120_000;

/// 6-digit PIN pairing session monotonic TTL (90 seconds).
pub const PIN_TTL_MS: u64 = 90_000;

/// Maximum PIN guesses permitted before lockout.
pub const PIN_MAX_ATTEMPTS: u32 = 3;

/// Exponential lockout durations (`5 -> 10 -> 20 -> 30 min` cap).
pub const PIN_LOCKOUT_SCHEDULE_MS: [u64; 4] = [300_000, 600_000, 1_200_000, 1_800_000];

/// Idle window without lockout after which exponential escalation resets (1 hour).
pub const PIN_LOCKOUT_RESET_IDLE_MS: u64 = 3_600_000;

/// Automatic Mesh Session transfer history retention (21 days).
pub const HISTORY_RETENTION_MS: u64 = 21 * 24 * 60 * 60 * 1_000;

/// Tombstone retention window including 9-day offline grace buffer (30 days).
pub const TOMBSTONE_RETENTION_MS: u64 = 30 * 24 * 60 * 60 * 1_000;

/// Wire `PairError.code` values matching `core/proto/crossconnect.proto`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PairErrorCode {
    Expired,
    InvalidNonce,
    PinMismatch,
    LockedOut,
    Busy,
    ModeMismatch,
    Rejected,
}

impl PairErrorCode {
    /// Returns the canonical uppercase wire string for `PairError.code`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Expired => "EXPIRED",
            Self::InvalidNonce => "INVALID_NONCE",
            Self::PinMismatch => "PIN_MISMATCH",
            Self::LockedOut => "LOCKED_OUT",
            Self::Busy => "BUSY",
            Self::ModeMismatch => "MODE_MISMATCH",
            Self::Rejected => "REJECTED",
        }
    }
}

/// Errors produced by `PairingStateMachine` transitions.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum StateError {
    /// No active pairing session or TTL has elapsed.
    #[error("pairing session expired or inactive")]
    Expired,

    /// QR nonce did not match or was already consumed.
    #[error("invalid or already-consumed QR pairing nonce")]
    InvalidNonce,

    /// Wrong 6-digit PIN; `attempts_remaining` guesses remain.
    #[error("PIN mismatch ({attempts_remaining} attempts remaining)")]
    PinMismatch {
        /// Remaining attempts before lockout.
        attempts_remaining: u32,
    },

    /// Responder is currently locked out after repeated failed PIN attempts.
    #[error("pairing locked out for {remaining_seconds} seconds")]
    LockedOut {
        /// Remaining lockout time rounded up to whole seconds.
        remaining_seconds: u32,
    },

    /// Another handshake is already in flight (`max_in_flight = 1`).
    #[error("pairing handshake already in flight")]
    Busy,

    /// Incoming message belonged to the opposite pairing mode (`QR` vs `PIN`).
    #[error("pairing message does not match active mode")]
    ModeMismatch,

    /// Attempted to finalize a handshake when none was in flight.
    #[error("no pairing handshake currently in flight")]
    NotInFlight,
}

impl StateError {
    /// Maps this error to its canonical `PairErrorCode`.
    #[must_use]
    pub const fn pair_error_code(&self) -> PairErrorCode {
        match self {
            Self::Expired => PairErrorCode::Expired,
            Self::InvalidNonce => PairErrorCode::InvalidNonce,
            Self::PinMismatch { .. } => PairErrorCode::PinMismatch,
            Self::LockedOut { .. } => PairErrorCode::LockedOut,
            Self::Busy => PairErrorCode::Busy,
            Self::ModeMismatch => PairErrorCode::ModeMismatch,
            Self::NotInFlight => PairErrorCode::Rejected,
        }
    }
}

/// Current mode of the responder-side `PairingStateMachine`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PairingMode {
    Idle,
    Qr {
        expires_at_ms: u64,
        nonce_consumed: bool,
        in_flight: bool,
    },
    Pin {
        expires_at_ms: u64,
        attempts_remaining: u32,
        in_flight: bool,
    },
    LockedOut {
        until_ms: u64,
    },
}
