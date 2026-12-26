//! Pure deterministic state machines for pairing TTL/lockout (`ADR-012`) and Mesh Sessions.

pub use crate::mesh_session::{
    MESH_SESSION_CLOSE_GRACE_MS, MeshSessionClosed, MeshSessionEvent, MeshSessionState,
    MeshSessionTracker,
};
pub use crate::state_types::{
    HISTORY_RETENTION_MS, PIN_LOCKOUT_RESET_IDLE_MS, PIN_LOCKOUT_SCHEDULE_MS, PIN_MAX_ATTEMPTS,
    PIN_TTL_MS, PairErrorCode, PairingMode, QR_TTL_MS, StateError, TOMBSTONE_RETENTION_MS,
};

/// Pure responder pairing state machine enforcing monotonic TTLs, `max_in_flight = 1`,
/// pre-reply PIN attempt decrements, and exponential lockout (`ADR-012`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PairingStateMachine {
    mode: PairingMode,
    consecutive_lockouts: u32,
    last_lockout_ended_at_ms: Option<u64>,
}

impl Default for PairingStateMachine {
    fn default() -> Self {
        Self::new()
    }
}

impl PairingStateMachine {
    /// Creates an idle pairing state machine with zero lockout history.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            mode: PairingMode::Idle,
            consecutive_lockouts: 0,
            last_lockout_ended_at_ms: None,
        }
    }

    /// Inspects the current pairing mode.
    #[must_use]
    pub const fn mode(&self) -> PairingMode {
        self.mode
    }

    /// Advances TTL and lockout expiration timers without opening or cancelling sessions.
    pub fn tick(&mut self, now_ms: u64) {
        match self.mode {
            PairingMode::Idle => {}
            PairingMode::Qr { expires_at_ms, .. } => {
                if now_ms >= expires_at_ms {
                    self.mode = PairingMode::Idle;
                }
            }
            PairingMode::Pin {
                expires_at_ms,
                attempts_remaining,
                ..
            } => {
                if now_ms >= expires_at_ms {
                    if attempts_remaining == 0 {
                        let _ = self.enter_lockout(now_ms);
                    } else {
                        self.mode = PairingMode::Idle;
                    }
                }
            }
            PairingMode::LockedOut { until_ms } => {
                if now_ms >= until_ms {
                    self.mode = PairingMode::Idle;
                    self.last_lockout_ended_at_ms = Some(until_ms);
                }
            }
        }
    }

    /// Opens a fresh 120 s QR pairing window unless locked out or PIN attempts are exhausted.
    ///
    /// Local UI action only — callers must never allow remote peer messages to invoke this.
    pub fn open_qr(&mut self, now_ms: u64) -> Result<(), StateError> {
        self.prepare_open(now_ms)?;
        self.mode = PairingMode::Qr {
            expires_at_ms: now_ms.saturating_add(QR_TTL_MS),
            nonce_consumed: false,
            in_flight: false,
        };
        Ok(())
    }

    /// Opens a fresh 90 s 6-digit PIN pairing window unless locked out or PIN attempts are exhausted.
    ///
    /// Local UI action only — callers must never allow remote peer messages to invoke this.
    pub fn open_pin(&mut self, now_ms: u64) -> Result<(), StateError> {
        self.prepare_open(now_ms)?;
        self.mode = PairingMode::Pin {
            expires_at_ms: now_ms.saturating_add(PIN_TTL_MS),
            attempts_remaining: PIN_MAX_ATTEMPTS,
            in_flight: false,
        };
        Ok(())
    }

    /// Closes an active QR or PIN window while preserving any active lockout
    /// (and enforcing lockout if all PIN attempts were already consumed).
    pub fn cancel(&mut self, now_ms: u64) {
        self.tick(now_ms);
        match self.mode {
            PairingMode::LockedOut { .. } => {}
            PairingMode::Pin {
                attempts_remaining: 0,
                ..
            } => {
                let _ = self.enter_lockout(now_ms);
            }
            PairingMode::Idle | PairingMode::Qr { .. } | PairingMode::Pin { .. } => {
                self.mode = PairingMode::Idle;
            }
        }
    }

    /// Reserves the single in-flight QR handshake slot (`max_in_flight = 1`).
    pub fn begin_qr_request(&mut self, now_ms: u64) -> Result<(), StateError> {
        self.tick(now_ms);
        match self.mode {
            PairingMode::LockedOut { until_ms } => Err(locked_out_err(until_ms, now_ms)),
            PairingMode::Pin { .. } => Err(StateError::ModeMismatch),
            PairingMode::Idle => Err(StateError::Expired),
            PairingMode::Qr {
                expires_at_ms,
                nonce_consumed,
                in_flight,
            } => {
                if nonce_consumed {
                    return Err(StateError::InvalidNonce);
                }
                if in_flight {
                    return Err(StateError::Busy);
                }
                self.mode = PairingMode::Qr {
                    expires_at_ms,
                    nonce_consumed: false,
                    in_flight: true,
                };
                Ok(())
            }
        }
    }

    /// Validates the single-use QR nonce; consumes it immediately on match.
    pub fn consume_qr_nonce(&mut self, now_ms: u64, nonce_matched: bool) -> Result<(), StateError> {
        self.tick(now_ms);
        match self.mode {
            PairingMode::LockedOut { until_ms } => Err(locked_out_err(until_ms, now_ms)),
            PairingMode::Pin { .. } => Err(StateError::ModeMismatch),
            PairingMode::Idle => Err(StateError::Expired),
            PairingMode::Qr {
                expires_at_ms,
                nonce_consumed,
                in_flight,
            } => {
                if nonce_consumed {
                    return Err(StateError::InvalidNonce);
                }
                if !in_flight {
                    return Err(StateError::NotInFlight);
                }
                if !nonce_matched {
                    self.mode = PairingMode::Qr {
                        expires_at_ms,
                        nonce_consumed: false,
                        in_flight: false,
                    };
                    return Err(StateError::InvalidNonce);
                }
                self.mode = PairingMode::Qr {
                    expires_at_ms,
                    nonce_consumed: true,
                    in_flight: true,
                };
                Ok(())
            }
        }
    }

    /// Marks an in-flight QR pairing as completed and resets lockout escalation.
    pub fn finish_qr_pairing(&mut self, now_ms: u64) -> Result<(), StateError> {
        self.tick(now_ms);
        match self.mode {
            PairingMode::LockedOut { until_ms } => Err(locked_out_err(until_ms, now_ms)),
            PairingMode::Pin { .. } => Err(StateError::ModeMismatch),
            PairingMode::Idle => Err(StateError::Expired),
            PairingMode::Qr {
                nonce_consumed,
                in_flight,
                ..
            } => {
                if !in_flight {
                    return Err(StateError::NotInFlight);
                }
                if !nonce_consumed {
                    return Err(StateError::InvalidNonce);
                }
                self.reset_lockout_history();
                self.mode = PairingMode::Idle;
                Ok(())
            }
        }
    }

    /// Reserves the single in-flight PIN handshake and decrements `attempts_remaining`
    /// atomically BEFORE responder emits `PairPinPake` (never refunded on abort).
    pub fn begin_pin_attempt(&mut self, now_ms: u64) -> Result<u32, StateError> {
        self.tick(now_ms);
        match self.mode {
            PairingMode::LockedOut { until_ms } => Err(locked_out_err(until_ms, now_ms)),
            PairingMode::Qr { .. } => Err(StateError::ModeMismatch),
            PairingMode::Idle => Err(StateError::Expired),
            PairingMode::Pin {
                expires_at_ms,
                attempts_remaining,
                in_flight,
            } => {
                if in_flight {
                    return Err(StateError::Busy);
                }
                if attempts_remaining == 0 {
                    let err = self.enter_lockout(now_ms);
                    return Err(err);
                }
                let next_remaining = attempts_remaining - 1;
                self.mode = PairingMode::Pin {
                    expires_at_ms,
                    attempts_remaining: next_remaining,
                    in_flight: true,
                };
                Ok(next_remaining)
            }
        }
    }

    /// Completes an in-flight PIN handshake after mutual MAC verification.
    pub fn finish_pin_attempt(&mut self, now_ms: u64, mac_valid: bool) -> Result<(), StateError> {
        self.tick(now_ms);
        match self.mode {
            PairingMode::LockedOut { until_ms } => Err(locked_out_err(until_ms, now_ms)),
            PairingMode::Qr { .. } => Err(StateError::ModeMismatch),
            PairingMode::Idle => Err(StateError::Expired),
            PairingMode::Pin {
                expires_at_ms,
                attempts_remaining,
                in_flight,
            } => {
                if !in_flight {
                    return Err(StateError::NotInFlight);
                }
                if mac_valid {
                    self.reset_lockout_history();
                    self.mode = PairingMode::Idle;
                    return Ok(());
                }
                if attempts_remaining == 0 {
                    Err(self.enter_lockout(now_ms))
                } else {
                    self.mode = PairingMode::Pin {
                        expires_at_ms,
                        attempts_remaining,
                        in_flight: false,
                    };
                    Err(StateError::PinMismatch { attempts_remaining })
                }
            }
        }
    }

    /// Releases an in-flight handshake after disconnect/timeout without refunding PIN attempts.
    pub fn abort_in_flight(&mut self, now_ms: u64) {
        match self.mode {
            PairingMode::Qr {
                expires_at_ms,
                nonce_consumed,
                in_flight: true,
            } => {
                if nonce_consumed || now_ms >= expires_at_ms {
                    self.mode = PairingMode::Idle;
                } else {
                    self.mode = PairingMode::Qr {
                        expires_at_ms,
                        nonce_consumed: false,
                        in_flight: false,
                    };
                }
            }
            PairingMode::Pin {
                expires_at_ms,
                attempts_remaining,
                in_flight: true,
            } => {
                if attempts_remaining == 0 {
                    let _ = self.enter_lockout(now_ms);
                } else if now_ms >= expires_at_ms {
                    self.mode = PairingMode::Idle;
                } else {
                    self.mode = PairingMode::Pin {
                        expires_at_ms,
                        attempts_remaining,
                        in_flight: false,
                    };
                }
            }
            _ => self.tick(now_ms),
        }
    }

    fn prepare_open(&mut self, now_ms: u64) -> Result<(), StateError> {
        self.tick(now_ms);
        match self.mode {
            PairingMode::LockedOut { until_ms } => return Err(locked_out_err(until_ms, now_ms)),
            PairingMode::Pin {
                attempts_remaining: 0,
                ..
            } => return Err(self.enter_lockout(now_ms)),
            PairingMode::Idle | PairingMode::Qr { .. } | PairingMode::Pin { .. } => {}
        }
        if let Some(ended_at) = self.last_lockout_ended_at_ms
            && now_ms.saturating_sub(ended_at) >= PIN_LOCKOUT_RESET_IDLE_MS
        {
            self.reset_lockout_history();
        }
        Ok(())
    }

    fn enter_lockout(&mut self, now_ms: u64) -> StateError {
        let idx = usize::try_from(self.consecutive_lockouts)
            .unwrap_or(PIN_LOCKOUT_SCHEDULE_MS.len() - 1)
            .min(PIN_LOCKOUT_SCHEDULE_MS.len() - 1);
        let duration_ms = PIN_LOCKOUT_SCHEDULE_MS[idx];
        let until_ms = now_ms.saturating_add(duration_ms);
        self.consecutive_lockouts = self.consecutive_lockouts.saturating_add(1);
        self.mode = PairingMode::LockedOut { until_ms };
        locked_out_err(until_ms, now_ms)
    }

    const fn reset_lockout_history(&mut self) {
        self.consecutive_lockouts = 0;
        self.last_lockout_ended_at_ms = None;
    }
}

fn locked_out_err(until_ms: u64, now_ms: u64) -> StateError {
    let remaining_ms = until_ms.saturating_sub(now_ms);
    let secs = u32::try_from(remaining_ms.div_ceil(1_000)).unwrap_or(u32::MAX);
    StateError::LockedOut {
        remaining_seconds: secs,
    }
}
