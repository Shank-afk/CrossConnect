//! Keepalive/idle constants and exponential reconnect backoff with ±20% jitter.

use std::time::Duration;

use crate::error::NetError;
use crate::identity::csprng_bytes;

/// QUIC keepalive interval on authenticated `crossconnect/1` sessions (3 seconds).
pub const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(3);

/// QUIC idle timeout on authenticated `crossconnect/1` sessions (9 seconds).
///
/// Tightened from 15 s so Wi-Fi toggles clear half-open connections quickly
/// while brief wireless jitter stays connected across multiple keepalives.
pub const IDLE_TIMEOUT: Duration = Duration::from_secs(9);

/// QUIC idle timeout on pairing `crossconnect-pair/1` sessions (10 seconds).
pub const PAIRING_IDLE_TIMEOUT: Duration = Duration::from_secs(10);

/// QUIC keepalive interval on pairing `crossconnect-pair/1` sessions (3 seconds).
///
/// Keeps live connections open while a human reviews the confirmation card (up to 60 s)
/// while dead peers still hit `PAIRING_IDLE_TIMEOUT` (10 s) and pre-proof frames stay capped at 10 s.
pub const PAIRING_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(3);

/// Post-proof confirmation read timeout aligned with the 60 s UI confirmation window (+5 s grace).
pub const PAIRING_CONFIRM_TIMEOUT: Duration = Duration::from_secs(65);

/// Initial reconnect backoff delay (250 ms).
pub const BACKOFF_BASE_MS: u64 = 250;

/// Maximum unjittered reconnect backoff cap (15 s).
pub const BACKOFF_MAX_MS: u64 = 15_000;

/// Reconnect jitter range in percent (`±20%`).
pub const BACKOFF_JITTER_PERCENT: u64 = 20;

/// Exponential reconnect backoff scheduler (`250 ms -> 500 ms -> 1 s -> 2 s -> 4 s -> 8 s -> 15 s` ±20%).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ReconnectBackoff {
    attempt: u32,
}

impl ReconnectBackoff {
    /// Creates a backoff scheduler starting at attempt `0`.
    #[must_use]
    pub const fn new() -> Self {
        Self { attempt: 0 }
    }

    /// Returns the number of backoff delays already issued since creation or last reset.
    #[must_use]
    pub const fn attempt(&self) -> u32 {
        self.attempt
    }

    /// Resets the backoff progression back to [`BACKOFF_BASE_MS`] after a healthy reconnect.
    pub const fn reset(&mut self) {
        self.attempt = 0;
    }

    /// Computes the unjittered delay for a zero-based `attempt` index.
    #[must_use]
    pub const fn base_delay_for(attempt: u32) -> Duration {
        let shift = if attempt < 6 { attempt } else { 6 };
        let ms = BACKOFF_BASE_MS << shift;
        let capped = if ms < BACKOFF_MAX_MS {
            ms
        } else {
            BACKOFF_MAX_MS
        };
        Duration::from_millis(capped)
    }

    /// Computes the next jittered reconnect delay using the OS CSPRNG and advances `attempt`.
    pub fn next_delay(&mut self) -> Result<Duration, NetError> {
        let raw = u16::from_be_bytes(csprng_bytes::<2>()?);
        let mapped = i32::from(raw % 2001) - 1000;
        #[allow(clippy::cast_possible_truncation)]
        Ok(self.next_delay_with_jitter(mapped as i16))
    }

    /// Deterministic variant taking `unit_signed_milli` clamped to `-1000..=1000` (`-20%..=+20%`).
    pub fn next_delay_with_jitter(&mut self, unit_signed_milli: i16) -> Duration {
        let base_ms = i64::try_from(Self::base_delay_for(self.attempt).as_millis())
            .unwrap_or(i64::try_from(BACKOFF_MAX_MS).unwrap_or(15_000));
        self.attempt = self.attempt.saturating_add(1);
        let clamped = i64::from(unit_signed_milli.clamp(-1000, 1000));
        let max_delta = (base_ms * i64::try_from(BACKOFF_JITTER_PERCENT).unwrap_or(20)) / 100;
        let delta = (max_delta * clamped) / 1000;
        let jittered = u64::try_from(base_ms.saturating_add(delta).max(1)).unwrap_or(1);
        Duration::from_millis(jittered)
    }
}
