//! 3-timestamp NTP-style clock offset approximation (`t3 == t2`) for synced multi-device audio.
//!
//! Uses `CONTROL` `Ping`/`Pong` samples (`t1` = client send us, `t2` = responder time us,
//! `t4` = client recv us) and picks the minimum-RTT sample from a rolling window of 8 so
//! asymmetric Wi-Fi jitter spikes never skew synchronized speaker playout.

use std::collections::VecDeque;

/// Rolling window size for minimum-RTT selection.
pub const CLOCK_WINDOW_SAMPLES: usize = 8;

/// Maximum accepted single-sample RTT before discarding as an outlier (`250 ms`).
pub const MAX_VALID_RTT_US: u64 = 250_000;

/// Single NTP-style clock exchange measurement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClockSample {
    /// Round-trip time in microseconds (`t4 - t1`).
    pub rtt_us: u64,
    /// Estimated offset `responder_us - local_us` (positive when responder clock is ahead).
    pub offset_us: i64,
    /// Local capture time of the sample in microseconds.
    pub sampled_at_us: u64,
}

/// Rolling minimum-RTT offset estimator for one peer.
#[derive(Debug, Clone, Default)]
pub struct PeerClockSync {
    samples: VecDeque<ClockSample>,
}

impl PeerClockSync {
    /// Creates an empty clock-sync estimator.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            samples: VecDeque::new(),
        }
    }

    /// Records a `Ping`/`Pong` exchange (`t1_local_us`, `t2_responder_us`, `t4_local_us`).
    ///
    /// Returns the newly computed [`ClockSample`] if accepted.
    pub fn record(
        &mut self,
        t1_local_us: u64,
        t2_responder_us: u64,
        t4_local_us: u64,
    ) -> Option<ClockSample> {
        if t2_responder_us == 0 || t4_local_us < t1_local_us {
            return None;
        }
        let rtt_us = t4_local_us - t1_local_us;
        if rtt_us > MAX_VALID_RTT_US {
            return None;
        }
        let midpoint = i128::from(t1_local_us) + i128::from(rtt_us / 2);
        let offset = i128::from(t2_responder_us) - midpoint;
        let offset_us = i64::try_from(offset).ok()?;
        let sample = ClockSample {
            rtt_us,
            offset_us,
            sampled_at_us: t4_local_us,
        };
        if self.samples.len() >= CLOCK_WINDOW_SAMPLES {
            self.samples.pop_front();
        }
        self.samples.push_back(sample);
        Some(sample)
    }

    /// Returns the best (minimum-RTT) sample in the current window.
    #[must_use]
    pub fn best_sample(&self) -> Option<ClockSample> {
        self.samples.iter().copied().min_by_key(|s| s.rtt_us)
    }

    /// Returns estimated RTT in milliseconds (from the minimum-RTT sample).
    #[must_use]
    pub fn best_rtt_ms(&self) -> Option<u32> {
        let us = self.best_sample()?.rtt_us;
        u32::try_from(us / 1_000).ok()
    }

    /// Returns estimated clock offset `remote - local` in milliseconds.
    #[must_use]
    pub fn best_offset_ms(&self) -> Option<i32> {
        let us = self.best_sample()?.offset_us;
        i32::try_from(us / 1_000).ok()
    }

    /// Converts a sender timestamp (`sender_pts_us`) plus `sync_delay_ms` and per-device
    /// `trim_ms` into this receiver's target playout time in local microseconds.
    ///
    /// Returns `0` (play immediately) if no clock sample exists yet.
    #[must_use]
    pub fn target_local_play_us(
        &self,
        sender_pts_us: u64,
        sync_delay_ms: u32,
        trim_ms: i32,
    ) -> u64 {
        let Some(best) = self.best_sample() else {
            return 0;
        };
        // `best.offset_us` = sender_clock - local_clock (when recording from receiver -> sender).
        let local_capture = i128::from(sender_pts_us) - i128::from(best.offset_us);
        let delay_us = i128::from(sync_delay_ms) * 1_000 + i128::from(trim_ms) * 1_000;
        u64::try_from((local_capture + delay_us).max(0)).unwrap_or(0)
    }

    /// Clears recorded samples (e.g. on peer disconnect).
    pub fn clear(&mut self) {
        self.samples.clear();
    }
}

/// Returns current Unix wall-clock time in microseconds (shared across Mac and Android).
#[must_use]
pub fn now_unix_us() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_micros()).unwrap_or(u64::MAX))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn picks_min_rtt_sample_and_rejects_outliers() {
        let mut sync = PeerClockSync::new();
        // Remote clock is +50_000 us ahead of local.
        assert!(sync.record(1_000, 52_000, 5_000).is_some()); // rtt 4ms, offset +49ms
        assert!(sync.record(10_000, 80_000, 90_000).is_some()); // rtt 80ms spike
        assert!(sync.record(20_000, 71_000, 22_000).is_some()); // rtt 2ms, offset +50ms
        assert!(sync.record(30_000, 80_000, 400_000).is_none()); // >250ms rejected
        assert!(sync.record(50_000, 0, 52_000).is_none()); // missing responder timestamp

        let best = sync.best_sample();
        assert_eq!(best.map(|s| s.rtt_us), Some(2_000));
        assert_eq!(best.map(|s| s.offset_us), Some(50_000));
        assert_eq!(sync.best_rtt_ms(), Some(2));
        assert_eq!(sync.best_offset_ms(), Some(50));

        // Sender pts 150_000 us -> local capture 100_000 us + 100ms delay - 10ms trim = 190_000 us.
        assert_eq!(sync.target_local_play_us(150_000, 100, -10), 190_000);
    }

    #[test]
    fn rolls_window_without_unbounded_growth() {
        let mut sync = PeerClockSync::new();
        for i in 0..20u64 {
            let t1 = i * 10_000;
            let _ = sync.record(t1, t1 + 5_000, t1 + 4_000);
        }
        assert_eq!(sync.samples.len(), CLOCK_WINDOW_SAMPLES);
    }
}
