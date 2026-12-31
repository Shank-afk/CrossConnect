//! Sequence-ordered audio jitter buffer with `play_at_local_us` scheduling and PLC.

use std::collections::BTreeMap;

use bytes::Bytes;

/// Maximum buffered packets (`12 × 20 ms = 240 ms`) to bound latency and RAM.
pub const MAX_JITTER_PACKETS: usize = 12;

/// Single queued Opus packet awaiting decode & synchronized playout.
#[derive(Debug, Clone)]
pub struct QueuedAudioPacket {
    /// Wrapping 16-bit sequence number.
    pub seq: u16,
    /// Sender presentation timestamp in milliseconds.
    pub pts_ms: u32,
    /// Raw Opus packet bytes.
    pub payload: Bytes,
}

/// Result popped from [`AudioJitterBuffer::pop_next`].
#[derive(Debug, Clone)]
pub enum PlayoutAction {
    /// Decode and play this packet at its scheduled timestamp.
    Packet(QueuedAudioPacket),
    /// One expected sequence slot was missing; run Opus PLC.
    ConcealLoss {
        /// Expected sequence number skipped.
        seq: u16,
    },
    /// Buffer empty or waiting for initial prefill.
    Wait,
}

/// Small bounded reorder/jitter buffer for one incoming `OPUS_AUDIO` stream.
#[derive(Debug, Default)]
pub struct AudioJitterBuffer {
    stream_id: Option<u8>,
    expected_seq: Option<u16>,
    unwrapped_expected: u64,
    packets: BTreeMap<u64, QueuedAudioPacket>,
    min_prefill: usize,
    primed: bool,
}

impl AudioJitterBuffer {
    /// Creates a jitter buffer requiring `min_prefill` packets before releasing audio.
    #[must_use]
    pub const fn new(min_prefill: usize) -> Self {
        Self {
            stream_id: None,
            expected_seq: None,
            unwrapped_expected: 0,
            packets: BTreeMap::new(),
            min_prefill: if min_prefill == 0 { 1 } else { min_prefill },
            primed: false,
        }
    }

    /// Resets buffer state (used on stream restart or peer disconnect).
    pub fn reset(&mut self) {
        self.stream_id = None;
        self.expected_seq = None;
        self.unwrapped_expected = 0;
        self.packets.clear();
        self.primed = false;
    }

    /// Inserts an incoming packet, discarding duplicates or late frames behind `expected_seq`.
    pub fn push(&mut self, stream_id: u8, seq: u16, pts_ms: u32, payload: Bytes) {
        if self.stream_id != Some(stream_id) {
            self.reset();
            self.stream_id = Some(stream_id);
            self.expected_seq = Some(seq);
            self.unwrapped_expected = 0;
        }
        let base = self.expected_seq.unwrap_or(seq);
        let delta = wrapping_seq_delta(seq, base);
        if delta < 0 {
            // Packet arrived after playout cursor already passed it.
            return;
        }
        let key = self
            .unwrapped_expected
            .saturating_add(u64::try_from(delta).unwrap_or(0));
        self.packets.insert(
            key,
            QueuedAudioPacket {
                seq,
                pts_ms,
                payload,
            },
        );
        while self.packets.len() > MAX_JITTER_PACKETS {
            if let Some(first_key) = self.packets.keys().next().copied() {
                self.packets.remove(&first_key);
                if let Some((&next_key, next_pkt)) = self.packets.iter().next() {
                    self.unwrapped_expected = next_key;
                    self.expected_seq = Some(next_pkt.seq);
                }
            }
        }
    }

    /// Pops the next sequential frame or emits `ConcealLoss` for a gap.
    pub fn pop_next(&mut self) -> PlayoutAction {
        if !self.primed {
            if self.packets.len() < self.min_prefill {
                return PlayoutAction::Wait;
            }
            self.primed = true;
        }
        let Some(expected) = self.expected_seq else {
            return PlayoutAction::Wait;
        };
        if let Some(pkt) = self.packets.remove(&self.unwrapped_expected) {
            self.unwrapped_expected = self.unwrapped_expected.saturating_add(1);
            self.expected_seq = Some(expected.wrapping_add(1));
            return PlayoutAction::Packet(pkt);
        }
        if self.packets.is_empty() {
            // Stall/underrun: re-prime before resuming so jitter absorbs the blip.
            self.primed = false;
            return PlayoutAction::Wait;
        }
        // Future packet is already buffered — conceal this missing slot and advance.
        self.unwrapped_expected = self.unwrapped_expected.saturating_add(1);
        self.expected_seq = Some(expected.wrapping_add(1));
        PlayoutAction::ConcealLoss { seq: expected }
    }

    /// Number of queued packets currently waiting in the buffer.
    #[must_use]
    pub fn len(&self) -> usize {
        self.packets.len()
    }

    /// Returns `true` when no packets are queued.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.packets.is_empty()
    }
}

/// Computes signed distance from `base` to `seq` in wrapping 16-bit sequence space.
#[must_use]
pub const fn wrapping_seq_delta(seq: u16, base: u16) -> i32 {
    seq.wrapping_sub(base) as i16 as i32
}

/// Gently trims or duplicates one stereo sample pair (`2` `i16` values) when sustained
/// clock skew exceeds `±8 ms` (keeps speakers aligned across long sessions without pops).
pub fn apply_drift_correction(pcm: &mut Vec<i16>, skew_us: i64, channels: usize) {
    if channels == 0 || pcm.len() < channels * 2 {
        return;
    }
    if skew_us > 8_000 {
        // Receiver is late: drop 1 sample frame to catch up gradually.
        pcm.truncate(pcm.len() - channels);
    } else if skew_us < -8_000 {
        // Receiver is early: repeat last sample frame to slow slightly.
        let start = pcm.len() - channels;
        let tail: Vec<i16> = pcm[start..].to_vec();
        pcm.extend_from_slice(&tail);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reorders_out_of_order_packets_and_conceals_gaps() {
        let mut jb = AudioJitterBuffer::new(2);
        jb.push(1, 10, 200, Bytes::from_static(b"a"));
        assert!(matches!(jb.pop_next(), PlayoutAction::Wait));
        jb.push(1, 12, 240, Bytes::from_static(b"c"));

        match jb.pop_next() {
            PlayoutAction::Packet(p) => assert_eq!(p.seq, 10),
            other => panic!("expected pkt 10, got {other:?}"),
        }
        match jb.pop_next() {
            PlayoutAction::ConcealLoss { seq } => assert_eq!(seq, 11),
            other => panic!("expected plc 11, got {other:?}"),
        }
        match jb.pop_next() {
            PlayoutAction::Packet(p) => assert_eq!(p.seq, 12),
            other => panic!("expected pkt 12, got {other:?}"),
        }
        // Late packet behind cursor dropped cleanly.
        jb.push(1, 11, 220, Bytes::from_static(b"late"));
        assert!(jb.is_empty());
    }

    #[test]
    fn wraps_sequence_numbers_and_bounds_depth() {
        let mut jb = AudioJitterBuffer::new(1);
        jb.push(2, u16::MAX, 0, Bytes::from_static(b"x"));
        jb.push(2, 0, 20, Bytes::from_static(b"y"));
        assert!(matches!(jb.pop_next(), PlayoutAction::Packet(p) if p.seq == u16::MAX));
        assert!(matches!(jb.pop_next(), PlayoutAction::Packet(p) if p.seq == 0));

        for i in 1..30u16 {
            jb.push(2, i, u32::from(i) * 20, Bytes::from_static(b"z"));
        }
        assert!(jb.len() <= MAX_JITTER_PACKETS);
    }

    #[test]
    fn drift_correction_adjusts_one_frame_at_a_time() {
        let mut pcm = vec![10, 20, 30, 40, 50, 60];
        apply_drift_correction(&mut pcm, 12_000, 2);
        assert_eq!(pcm.len(), 4);
        apply_drift_correction(&mut pcm, -12_000, 2);
        assert_eq!(pcm.len(), 6);
    }
}
