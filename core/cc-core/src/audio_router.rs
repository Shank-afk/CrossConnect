//! Multi-device audio router (`ADR-019`): single Opus encode fanned out to N peers,
//! dynamic connect/disconnect pruning, active-source pin, call ducking, and clock sync.

use std::collections::{HashMap, HashSet};
use std::sync::Mutex;

use cc_platform::HostShimRegistry;
use cc_protocol::identity::PeerId;
use cc_protocol::wire::proto::{AudioRouteEvent, audio_route_event};

use crate::audio_clock::PeerClockSync;
use crate::audio_codec::{AUDIO_FRAME_I16_LEN, AudioDecoder, AudioEncoder};
use crate::audio_ctrl::AudioRouterSnapshot;
use crate::audio_jitter::AudioJitterBuffer;

/// Default capture-to-playout synchronization budget across LAN (`100 ms`).
pub const DEFAULT_SYNC_DELAY_MS: u32 = 100;
/// Lower bound for user-tunable sync delay (`60 ms`).
pub const MIN_SYNC_DELAY_MS: u32 = 60;
/// Upper bound for user-tunable sync delay (`250 ms`).
pub const MAX_SYNC_DELAY_MS: u32 = 250;
/// Estimated local macOS output latency subtracted from tap passthrough delay.
pub(crate) const LOCAL_MAC_OUT_LATENCY_MS: u32 = 12;

pub(crate) struct AudioRouterInner {
    pub(crate) local_output_enabled: bool,
    pub(crate) selected_targets: HashSet<PeerId>,
    pub(crate) active_source: Option<PeerId>,
    pub(crate) pinned: bool,
    pub(crate) sync_delay_ms: u32,
    pub(crate) ducking_percent: u8,
    pub(crate) peer_trims: HashMap<PeerId, i32>,
    pub(crate) peer_clocks: HashMap<PeerId, PeerClockSync>,
    pub(crate) clock_sync_tasks: HashSet<PeerId>,
    pub(crate) stream_id: u8,
    pub(crate) tx_seq: u16,
    pub(crate) encoder: Option<AudioEncoder>,
    pub(crate) decoder: Option<AudioDecoder>,
    pub(crate) jitter: AudioJitterBuffer,
    pub(crate) pcm_accum: Vec<i16>,
    pub(crate) decode_scratch: Vec<i16>,
    pub(crate) streaming_tx: bool,
    pub(crate) playing_rx: bool,
    pub(crate) rx_trim_ms: i32,
    pub(crate) rx_sync_delay_ms: u32,
    pub(crate) last_play_at_us: u64,
    pub(crate) last_rx_packet_us: u64,
    pub(crate) rx_idle_watchdog_active: bool,
    pub(crate) drift_skew_frames: u32,
    pub(crate) pending_pings: HashMap<u64, (PeerId, u64)>,
}

impl Default for AudioRouterInner {
    fn default() -> Self {
        Self {
            local_output_enabled: true,
            selected_targets: HashSet::new(),
            active_source: None,
            pinned: false,
            sync_delay_ms: DEFAULT_SYNC_DELAY_MS,
            ducking_percent: 100,
            peer_trims: HashMap::new(),
            peer_clocks: HashMap::new(),
            clock_sync_tasks: HashSet::new(),
            stream_id: 1,
            tx_seq: 0,
            encoder: None,
            decoder: None,
            jitter: AudioJitterBuffer::new(2),
            pcm_accum: Vec::with_capacity(AUDIO_FRAME_I16_LEN * 2),
            decode_scratch: vec![0i16; AUDIO_FRAME_I16_LEN],
            streaming_tx: false,
            playing_rx: false,
            rx_trim_ms: 0,
            rx_sync_delay_ms: DEFAULT_SYNC_DELAY_MS,
            last_play_at_us: 0,
            last_rx_packet_us: 0,
            rx_idle_watchdog_active: false,
            drift_skew_frames: 0,
            pending_pings: HashMap::new(),
        }
    }
}

/// Thread-safe multi-device audio router owned by [`crate::runtime::CoreRuntime`].
pub struct AudioRouter {
    pub(crate) inner: Mutex<AudioRouterInner>,
}

impl Default for AudioRouter {
    fn default() -> Self {
        Self::new()
    }
}

impl AudioRouter {
    /// Creates an idle audio router defaulting to `local_output_enabled = true`.
    #[must_use]
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(AudioRouterInner::default()),
        }
    }

    /// Returns a snapshot for FRB DTO projection.
    #[must_use]
    pub fn snapshot(&self) -> AudioRouterSnapshot {
        let Ok(g) = self.inner.lock() else {
            return AudioRouterSnapshot {
                streaming: false,
                local_output_enabled: true,
                selected_targets: Vec::new(),
                active_source: None,
                pinned: false,
                sync_delay_ms: DEFAULT_SYNC_DELAY_MS,
                ducking_percent: 100,
                peer_trims: HashMap::new(),
                peer_rtts_ms: HashMap::new(),
                peer_offsets_ms: HashMap::new(),
            };
        };
        let mut peer_rtts_ms = HashMap::new();
        let mut peer_offsets_ms = HashMap::new();
        for (&pid, clk) in &g.peer_clocks {
            if let Some(rtt) = clk.best_rtt_ms() {
                peer_rtts_ms.insert(pid, rtt);
            }
            if let Some(off) = clk.best_offset_ms() {
                peer_offsets_ms.insert(pid, off);
            }
        }
        AudioRouterSnapshot {
            streaming: g.streaming_tx || g.playing_rx,
            local_output_enabled: g.local_output_enabled,
            selected_targets: g.selected_targets.iter().copied().collect(),
            active_source: g.active_source,
            pinned: g.pinned,
            sync_delay_ms: g.sync_delay_ms,
            ducking_percent: g.ducking_percent,
            peer_trims: g.peer_trims.clone(),
            peer_rtts_ms,
            peer_offsets_ms,
        }
    }

    /// Updates selected outputs; starts loopback only when >= 1 remote target is selected.
    pub fn set_outputs(
        &self,
        local_output_enabled: bool,
        targets: HashSet<PeerId>,
    ) -> (bool, bool, u32) {
        let Ok(mut g) = self.inner.lock() else {
            return (false, false, 0);
        };
        let was_streaming = g.streaming_tx;
        g.local_output_enabled = local_output_enabled;
        g.selected_targets = targets;
        let should = !g.selected_targets.is_empty();
        if should && !was_streaming {
            g.stream_id = g.stream_id.wrapping_add(1).max(1);
            g.tx_seq = 0;
            g.pcm_accum.clear();
        }
        g.streaming_tx = should;
        let delay = if should && local_output_enabled {
            g.sync_delay_ms.saturating_sub(LOCAL_MAC_OUT_LATENCY_MS)
        } else {
            0
        };
        (should, local_output_enabled, delay)
    }

    /// Updates shared playout sync delay (`60..=250 ms`) and returns effective local delay.
    pub fn set_sync_delay_ms(&self, delay_ms: u32) -> (bool, bool, u32) {
        let Ok(mut g) = self.inner.lock() else {
            return (false, true, 0);
        };
        g.sync_delay_ms = delay_ms.clamp(MIN_SYNC_DELAY_MS, MAX_SYNC_DELAY_MS);
        let eff = if g.streaming_tx && g.local_output_enabled {
            g.sync_delay_ms.saturating_sub(LOCAL_MAC_OUT_LATENCY_MS)
        } else {
            0
        };
        (g.streaming_tx, g.local_output_enabled, eff)
    }

    /// Sets per-device fine-tune trim (`-100..=+150 ms`).
    pub fn set_peer_trim_ms(&self, peer_id: PeerId, trim_ms: i32) {
        if let Ok(mut g) = self.inner.lock() {
            g.peer_trims.insert(peer_id, trim_ms.clamp(-100, 150));
        }
    }

    /// Pins or unpins the active audio source peer (for `MediaSession` routing).
    pub fn set_source_pin(&self, source: Option<PeerId>, pinned: bool) {
        if let Ok(mut g) = self.inner.lock() {
            g.active_source = source;
            g.pinned = pinned && source.is_some();
        }
    }

    /// Updates call-ducking volume percentage and forwards immediately to `AudioOutput`.
    pub fn set_ducking(&self, percent: u8) {
        let clamped = percent.min(100);
        if let Ok(mut g) = self.inner.lock() {
            g.ducking_percent = clamped;
        }
        if let Some(out) = HostShimRegistry::global().audio_output() {
            let _ = out.set_ducking(clamped);
        }
    }

    /// Records a sent clock-sync `Ping` timestamp.
    pub fn record_ping_sent(&self, seq: u64, peer_id: PeerId, t1_local_us: u64) {
        if let Ok(mut g) = self.inner.lock() {
            if g.pending_pings.len() >= 32 {
                g.pending_pings.clear();
            }
            g.pending_pings.insert(seq, (peer_id, t1_local_us));
        }
    }

    /// Records a received `Pong` sample for NTP-style 3-timestamp offset estimation (`t3 == t2`).
    pub fn record_pong(&self, seq: u64, responder_time_us: u64, t4_local_us: u64) {
        if let Ok(mut g) = self.inner.lock()
            && let Some((peer_id, t1_local_us)) = g.pending_pings.remove(&seq)
        {
            g.peer_clocks.entry(peer_id).or_default().record(
                t1_local_us,
                responder_time_us,
                t4_local_us,
            );
        }
    }

    pub(crate) fn mark_clock_sync_active(&self, peer_id: PeerId) -> bool {
        self.inner
            .lock()
            .is_ok_and(|mut g| g.clock_sync_tasks.insert(peer_id))
    }

    pub(crate) fn clear_clock_sync_active(&self, peer_id: PeerId) {
        if let Ok(mut g) = self.inner.lock() {
            g.clock_sync_tasks.remove(&peer_id);
        }
    }

    #[must_use]
    pub(crate) fn is_peer_audio_active(&self, peer_id: PeerId) -> bool {
        self.inner.lock().is_ok_and(|g| {
            g.selected_targets.contains(&peer_id)
                || (g.playing_rx && g.active_source == Some(peer_id))
        })
    }

    /// Handles incoming `AudioRouteEvent` control frames.
    ///
    /// Security (`AUDIT-M03-006`): `SyncConfig` is accepted only from the active source peer
    /// (or when idle), and local user pinning is never unilaterally overridden or cleared remotely.
    /// If the active source omits `local_peer_id` from `active_target_peer_ids`, playback stops
    /// immediately so Android releases `AudioTrack` and `FOREGROUND_SERVICE_TYPE_MEDIA_PLAYBACK`.
    pub fn on_route_event(&self, peer_id: PeerId, local_peer_id: PeerId, ev: &AudioRouteEvent) {
        let stop_rx_out = {
            let Ok(mut g) = self.inner.lock() else {
                return;
            };
            let mut stop_rx = false;
            match ev.action() {
                audio_route_event::Action::FocusChanged if !g.pinned => {
                    g.active_source = Some(peer_id);
                }
                audio_route_event::Action::SyncConfig
                    if g.active_source.is_none() || g.active_source == Some(peer_id) =>
                {
                    let still_targeted = ev
                        .active_target_peer_ids
                        .iter()
                        .any(|b| b.as_slice() == local_peer_id.as_bytes());
                    if !still_targeted && g.playing_rx {
                        g.playing_rx = false;
                        g.last_play_at_us = 0;
                        g.drift_skew_frames = 0;
                        g.jitter.reset();
                        stop_rx = true;
                    } else {
                        if ev.sync_delay_ms > 0 {
                            g.rx_sync_delay_ms =
                                ev.sync_delay_ms.clamp(MIN_SYNC_DELAY_MS, MAX_SYNC_DELAY_MS);
                        }
                        g.rx_trim_ms = ev.peer_trim_ms.clamp(-100, 150);
                    }
                }
                _ => {}
            }
            stop_rx
        };
        if stop_rx_out && let Some(out) = HostShimRegistry::global().audio_output() {
            let _ = out.stop();
        }
    }

    /// Removes a peer from outbound targets and active source (disconnect or permission revoke).
    /// Returns `true` iff `selected_targets` became empty (caller must stop loopback tap).
    pub fn on_peer_disconnected(&self, peer_id: PeerId) -> bool {
        let (stop_tx_tap, stop_rx_out) = {
            let Ok(mut g) = self.inner.lock() else {
                return false;
            };
            let was_tx = g.streaming_tx;
            g.selected_targets.remove(&peer_id);
            g.peer_clocks.remove(&peer_id);
            g.clock_sync_tasks.remove(&peer_id);
            if g.selected_targets.is_empty() {
                g.streaming_tx = false;
            }
            let stop_rx = if g.active_source == Some(peer_id) {
                g.active_source = None;
                g.pinned = false;
                let was_rx = g.playing_rx;
                g.playing_rx = false;
                g.last_play_at_us = 0;
                g.drift_skew_frames = 0;
                g.jitter.reset();
                was_rx
            } else {
                false
            };
            (was_tx && !g.streaming_tx, stop_rx)
        };
        if stop_rx_out && let Some(out) = HostShimRegistry::global().audio_output() {
            let _ = out.stop();
        }
        stop_tx_tap
    }

    /// Stops remote playback cleanly if no audio packet has arrived within `idle_us`.
    pub(crate) fn stop_if_rx_idle(&self, now_us: u64, idle_us: u64) -> bool {
        let should_stop = {
            let Ok(mut g) = self.inner.lock() else {
                return false;
            };
            if g.playing_rx
                && g.last_rx_packet_us > 0
                && now_us.saturating_sub(g.last_rx_packet_us) > idle_us
            {
                g.playing_rx = false;
                g.last_play_at_us = 0;
                g.drift_skew_frames = 0;
                g.jitter.reset();
                true
            } else {
                false
            }
        };
        if should_stop && let Some(out) = HostShimRegistry::global().audio_output() {
            let _ = out.stop();
        }
        should_stop
    }

    /// Stops remote playback cleanly (e.g. app shutdown).
    pub fn stop_playback(&self) {
        if let Ok(mut g) = self.inner.lock() {
            g.playing_rx = false;
            g.last_play_at_us = 0;
            g.drift_skew_frames = 0;
            g.jitter.reset();
        }
        if let Some(out) = HostShimRegistry::global().audio_output() {
            let _ = out.stop();
        }
    }
}
