//! Opus encode fan-out and jitter/PLC decode hot paths split from `audio_router.rs`.

use std::sync::atomic::{AtomicU64, Ordering};

use bytes::Bytes;
use cc_net::PeerConnection;
use cc_platform::HostShimRegistry;
use cc_protocol::identity::PeerId;
use cc_protocol::wire::{Datagram, OpusDatagram};
use tracing::{debug, info, warn};

use crate::audio_clock::now_unix_us;
use crate::audio_codec::{
    AUDIO_CHANNELS, AUDIO_DEFAULT_BITRATE_BPS, AUDIO_FRAME_I16_LEN, AUDIO_FRAME_MS,
    AUDIO_SAMPLE_RATE, AudioDecoder, AudioEncoder, bytes_le_to_i16,
};
use crate::audio_ctrl::expand_u32_ms_to_us;
use crate::audio_jitter::PlayoutAction;
use crate::audio_router::AudioRouter;

static TX_FRAMES: AtomicU64 = AtomicU64::new(0);
static TX_ERRS: AtomicU64 = AtomicU64::new(0);
static RX_FRAMES: AtomicU64 = AtomicU64::new(0);
static RX_WRITE_ERRS: AtomicU64 = AtomicU64::new(0);
static NEXT_OUT_START_RETRY_US: AtomicU64 = AtomicU64::new(0);

impl AudioRouter {
    /// Encodes `48 kHz` stereo little-endian PCM once and fans out `OPUS_AUDIO` datagrams.
    pub fn on_captured_pcm(
        &self,
        pcm_le_bytes: &[u8],
        resolve_conn: impl Fn(PeerId) -> Option<PeerConnection>,
    ) {
        let mut temp_i16 = Vec::new();
        bytes_le_to_i16(pcm_le_bytes, &mut temp_i16);
        let (targets, packets) = {
            let Ok(mut g) = self.inner.lock() else {
                return;
            };
            if !g.streaming_tx || g.selected_targets.is_empty() {
                return;
            }
            g.pcm_accum.extend_from_slice(&temp_i16);
            if g.pcm_accum.len() < AUDIO_FRAME_I16_LEN {
                return;
            }
            if g.encoder.is_none() {
                match AudioEncoder::new(AUDIO_DEFAULT_BITRATE_BPS) {
                    Ok(enc) => g.encoder = Some(enc),
                    Err(err) => {
                        warn!(subsystem = "audio", event = "opus_enc_init_failed", "{err}");
                        return;
                    }
                }
            }
            let targets: Vec<PeerId> = g.selected_targets.iter().copied().collect();
            let base_ms = u32::try_from((now_unix_us() / 1_000) & u64::from(u32::MAX)).unwrap_or(0);
            let mut pkts = Vec::new();
            let mut offset = 0usize;
            let mut frame_idx = 0u32;
            while g.pcm_accum.len() - offset >= AUDIO_FRAME_I16_LEN {
                let frame = g.pcm_accum[offset..offset + AUDIO_FRAME_I16_LEN].to_vec();
                let (stream_id, seq) = (g.stream_id, g.tx_seq);
                let pts_ms = base_ms.wrapping_add(frame_idx.saturating_mul(AUDIO_FRAME_MS));
                g.tx_seq = g.tx_seq.wrapping_add(1);
                if let Some(enc) = g.encoder.as_mut()
                    && let Ok(encoded) = enc.encode_frame(&frame)
                {
                    pkts.push((stream_id, seq, pts_ms, Bytes::copy_from_slice(encoded)));
                }
                offset += AUDIO_FRAME_I16_LEN;
                frame_idx = frame_idx.saturating_add(1);
            }
            if offset > 0 {
                g.pcm_accum.drain(..offset);
            }
            (targets, pkts)
        };
        for (stream_id, seq, pts_ms, payload) in packets {
            let pkt_len = payload.len();
            let dg = Datagram::OpusAudio(OpusDatagram {
                stream_id,
                seq,
                pts_ms,
                flags: 0,
                payload,
            });
            let mut last_err: Option<String> = None;
            for pid in &targets {
                if let Some(conn) = resolve_conn(*pid) {
                    if let Err(err) = conn.send_datagram(&dg) {
                        TX_ERRS.fetch_add(1, Ordering::Relaxed);
                        last_err = Some(err.to_string());
                    }
                } else {
                    TX_ERRS.fetch_add(1, Ordering::Relaxed);
                    last_err = Some("peer offline".to_owned());
                }
            }
            let n = TX_FRAMES.fetch_add(1, Ordering::Relaxed) + 1;
            if n == 1 || n.is_multiple_of(50) {
                debug!(
                    subsystem = "audio",
                    event = "audio_tx_stats",
                    tx_frames = n,
                    tx_errs = TX_ERRS.load(Ordering::Relaxed),
                    targets = targets.len() as u64,
                    pkt_bytes = pkt_len as u64,
                    last_err = last_err.as_deref().unwrap_or("none"),
                    "outbound opus stream stats"
                );
            }
        }
    }

    /// Decodes incoming `OPUS_AUDIO` datagrams via jitter buffer/PLC and forwards PCM to host.
    pub fn decode_incoming_frame(&self, peer_id: PeerId, dg: OpusDatagram) {
        let Some(out) = HostShimRegistry::global().audio_output() else {
            return;
        };
        let (need_start, decoded_frames, offset_ms, now_us) = {
            let Ok(mut g) = self.inner.lock() else {
                return;
            };
            if g.pinned && g.active_source.is_some() && g.active_source != Some(peer_id) {
                return;
            }
            g.active_source = Some(peer_id);
            let need_start = !g.playing_rx;
            g.playing_rx = true;
            if g.decoder.is_none() {
                match AudioDecoder::new() {
                    Ok(dec) => g.decoder = Some(dec),
                    Err(err) => {
                        warn!(subsystem = "audio", event = "opus_dec_init_failed", "{err}");
                        return;
                    }
                }
            }
            g.jitter.push(dg.stream_id, dg.seq, dg.pts_ms, dg.payload);
            let (now_us, sync_delay, trim_ms) = (now_unix_us(), g.rx_sync_delay_ms, g.rx_trim_ms);
            let clock = g.peer_clocks.get(&peer_id).cloned();
            let offset_ms = clock.as_ref().and_then(|c| c.best_offset_ms()).unwrap_or(0);
            let mut scratch = std::mem::take(&mut g.decode_scratch);
            let mut frames = Vec::new();
            let mut last_play_at = 0u64;
            let frame_us = u64::from(AUDIO_FRAME_MS) * 1_000;
            loop {
                match g.jitter.pop_next() {
                    PlayoutAction::Packet(pkt) => {
                        if let Some(dec) = g.decoder.as_mut()
                            && let Ok(n) = dec.decode_packet(&pkt.payload, &mut scratch)
                        {
                            let pts_us = expand_u32_ms_to_us(pkt.pts_ms, now_us);
                            let play_at = clock
                                .as_ref()
                                .map_or(0, |c| c.target_local_play_us(pts_us, sync_delay, trim_ms));
                            if play_at > 0 {
                                last_play_at = play_at;
                            }
                            frames.push((scratch[..n].to_vec(), play_at));
                        }
                    }
                    PlayoutAction::ConcealLoss { .. } => {
                        if let Some(dec) = g.decoder.as_mut()
                            && let Ok(n) = dec.conceal_loss(&mut scratch)
                        {
                            let plc_play_at = if last_play_at > 0 {
                                last_play_at = last_play_at.saturating_add(frame_us);
                                last_play_at
                            } else {
                                0
                            };
                            frames.push((scratch[..n].to_vec(), plc_play_at));
                        }
                    }
                    PlayoutAction::Wait => break,
                }
            }
            g.decode_scratch = scratch;
            (need_start, frames, offset_ms, now_us)
        };
        let channels = u8::try_from(AUDIO_CHANNELS).unwrap_or(2);
        if need_start {
            let retry_after = NEXT_OUT_START_RETRY_US.load(Ordering::Relaxed);
            if retry_after > 0 && now_us < retry_after {
                if let Ok(mut g) = self.inner.lock() {
                    g.playing_rx = false;
                }
                return;
            }
            if let Err(err) = out.start(AUDIO_SAMPLE_RATE, channels) {
                NEXT_OUT_START_RETRY_US.store(now_us.saturating_add(1_000_000), Ordering::Relaxed);
                if let Ok(mut g) = self.inner.lock() {
                    g.playing_rx = false;
                }
                warn!(
                    subsystem = "audio",
                    event = "audio_out_start_failed",
                    "{err}"
                );
                return;
            }
            NEXT_OUT_START_RETRY_US.store(0, Ordering::Relaxed);
            info!(
                subsystem = "audio",
                event = "audio_playback_started",
                "started remote PCM audio playback"
            );
        }
        let mut last_err: Option<String> = None;
        for (pcm, play_at_us) in decoded_frames {
            if let Err(err) = out.write_pcm_frame(AUDIO_SAMPLE_RATE, channels, &pcm, play_at_us) {
                RX_WRITE_ERRS.fetch_add(1, Ordering::Relaxed);
                last_err = Some(err.to_string());
            }
            let n = RX_FRAMES.fetch_add(1, Ordering::Relaxed) + 1;
            if n == 1 || n.is_multiple_of(50) {
                let peak = pcm.iter().map(|s| s.unsigned_abs()).max().unwrap_or(0);
                let delta_ms = if play_at_us > 0 {
                    (i128::from(play_at_us) - i128::from(now_us)) / 1_000
                } else {
                    0
                };
                debug!(
                    subsystem = "audio",
                    event = "audio_rx_stats",
                    rx_frames = n,
                    write_errs = RX_WRITE_ERRS.load(Ordering::Relaxed),
                    peak_i16 = u64::from(peak),
                    clock_offset_ms = offset_ms as i64,
                    play_delta_ms = delta_ms as i64,
                    last_err = last_err.as_deref().unwrap_or("none"),
                    "inbound opus decode stats"
                );
            }
        }
    }
}
