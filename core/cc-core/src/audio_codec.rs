//! Single-owner Opus encoder/decoder wrapper (`opus 0.4.0`, `ADR-019`).
//!
//! Operates at 48 kHz stereo with 20 ms frames (`960` samples/channel = `1920` `i16`
//! interleaved samples) so encoded packets stay well under the `640 B` `OPUS_AUDIO` cap.

use cc_protocol::wire::{MAX_OPUS_DATAGRAM_BYTES, OPUS_AUDIO_HEADER_LEN};
use opus::{Application, Bitrate, Channels, Decoder, Encoder};

/// Canonical audio sample rate (Hz).
pub const AUDIO_SAMPLE_RATE: u32 = 48_000;

/// Canonical channel count (stereo).
pub const AUDIO_CHANNELS: usize = 2;

/// Canonical frame duration in milliseconds (`20 ms`).
pub const AUDIO_FRAME_MS: u32 = 20;

/// Samples per channel in one 20 ms frame at 48 kHz (`960`).
pub const AUDIO_SAMPLES_PER_CH: usize = 960;

/// Interleaved `i16` samples in one 20 ms stereo frame (`1920`).
pub const AUDIO_FRAME_I16_LEN: usize = AUDIO_SAMPLES_PER_CH * AUDIO_CHANNELS;

/// Default target Opus bitrate (bps) balancing music fidelity and 5 GHz Wi-Fi airtime.
pub const AUDIO_DEFAULT_BITRATE_BPS: i32 = 128_000;

/// Maximum Opus payload bytes fitting inside `OPUS_AUDIO` datagrams (`640 - 9 = 631`).
pub const MAX_OPUS_PAYLOAD_BYTES: usize = MAX_OPUS_DATAGRAM_BYTES - OPUS_AUDIO_HEADER_LEN;

/// Errors returned by [`AudioEncoder`] and [`AudioDecoder`].
#[derive(Debug, thiserror::Error)]
pub enum AudioCodecError {
    /// Underlying `libopus` failure.
    #[error("opus codec error: {0}")]
    Opus(#[from] opus::Error),

    /// Input PCM frame length did not match `AUDIO_FRAME_I16_LEN`.
    #[error("invalid PCM frame length {got}, expected {expected}")]
    InvalidFrameLen {
        /// Actual sample count passed.
        got: usize,
        /// Required sample count.
        expected: usize,
    },

    /// Encoded Opus packet exceeded `MAX_OPUS_PAYLOAD_BYTES`.
    #[error("encoded opus payload {0} bytes exceeds {MAX_OPUS_PAYLOAD_BYTES} B limit")]
    PacketTooLarge(usize),
}

/// Stateful Opus stereo encoder (`48 kHz`, `20 ms`, `128 kbps` default).
pub struct AudioEncoder {
    inner: Encoder,
    scratch: Vec<u8>,
}

impl AudioEncoder {
    /// Creates a new low-latency music-capable Opus encoder.
    pub fn new(bitrate_bps: i32) -> Result<Self, AudioCodecError> {
        let mut inner = Encoder::new(AUDIO_SAMPLE_RATE, Channels::Stereo, Application::Audio)?;
        inner.set_bitrate(Bitrate::Bits(bitrate_bps.clamp(32_000, 160_000)))?;
        inner.set_complexity(5)?;
        Ok(Self {
            inner,
            scratch: vec![0u8; MAX_OPUS_PAYLOAD_BYTES],
        })
    }

    /// Encodes one 20 ms stereo `i16` frame (`1920` samples) into an Opus packet slice.
    pub fn encode_frame(&mut self, pcm: &[i16]) -> Result<&[u8], AudioCodecError> {
        if pcm.len() != AUDIO_FRAME_I16_LEN {
            return Err(AudioCodecError::InvalidFrameLen {
                got: pcm.len(),
                expected: AUDIO_FRAME_I16_LEN,
            });
        }
        let written = self.inner.encode(pcm, &mut self.scratch)?;
        if written > MAX_OPUS_PAYLOAD_BYTES {
            return Err(AudioCodecError::PacketTooLarge(written));
        }
        Ok(&self.scratch[..written])
    }
}

/// Stateful Opus stereo decoder with built-in packet-loss concealment (PLC).
pub struct AudioDecoder {
    inner: Decoder,
}

impl AudioDecoder {
    /// Creates a new 48 kHz stereo Opus decoder.
    pub fn new() -> Result<Self, AudioCodecError> {
        Ok(Self {
            inner: Decoder::new(AUDIO_SAMPLE_RATE, Channels::Stereo)?,
        })
    }

    /// Decodes a received Opus packet into `out` (length >= `AUDIO_FRAME_I16_LEN`).
    ///
    /// Returns the number of interleaved `i16` samples written.
    pub fn decode_packet(
        &mut self,
        packet: &[u8],
        out: &mut [i16],
    ) -> Result<usize, AudioCodecError> {
        let samples_per_ch = self.inner.decode(packet, out, false)?;
        Ok(samples_per_ch * AUDIO_CHANNELS)
    }

    /// Generates one 20 ms packet-loss concealment frame into `out`.
    pub fn conceal_loss(&mut self, out: &mut [i16]) -> Result<usize, AudioCodecError> {
        let samples_per_ch = self.inner.decode(&[], out, false)?;
        Ok(samples_per_ch * AUDIO_CHANNELS)
    }
}

/// Converts little-endian bytes into interleaved `i16` PCM samples cleanly.
pub fn bytes_le_to_i16(bytes: &[u8], out: &mut Vec<i16>) {
    out.clear();
    out.reserve(bytes.len() / 2);
    for &chunk in bytes.as_chunks::<2>().0 {
        out.push(i16::from_le_bytes(chunk));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn opus_encode_decode_and_plc_roundtrip() {
        let Ok(mut enc) = AudioEncoder::new(AUDIO_DEFAULT_BITRATE_BPS) else {
            panic!("encoder init");
        };
        let Ok(mut dec) = AudioDecoder::new() else {
            panic!("decoder init");
        };
        let mut pcm = vec![0i16; AUDIO_FRAME_I16_LEN];
        for i in 0..AUDIO_SAMPLES_PER_CH {
            let phase = (i as f32 * 440.0 * 2.0 * std::f32::consts::PI) / AUDIO_SAMPLE_RATE as f32;
            let sample = (phase.sin() * 12_000.0) as i16;
            pcm[i * 2] = sample;
            pcm[i * 2 + 1] = sample;
        }
        let encoded = match enc.encode_frame(&pcm) {
            Ok(pkt) => pkt.to_vec(),
            Err(e) => panic!("encode failed: {e}"),
        };
        assert!(!encoded.is_empty() && encoded.len() <= MAX_OPUS_PAYLOAD_BYTES);

        let mut decoded = vec![0i16; AUDIO_FRAME_I16_LEN];
        let n = match dec.decode_packet(&encoded, &mut decoded) {
            Ok(v) => v,
            Err(e) => panic!("decode failed: {e}"),
        };
        assert_eq!(n, AUDIO_FRAME_I16_LEN);

        let mut plc = vec![0i16; AUDIO_FRAME_I16_LEN];
        let plc_n = match dec.conceal_loss(&mut plc) {
            Ok(v) => v,
            Err(e) => panic!("plc failed: {e}"),
        };
        assert_eq!(plc_n, AUDIO_FRAME_I16_LEN);
    }
}
