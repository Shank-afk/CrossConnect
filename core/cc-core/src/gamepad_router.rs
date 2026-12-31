//! Low-latency gamepad state router (`GAMEPAD_STATE` `0x03`, `18 B` datagram)
//! with wrapping `u16` sequence guard, rumble rate limiting, and KB/M fallback presets.

use std::collections::{HashMap, HashSet};
use std::sync::{Mutex, RwLock};
use std::time::{Duration, Instant};

use cc_platform::{GamepadOutputStatus, GamepadStateFrame, HostShimRegistry};
use cc_protocol::identity::PeerId;
use cc_protocol::wire::GamepadStateDatagram;

/// Minimum interval between outbound `GamepadRumble` frames per pad (`<= 20 Hz`).
pub const MIN_RUMBLE_INTERVAL: Duration = Duration::from_millis(50);

/// Maximum single rumble burst duration (`2000 ms`).
pub const MAX_RUMBLE_DURATION_MS: u32 = 2_000;

/// Built-in zero-driver macOS KB/M preset identifier (`ADR-011` / `ADR-020`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KbmPreset {
    /// Left stick → WASD, right stick → mouse, triggers → clicks (default).
    WasdMouse,
    /// Left stick → Arrow keys, face buttons → Space/Enter/Z/X.
    ArrowAction,
}

impl KbmPreset {
    /// Wire/API identifier string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::WasdMouse => "wasd_mouse",
            Self::ArrowAction => "arrow_action",
        }
    }

    /// Parses preset string (falls back to `WasdMouse`).
    #[must_use]
    pub fn parse(raw: &str) -> Self {
        if raw.trim().eq_ignore_ascii_case("arrow_action") {
            Self::ArrowAction
        } else {
            Self::WasdMouse
        }
    }
}

/// Active virtual gamepad profile requested for OpenJoystickDriver (`ADR-020`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VirtualPadProfile {
    Xbox,
    DualShock4,
    DualSense,
}

impl VirtualPadProfile {
    /// Wire/API identifier string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Xbox => "xbox",
            Self::DualShock4 => "ds4",
            Self::DualSense => "dualsense",
        }
    }

    /// Parses profile string (defaults to `Xbox` for widest Steam/SDL compatibility).
    #[must_use]
    pub fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "ds4" | "dualshock4" => Self::DualShock4,
            "dualsense" | "ps5" => Self::DualSense,
            _ => Self::Xbox,
        }
    }
}

/// Connected remote controller metadata for Hub UI display.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectedPadInfo {
    pub peer_id: PeerId,
    pub pad_id: u8,
    pub name: String,
    pub has_rumble: bool,
    pub using_kbm_fallback: bool,
}

#[derive(Default)]
struct GamepadRouterInner {
    last_seq: HashMap<(PeerId, u8), u16>,
    last_rumble_at: HashMap<(PeerId, u8), Instant>,
    pads: HashMap<(PeerId, u8), ConnectedPadInfo>,
    profile: Option<VirtualPadProfile>,
    kbm_preset: Option<KbmPreset>,
}

/// Snapshot returned to FRB control-plane DTOs.
#[derive(Debug, Clone)]
pub struct GamepadRouterSnapshot {
    pub profile: VirtualPadProfile,
    pub kbm_preset: KbmPreset,
    pub output_status: GamepadOutputStatus,
    pub pads: Vec<ConnectedPadInfo>,
}

/// Thread-safe gamepad state & rumble router owned by [`crate::runtime::CoreRuntime`].
pub struct GamepadRouter {
    inner: Mutex<GamepadRouterInner>,
    authorized_peers: RwLock<HashSet<PeerId>>,
}

impl Default for GamepadRouter {
    fn default() -> Self {
        Self::new()
    }
}

impl GamepadRouter {
    /// Creates an empty gamepad router.
    #[must_use]
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(GamepadRouterInner::default()),
            authorized_peers: RwLock::new(HashSet::new()),
        }
    }

    /// Replaces the cached in-memory set of `allow_audio_gamepad` peers (UI-thread safe).
    pub fn set_authorized_peers(&self, peers: HashSet<PeerId>) {
        if let Ok(mut g) = self.authorized_peers.write() {
            *g = peers;
        }
    }

    /// Updates one peer in the cached `allow_audio_gamepad` set without touching SQLite.
    pub fn set_peer_authorized(&self, peer_id: PeerId, allowed: bool) {
        if let Ok(mut g) = self.authorized_peers.write() {
            if allowed {
                g.insert(peer_id);
            } else {
                g.remove(&peer_id);
            }
        }
    }

    /// Returns cached `allow_audio_gamepad` peers for lock-free UI-thread hot paths.
    #[must_use]
    pub fn authorized_peers(&self) -> Vec<PeerId> {
        self.authorized_peers
            .read()
            .map_or_else(|_| Vec::new(), |g| g.iter().copied().collect())
    }

    /// Returns a control-plane status snapshot.
    #[must_use]
    pub fn snapshot(&self) -> GamepadRouterSnapshot {
        let output_status = HostShimRegistry::global()
            .gamepad_output()
            .map_or(GamepadOutputStatus::KbmFallback, |o| o.status());
        let Ok(g) = self.inner.lock() else {
            return GamepadRouterSnapshot {
                profile: VirtualPadProfile::Xbox,
                kbm_preset: KbmPreset::WasdMouse,
                output_status,
                pads: Vec::new(),
            };
        };
        GamepadRouterSnapshot {
            profile: g.profile.unwrap_or(VirtualPadProfile::Xbox),
            kbm_preset: g.kbm_preset.unwrap_or(KbmPreset::WasdMouse),
            output_status,
            pads: g.pads.values().cloned().collect(),
        }
    }

    /// Selects the virtual controller profile exposed to OpenJoystickDriver.
    pub fn set_profile(&self, profile: VirtualPadProfile) {
        if let Ok(mut g) = self.inner.lock() {
            g.profile = Some(profile);
        }
    }

    /// Selects the zero-driver KB/M fallback preset.
    pub fn set_kbm_preset(&self, preset: KbmPreset) {
        if let Ok(mut g) = self.inner.lock() {
            g.kbm_preset = Some(preset);
        }
    }

    /// Tracks remote controller presence announced over `PERIPHERAL_CTRL`.
    pub fn set_pad_presence(
        &self,
        peer_id: PeerId,
        pad_id: u8,
        connected: bool,
        name: String,
        has_rumble: bool,
        using_kbm_fallback: bool,
    ) {
        let Ok(mut g) = self.inner.lock() else {
            return;
        };
        if connected {
            g.pads.insert(
                (peer_id, pad_id),
                ConnectedPadInfo {
                    peer_id,
                    pad_id,
                    name,
                    has_rumble,
                    using_kbm_fallback,
                },
            );
        } else {
            let removed = g.pads.remove(&(peer_id, pad_id)).is_some();
            g.last_seq.remove(&(peer_id, pad_id));
            drop(g);
            if removed && let Some(out) = HostShimRegistry::global().gamepad_output() {
                let _ = out.release_all(pad_id);
            }
        }
    }

    /// Removes all pads associated with a disconnected peer and releases held inputs.
    pub fn on_peer_disconnected(&self, peer_id: PeerId) {
        let removed_pads: Vec<u8> = if let Ok(mut g) = self.inner.lock() {
            let ids: Vec<u8> = g
                .pads
                .keys()
                .filter(|(pid, _)| *pid == peer_id)
                .map(|(_, pad)| *pad)
                .collect();
            g.pads.retain(|(pid, _), _| *pid != peer_id);
            g.last_seq.retain(|(pid, _), _| *pid != peer_id);
            g.last_rumble_at.retain(|(pid, _), _| *pid != peer_id);
            ids
        } else {
            Vec::new()
        };
        if !removed_pads.is_empty()
            && let Some(out) = HostShimRegistry::global().gamepad_output()
        {
            for pad_id in removed_pads {
                let _ = out.release_all(pad_id);
            }
        }
    }

    /// Guards out-of-order wrapping `u16` sequence numbers and forwards immediately to `GamepadOutput`.
    pub fn on_remote_state(&self, peer_id: PeerId, dg: GamepadStateDatagram) -> bool {
        let out_opt = HostShimRegistry::global().gamepad_output();
        let using_kbm = out_opt
            .as_ref()
            .is_none_or(|o| o.status() != GamepadOutputStatus::NativeReady);
        let (accepted, added_pad) = {
            let Ok(mut g) = self.inner.lock() else {
                return false;
            };
            let key = (peer_id, dg.pad_id);
            if let Some(&prev) = g.last_seq.get(&key) {
                let delta = dg.seq.wrapping_sub(prev) as i16;
                if delta <= 0 {
                    return false;
                }
            }
            g.last_seq.insert(key, dg.seq);
            let added = !g.pads.contains_key(&key);
            if added {
                g.pads.insert(
                    key,
                    ConnectedPadInfo {
                        peer_id,
                        pad_id: dg.pad_id,
                        name: format!("Remote Controller {}", u16::from(dg.pad_id) + 1),
                        has_rumble: true,
                        using_kbm_fallback: using_kbm,
                    },
                );
            }
            (true, added)
        };
        if accepted && let Some(out) = out_opt {
            crate::ffi_bridge_phase3::note_pad_owner(dg.pad_id, peer_id);
            let _ = out.update_state(GamepadStateFrame {
                pad_id: dg.pad_id,
                seq: dg.seq,
                buttons: dg.buttons,
                axes: dg.axes,
                triggers: dg.triggers,
            });
        }
        if added_pad && let Some(rt) = crate::runtime::global_runtime() {
            rt.notify_changed();
        }
        accepted
    }

    /// Rate-limits rumble requests to `<= 20 Hz` per `(peer_id, pad_id)` and clamps duration.
    pub fn allow_rumble(&self, peer_id: PeerId, pad_id: u8, duration_ms: u32) -> Option<u32> {
        let Ok(mut g) = self.inner.lock() else {
            return None;
        };
        let now = Instant::now();
        let key = (peer_id, pad_id);
        if g.last_rumble_at
            .get(&key)
            .is_some_and(|prev| now.duration_since(*prev) < MIN_RUMBLE_INTERVAL)
        {
            return None;
        }
        g.last_rumble_at.insert(key, now);
        Some(duration_ms.min(MAX_RUMBLE_DURATION_MS))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sequence_guard_handles_u16_wrap_and_drops_stale_packets() {
        let router = GamepadRouter::new();
        let pid = PeerId::from_bytes([7u8; 32]);
        let make = |seq| GamepadStateDatagram {
            pad_id: 0,
            seq,
            buttons: 1,
            axes: [0; 4],
            triggers: [0; 2],
        };
        assert!(router.on_remote_state(pid, make(u16::MAX - 1)));
        assert!(!router.on_remote_state(pid, make(u16::MAX - 1))); // duplicate
        assert!(!router.on_remote_state(pid, make(u16::MAX - 2))); // stale
        assert!(router.on_remote_state(pid, make(u16::MAX)));
        assert!(router.on_remote_state(pid, make(0))); // wrapped cleanly
        assert!(!router.on_remote_state(pid, make(u16::MAX))); // now stale
    }

    #[test]
    fn rumble_rate_limit_and_duration_clamp() {
        let router = GamepadRouter::new();
        let pid = PeerId::from_bytes([3u8; 32]);
        assert_eq!(
            router.allow_rumble(pid, 0, 5_000),
            Some(MAX_RUMBLE_DURATION_MS)
        );
        assert_eq!(router.allow_rumble(pid, 0, 100), None); // throttled within 50 ms
    }
}
