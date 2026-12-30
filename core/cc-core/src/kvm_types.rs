//! KVM layout configuration, edge enum, and control-plane focus status types.

/// Key stored in `app_settings` for edge-crossing layout config (`peer_id|edge|dwell|deadzone|hotkey`).
pub const SETTING_KVM_LAYOUT: &str = "kvm_layout_v1";

/// Peer screen edge assignment for 2D edge-crossing KVM switching.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KvmEdge {
    Left,
    Right,
    Top,
    Bottom,
}

impl KvmEdge {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Left => "left",
            Self::Right => "right",
            Self::Top => "top",
            Self::Bottom => "bottom",
        }
    }

    #[must_use]
    pub fn from_str_lossy(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "left" => Self::Left,
            "top" => Self::Top,
            "bottom" => Self::Bottom,
            _ => Self::Right,
        }
    }
}

/// Persisted KVM layout settings (no external JSON crate required).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KvmLayoutConfig {
    /// Target paired peer hex ID (`""` when unassigned).
    pub target_peer_hex: String,
    /// Edge of the local display that crosses into `target_peer_hex`.
    pub edge: KvmEdge,
    /// Edge dwell delay in milliseconds (`80..=500`).
    pub dwell_ms: u32,
    /// Corner dead-zone in pixels (`0..=96`).
    pub corner_deadzone_px: u32,
    /// Shortcut label displayed in UI.
    pub toggle_hotkey: String,
}

impl Default for KvmLayoutConfig {
    fn default() -> Self {
        Self {
            target_peer_hex: String::new(),
            edge: KvmEdge::Right,
            dwell_ms: 180,
            corner_deadzone_px: 24,
            toggle_hotkey: "Ctrl+Alt+Tab".to_owned(),
        }
    }
}

impl KvmLayoutConfig {
    #[must_use]
    pub fn encode(&self) -> String {
        format!(
            "{}|{}|{}|{}|{}",
            self.target_peer_hex.trim(),
            self.edge.as_str(),
            self.dwell_ms.clamp(80, 500),
            self.corner_deadzone_px.clamp(0, 96),
            self.toggle_hotkey.replace('|', "")
        )
    }

    #[must_use]
    pub fn decode(raw: &str) -> Self {
        let mut parts = raw.splitn(5, '|');
        let target_peer_hex = parts.next().unwrap_or_default().to_owned();
        let edge = KvmEdge::from_str_lossy(parts.next().unwrap_or("right"));
        let dwell_ms = parts
            .next()
            .and_then(|s| s.parse::<u32>().ok())
            .unwrap_or(180)
            .clamp(80, 500);
        let corner_deadzone_px = parts
            .next()
            .and_then(|s| s.parse::<u32>().ok())
            .unwrap_or(24)
            .clamp(0, 96);
        let toggle_hotkey = parts
            .next()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or("Ctrl+Alt+Tab")
            .to_owned();
        Self {
            target_peer_hex,
            edge,
            dwell_ms,
            corner_deadzone_px,
            toggle_hotkey,
        }
    }
}

/// Current KVM focus state exposed to control-plane UI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KvmFocusStatus {
    /// Controlling remote peer hex ID when focused away from local display.
    pub controlling_peer_hex: Option<String>,
    /// Remote peer hex ID currently injecting input into this device.
    pub controlled_by_peer_hex: Option<String>,
    /// Last panic-hotkey or watchdog release reason for accessible UI banner.
    pub last_notice: Option<String>,
}
