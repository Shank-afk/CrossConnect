//! Phase 3 control-plane DTOs exposed to Flutter via FRB v2 (metadata only).

/// Selectable audio output destination in the Hub tab (`This Mac` or a paired peer).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AudioOutputTargetDto {
    pub id: String,
    pub label: String,
    pub os_kind: String,
    pub is_local: bool,
    pub online: bool,
    pub selected: bool,
    pub trim_ms: i32,
    pub estimated_rtt_ms: Option<u32>,
    pub clock_offset_ms: Option<i32>,
}

/// Complete multi-device synced audio routing snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AudioHubStatusDto {
    pub streaming: bool,
    pub local_output_enabled: bool,
    pub active_source_peer_hex: Option<String>,
    pub pinned: bool,
    pub sync_delay_ms: u32,
    pub ducked: bool,
    pub ducking_percent: u8,
    pub targets: Vec<AudioOutputTargetDto>,
}

/// Connected remote gamepad metadata surfaced in the Hub tab.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectedGamepadDto {
    pub peer_id_hex: String,
    pub pad_id: u8,
    pub name: String,
    pub has_rumble: bool,
    pub using_kbm_fallback: bool,
}

/// Gamepad bridge mode, OJD companion status, profile, preset, and connected pads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GamepadHubStatusDto {
    pub backend_mode: String,
    pub ojd_status: String,
    pub profile: String,
    pub kbm_preset: String,
    pub active_pads: Vec<ConnectedGamepadDto>,
}
