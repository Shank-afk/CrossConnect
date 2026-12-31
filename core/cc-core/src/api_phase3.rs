//! Phase 3 FRB v2 control-plane implementations (Audio Output & Sync + Gamepad Hub).

use std::collections::HashSet;

use cc_platform::GamepadOutputStatus;
use cc_protocol::identity::PeerId;
use cc_protocol::wire::proto::{
    GamepadRumble, PeripheralControlMessage, media_session_command, peripheral_control_message,
};

use crate::api_types_phase3::{
    AudioHubStatusDto, AudioOutputTargetDto, ConnectedGamepadDto, GamepadHubStatusDto,
};
use crate::audio_ctrl::{apply_audio_outputs, apply_peer_trim, apply_source_pin, apply_sync_delay};
use crate::ffi_bridge_phase3::{set_native_kbm_preset, set_ojd_profile};
use crate::gamepad_router::{KbmPreset, VirtualPadProfile};
use crate::peripheral_io::{send_media_command, send_peripheral_msg};
use crate::runtime::global_runtime;

fn require_runtime() -> Result<std::sync::Arc<crate::runtime::CoreRuntime>, String> {
    global_runtime().ok_or_else(|| "runtime is not initialized".to_owned())
}

pub(crate) fn get_audio_hub_status_impl() -> Result<AudioHubStatusDto, String> {
    let rt = require_runtime()?;
    let snap = rt.audio_router.snapshot();
    let local_name = rt.current_display_name();
    let mut targets = vec![AudioOutputTargetDto {
        id: "local".to_owned(),
        label: format!("This device ({local_name})"),
        os_kind: cc_platform::target_os_name().to_owned(),
        is_local: true,
        online: true,
        selected: snap.local_output_enabled,
        trim_ms: 0,
        estimated_rtt_ms: None,
        clock_offset_ms: None,
    }];
    let selected_set: HashSet<PeerId> = snap.selected_targets.iter().copied().collect();
    if let Ok(peers) = rt.store.list_peers() {
        for p in peers {
            if !p.permissions.allow_audio_gamepad {
                continue;
            }
            let online = rt.get_live_conn_public(p.peer_id).is_some();
            targets.push(AudioOutputTargetDto {
                id: p.peer_id.to_hex(),
                label: p.display_name,
                os_kind: format!("{:?}", p.os_kind).to_ascii_lowercase(),
                is_local: false,
                online,
                selected: selected_set.contains(&p.peer_id),
                trim_ms: snap.peer_trims.get(&p.peer_id).copied().unwrap_or(0),
                estimated_rtt_ms: snap.peer_rtts_ms.get(&p.peer_id).copied(),
                clock_offset_ms: snap.peer_offsets_ms.get(&p.peer_id).copied(),
            });
        }
    }
    Ok(AudioHubStatusDto {
        streaming: snap.streaming,
        local_output_enabled: snap.local_output_enabled,
        active_source_peer_hex: snap.active_source.map(|p| p.to_hex()),
        pinned: snap.pinned,
        sync_delay_ms: snap.sync_delay_ms,
        ducked: snap.ducking_percent < 100,
        ducking_percent: snap.ducking_percent,
        targets,
    })
}

fn require_audio_allowed(rt: &crate::runtime::CoreRuntime, pid: PeerId) -> Result<(), String> {
    let allowed = rt
        .store
        .get_peer(pid)
        .ok()
        .flatten()
        .is_some_and(|p| p.permissions.allow_audio_gamepad);
    if !allowed {
        return Err("audio/gamepad permission is disabled for selected device".to_owned());
    }
    Ok(())
}

pub(crate) fn set_audio_outputs_impl(
    local_enabled: bool,
    target_peer_hexes: Vec<String>,
) -> Result<AudioHubStatusDto, String> {
    let rt = require_runtime()?;
    let mut targets = HashSet::new();
    for hex in target_peer_hexes {
        let pid = PeerId::from_hex(&hex).map_err(|e| e.to_string())?;
        let allowed = rt
            .store
            .get_peer(pid)
            .ok()
            .flatten()
            .is_some_and(|p| p.permissions.allow_audio_gamepad);
        if !allowed {
            return Err("audio/gamepad permission is disabled for selected device".to_owned());
        }
        targets.insert(pid);
    }
    apply_audio_outputs(&rt, local_enabled, targets)?;
    get_audio_hub_status_impl()
}

pub(crate) fn set_audio_peer_trim_impl(
    peer_id_hex: String,
    trim_ms: i32,
) -> Result<AudioHubStatusDto, String> {
    let rt = require_runtime()?;
    let pid = PeerId::from_hex(&peer_id_hex).map_err(|e| e.to_string())?;
    require_audio_allowed(&rt, pid)?;
    apply_peer_trim(&rt, pid, trim_ms);
    get_audio_hub_status_impl()
}

pub(crate) fn set_audio_sync_delay_impl(delay_ms: u32) -> Result<AudioHubStatusDto, String> {
    let rt = require_runtime()?;
    apply_sync_delay(&rt, delay_ms)?;
    get_audio_hub_status_impl()
}

pub(crate) fn set_audio_source_pin_impl(
    peer_id_hex: Option<String>,
    pinned: bool,
) -> Result<AudioHubStatusDto, String> {
    let rt = require_runtime()?;
    let pid = peer_id_hex
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .map(PeerId::from_hex)
        .transpose()
        .map_err(|e| e.to_string())?;
    if let Some(target_pid) = pid {
        require_audio_allowed(&rt, target_pid)?;
    }
    apply_source_pin(&rt, pid, pinned);
    get_audio_hub_status_impl()
}

pub(crate) async fn send_media_command_impl(key: String) -> Result<(), String> {
    let rt = require_runtime()?;
    let parsed = match key.trim().to_ascii_lowercase().as_str() {
        "play_pause" | "play" | "pause" => media_session_command::Key::PlayPause,
        "next" => media_session_command::Key::Next,
        "prev" | "previous" => media_session_command::Key::Prev,
        "stop" => media_session_command::Key::Stop,
        "vol_up" => media_session_command::Key::VolUp,
        "vol_down" => media_session_command::Key::VolDown,
        other => return Err(format!("unsupported media key: {other}")),
    };
    send_media_command(&rt, parsed).await
}

pub(crate) fn get_gamepad_hub_status_impl() -> Result<GamepadHubStatusDto, String> {
    let rt = require_runtime()?;
    let snap = rt.gamepad_router.snapshot();
    let (backend_mode, ojd_status) = match snap.output_status {
        GamepadOutputStatus::NativeReady => ("native_ojd", "ready"),
        GamepadOutputStatus::CompanionMissing => ("kbm_fallback", "missing"),
        GamepadOutputStatus::CompanionPermissionRequired => ("kbm_fallback", "permission_required"),
        GamepadOutputStatus::KbmFallback => ("kbm_fallback", "fallback"),
    };
    Ok(GamepadHubStatusDto {
        backend_mode: backend_mode.to_owned(),
        ojd_status: ojd_status.to_owned(),
        profile: snap.profile.as_str().to_owned(),
        kbm_preset: snap.kbm_preset.as_str().to_owned(),
        active_pads: snap
            .pads
            .into_iter()
            .map(|p| ConnectedGamepadDto {
                peer_id_hex: p.peer_id.to_hex(),
                pad_id: p.pad_id,
                name: p.name,
                has_rumble: p.has_rumble,
                using_kbm_fallback: p.using_kbm_fallback,
            })
            .collect(),
    })
}

pub(crate) fn set_gamepad_profile_impl(profile: String) -> Result<GamepadHubStatusDto, String> {
    let rt = require_runtime()?;
    let parsed = VirtualPadProfile::parse(&profile);
    rt.gamepad_router.set_profile(parsed);
    set_ojd_profile(parsed);
    rt.notify_changed();
    get_gamepad_hub_status_impl()
}

pub(crate) fn set_gamepad_kbm_preset_impl(preset: String) -> Result<GamepadHubStatusDto, String> {
    let rt = require_runtime()?;
    let parsed = KbmPreset::parse(&preset);
    rt.gamepad_router.set_kbm_preset(parsed);
    set_native_kbm_preset(parsed);
    rt.notify_changed();
    get_gamepad_hub_status_impl()
}

pub(crate) async fn test_gamepad_rumble_impl(
    peer_id_hex: String,
    pad_id: u8,
) -> Result<(), String> {
    let rt = require_runtime()?;
    let pid = PeerId::from_hex(&peer_id_hex).map_err(|e| e.to_string())?;
    require_audio_allowed(&rt, pid)?;
    let conn = rt
        .get_live_conn_public(pid)
        .ok_or_else(|| "gamepad peer is offline".to_owned())?;
    send_peripheral_msg(
        &conn,
        PeripheralControlMessage {
            body: Some(peripheral_control_message::Body::GamepadRumble(
                GamepadRumble {
                    pad_id: u32::from(pad_id),
                    low_freq_0_65535: 45_000,
                    high_freq_0_65535: 32_000,
                    duration_ms: 180,
                },
            )),
        },
    )
    .await
}
