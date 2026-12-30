//! Unannotated Phase 2 clipboard and KVM control-plane FRB v2 helpers.

use cc_platform::HostShimRegistry;
use cc_protocol::identity::PeerId;

use crate::api_phase2_files::require_runtime;
use crate::api_types_phase2::{ClipboardStatusDto, KvmLayoutDto, KvmStatusDto};
use crate::clipboard_service::broadcast_local_clipboard;
use crate::kvm_io::switch_kvm_focus;
use crate::kvm_router::{KvmEdge, KvmLayoutConfig, SETTING_KVM_LAYOUT};

pub fn get_clipboard_status_impl() -> Result<ClipboardStatusDto, String> {
    let st = require_runtime()?.clipboard_svc.status();
    Ok(ClipboardStatusDto {
        paused: st.paused,
        bg_text_supported: st.bg_text_supported,
        last_direction: st.last_direction,
        last_mime: st.last_mime,
        last_size_bytes: st.last_size_bytes,
        last_is_screenshot: st.last_is_screenshot,
        skipped_concealed_count: st.skipped_concealed_count,
    })
}

pub fn set_clipboard_paused_impl(paused: bool) -> Result<(), String> {
    let rt = require_runtime()?;
    rt.clipboard_svc.set_paused(paused);
    rt.notify_changed();
    Ok(())
}

pub fn send_clipboard_now_impl() -> Result<bool, String> {
    let rt = require_runtime()?;
    let Some(bridge) = HostShimRegistry::global().clipboard_bridge() else {
        return Err("native clipboard shim is not attached".to_owned());
    };
    let before = rt.clipboard_svc.sent_count();
    rt.clipboard_svc.set_manual_bypass_once(true);
    let read_res = bridge.read_now();
    if let Ok(Some(item)) = read_res {
        broadcast_local_clipboard(rt.clone(), item);
    } else if let Err(err) = read_res {
        rt.clipboard_svc.set_manual_bypass_once(false);
        return Err(err.to_string());
    }
    rt.clipboard_svc.set_manual_bypass_once(false);
    Ok(rt.clipboard_svc.sent_count() > before)
}

pub fn get_kvm_status_impl() -> Result<KvmStatusDto, String> {
    let rt = require_runtime()?;
    let raw = rt.store.get_setting(SETTING_KVM_LAYOUT).ok().flatten();
    let cfg = raw
        .as_deref()
        .map_or_else(KvmLayoutConfig::default, KvmLayoutConfig::decode);
    let st = rt.kvm_router.status();
    Ok(KvmStatusDto {
        layout: KvmLayoutDto {
            target_peer_hex: cfg.target_peer_hex,
            edge: cfg.edge.as_str().to_owned(),
            dwell_ms: cfg.dwell_ms,
            corner_deadzone_px: cfg.corner_deadzone_px,
            toggle_hotkey: cfg.toggle_hotkey,
        },
        controlling_peer_hex: st.controlling_peer_hex,
        controlled_by_peer_hex: st.controlled_by_peer_hex,
        last_notice: st.last_notice,
        capture_available: HostShimRegistry::global().input_capture().is_some()
            || crate::ffi_bridge_phase2::has_capture_mode_hook(),
        inject_available: HostShimRegistry::global().input_inject().is_some(),
    })
}

pub fn save_kvm_layout_impl(layout: KvmLayoutDto) -> Result<KvmLayoutDto, String> {
    let rt = require_runtime()?;
    let cfg = KvmLayoutConfig {
        target_peer_hex: layout.target_peer_hex,
        edge: KvmEdge::from_str_lossy(&layout.edge),
        dwell_ms: layout.dwell_ms.clamp(80, 500),
        corner_deadzone_px: layout.corner_deadzone_px.clamp(0, 96),
        toggle_hotkey: layout.toggle_hotkey,
    };
    rt.store
        .set_setting(SETTING_KVM_LAYOUT, &cfg.encode())
        .map_err(|e| e.to_string())?;
    crate::ffi_bridge_edge::push_native_edge_config(&cfg);
    rt.notify_changed();
    Ok(KvmLayoutDto {
        target_peer_hex: cfg.target_peer_hex,
        edge: cfg.edge.as_str().to_owned(),
        dwell_ms: cfg.dwell_ms,
        corner_deadzone_px: cfg.corner_deadzone_px,
        toggle_hotkey: cfg.toggle_hotkey,
    })
}

pub async fn set_kvm_focus_impl(target_peer_hex: Option<String>) -> Result<(), String> {
    let rt = require_runtime()?;
    let target = target_peer_hex
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .map(PeerId::from_hex)
        .transpose()
        .map_err(|e| e.to_string())?;
    switch_kvm_focus(rt, target).await
}
