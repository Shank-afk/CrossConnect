//! C-ABI hooks for macOS 2D KVM edge-crossing configuration & trigger.

use std::ffi::c_void;
use std::sync::OnceLock;

use cc_protocol::identity::PeerId;

use crate::kvm_router::{KvmEdge, KvmLayoutConfig, SETTING_KVM_LAYOUT};
use crate::runtime::global_runtime;

/// Callback updating saved edge-crossing parameters (`edge`: 1=L, 2=R, 3=T, 4=B).
pub type EdgeConfigFn =
    extern "C" fn(ctx: *mut c_void, edge: u8, dwell_ms: u16, deadzone_px: u16, enabled: bool);

static EDGE_CONFIG_HOOK: OnceLock<(EdgeConfigFn, usize)> = OnceLock::new();

pub(crate) fn push_native_edge_config(cfg: &KvmLayoutConfig) {
    let Some((cb, ctx)) = EDGE_CONFIG_HOOK.get() else {
        return;
    };
    let edge = match cfg.edge {
        KvmEdge::Left => 1,
        KvmEdge::Right => 2,
        KvmEdge::Top => 3,
        KvmEdge::Bottom => 4,
    };
    cb(
        *ctx as *mut c_void,
        edge,
        u16::try_from(cfg.dwell_ms).unwrap_or(180),
        u16::try_from(cfg.corner_deadzone_px).unwrap_or(24),
        !cfg.target_peer_hex.trim().is_empty(),
    );
}

/// Registers macOS Swift edge-crossing configuration receiver.
///
/// # Safety
/// Function pointer must remain valid for the process lifetime and be thread-safe.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cc_platform_register_edge_config(
    cb: Option<EdgeConfigFn>,
    ctx: *mut c_void,
) -> i32 {
    let Some(cb) = cb else { return -1 };
    let _ = EDGE_CONFIG_HOOK.set((cb, ctx as usize));
    if let Some(rt) = global_runtime()
        && let Ok(Some(raw)) = rt.store.get_setting(SETTING_KVM_LAYOUT)
    {
        push_native_edge_config(&KvmLayoutConfig::decode(&raw));
    }
    0
}

/// Switches KVM focus to the saved target peer when native edge-dwell triggers.
#[unsafe(no_mangle)]
pub extern "C" fn cc_core_edge_switch_to_target() {
    let Some(rt) = global_runtime() else { return };
    if rt.kvm_router.controlling_peer().is_some() {
        return;
    }
    let Ok(Some(raw)) = rt.store.get_setting(SETTING_KVM_LAYOUT) else {
        return;
    };
    let cfg = KvmLayoutConfig::decode(&raw);
    let Ok(target) = PeerId::from_hex(&cfg.target_peer_hex) else {
        return;
    };
    if rt.get_live_conn_public(target).is_none() {
        return;
    }
    let rt_c = rt.clone();
    rt.tokio_handle.spawn(async move {
        let _ = crate::kvm_io::switch_kvm_focus(rt_c, Some(target)).await;
    });
}
