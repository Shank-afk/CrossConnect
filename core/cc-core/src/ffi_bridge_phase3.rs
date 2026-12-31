//! Phase 3 C-ABI registration & hot-path entrypoints for Audio, Media Keys, and Gamepad (macOS).
//!
//! All PCM frames, media key events, and gamepad states bypass Dart completely.

use std::collections::HashMap;
use std::ffi::c_void;
use std::sync::{Arc, Mutex, OnceLock};

use cc_platform::{
    AudioLoopback, GamepadOutput, GamepadOutputStatus, GamepadStateFrame, HostShimRegistry,
    MediaKey, MediaKeySink, PcmCallback, PlatformError, PlatformResult, RumbleCallback,
};
use cc_protocol::identity::PeerId;

use crate::gamepad_ojd::OjdGamepadOutput;
use crate::gamepad_router::{KbmPreset, VirtualPadProfile};

pub type AudioTapStartFn = extern "C" fn(ctx: *mut c_void, mute_original: bool) -> i32;
pub type AudioTapStopFn = extern "C" fn(ctx: *mut c_void) -> i32;
pub type AudioLocalPassthroughFn =
    extern "C" fn(ctx: *mut c_void, enabled: bool, delay_ms: u32) -> i32;
pub type MediaKeyFn = extern "C" fn(ctx: *mut c_void, key_code: u8) -> i32;
pub type KbmPadStateFn = extern "C" fn(
    ctx: *mut c_void,
    pad_id: u8,
    buttons: u32,
    lx: i16,
    ly: i16,
    rx: i16,
    ry: i16,
    lt: u8,
    rt: u8,
) -> i32;
pub type KbmPresetFn = extern "C" fn(ctx: *mut c_void, preset_id: u8) -> i32;

static LOOPBACK_CB: OnceLock<Mutex<Option<PcmCallback>>> = OnceLock::new();
static OJD_OUTPUT: OnceLock<Arc<OjdGamepadOutput>> = OnceLock::new();
static KBM_PRESET_HOOK: OnceLock<(KbmPresetFn, usize)> = OnceLock::new();
static PAD_OWNERS: OnceLock<Mutex<HashMap<u8, PeerId>>> = OnceLock::new();

pub(crate) fn note_pad_owner(pad_id: u8, peer_id: PeerId) {
    if let Ok(mut g) = PAD_OWNERS.get_or_init(|| Mutex::new(HashMap::new())).lock() {
        g.insert(pad_id, peer_id);
    }
}

fn c_str_trimmed(ptr: *const std::ffi::c_char) -> Option<String> {
    if ptr.is_null() {
        return None;
    }
    unsafe { std::ffi::CStr::from_ptr(ptr) }
        .to_str()
        .ok()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

pub(crate) fn set_ojd_profile(profile: VirtualPadProfile) {
    if let Some(ojd) = OJD_OUTPUT.get() {
        ojd.set_profile(profile);
    }
}

/// Sets or clears OpenJoystickDriver token credentials in memory (never logged)
/// and probes `Challenge -> Hello -> Welcome` immediately (`0` ready, `1` missing, `2` denied).
///
/// # Safety
/// Non-null pointers must be valid NUL-terminated UTF-8 C strings for this call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cc_platform_set_ojd_token(
    name_ptr: *const std::ffi::c_char,
    token_ptr: *const std::ffi::c_char,
) -> i32 {
    let Some(ojd) = OJD_OUTPUT.get() else {
        return 1;
    };
    ojd.set_token_auth(c_str_trimmed(name_ptr), c_str_trimmed(token_ptr));
    match ojd.probe_with_current_auth() {
        GamepadOutputStatus::NativeReady => 0,
        GamepadOutputStatus::CompanionMissing => 1,
        GamepadOutputStatus::CompanionPermissionRequired | GamepadOutputStatus::KbmFallback => 2,
    }
}

pub(crate) fn set_native_kbm_preset(preset: KbmPreset) {
    let code = match preset {
        KbmPreset::WasdMouse => 0u8,
        KbmPreset::ArrowAction => 1u8,
    };
    if let Some((cb, ctx)) = KBM_PRESET_HOOK.get() {
        let _ = cb(*ctx as *mut c_void, code);
    }
}

struct CAudioLoopback {
    ctx: usize,
    start_fn: AudioTapStartFn,
    stop_fn: AudioTapStopFn,
    passthrough_fn: AudioLocalPassthroughFn,
}

impl AudioLoopback for CAudioLoopback {
    fn start(&self, mute_original: bool, on_pcm: PcmCallback) -> PlatformResult<()> {
        let slot = LOOPBACK_CB.get_or_init(|| Mutex::new(None));
        if let Ok(mut g) = slot.lock() {
            *g = Some(on_pcm);
        }
        let rc = (self.start_fn)(self.ctx as *mut c_void, mute_original);
        map_rc(rc, "audio_loopback_start")
    }

    fn set_local_passthrough(&self, enabled: bool, delay_ms: u32) -> PlatformResult<()> {
        let rc = (self.passthrough_fn)(self.ctx as *mut c_void, enabled, delay_ms);
        map_rc(rc, "audio_local_passthrough")
    }

    fn stop(&self) -> PlatformResult<()> {
        let rc = (self.stop_fn)(self.ctx as *mut c_void);
        if let Some(slot) = LOOPBACK_CB.get()
            && let Ok(mut g) = slot.lock()
        {
            *g = None;
        }
        map_rc(rc, "audio_loopback_stop")
    }
}

struct CMediaKeySink {
    ctx: usize,
    inject_fn: MediaKeyFn,
}

impl MediaKeySink for CMediaKeySink {
    fn inject_media_key(&self, key: MediaKey) -> PlatformResult<()> {
        let code = match key {
            MediaKey::PlayPause => 1u8,
            MediaKey::Next => 2u8,
            MediaKey::Prev => 3u8,
            MediaKey::Stop => 4u8,
            MediaKey::VolUp => 5u8,
            MediaKey::VolDown => 6u8,
        };
        let rc = (self.inject_fn)(self.ctx as *mut c_void, code);
        map_rc(rc, "inject_media_key")
    }
}

struct CKbmGamepadOutput {
    ctx: usize,
    state_fn: KbmPadStateFn,
}

impl GamepadOutput for CKbmGamepadOutput {
    fn supports_native_virtual_pad(&self) -> bool {
        false
    }

    fn status(&self) -> GamepadOutputStatus {
        GamepadOutputStatus::KbmFallback
    }

    fn update_state(&self, s: GamepadStateFrame) -> PlatformResult<()> {
        let rc = (self.state_fn)(
            self.ctx as *mut c_void,
            s.pad_id,
            s.buttons,
            s.axes[0],
            s.axes[1],
            s.axes[2],
            s.axes[3],
            s.triggers[0],
            s.triggers[1],
        );
        map_rc(rc, "kbm_gamepad_update")
    }

    fn release_all(&self, pad_id: u8) -> PlatformResult<()> {
        self.update_state(GamepadStateFrame {
            pad_id,
            seq: 0,
            buttons: 0,
            axes: [0; 4],
            triggers: [0; 2],
        })
    }

    fn set_rumble_callback(&self, _cb: RumbleCallback) -> PlatformResult<()> {
        Ok(())
    }
}

fn map_rc(rc: i32, op: &'static str) -> PlatformResult<()> {
    if rc == 0 {
        Ok(())
    } else {
        Err(PlatformError::Io(format!("{op} failed ({rc})")))
    }
}

/// Registers macOS `CcAudioTap` + `CcLocalAudioOut` callbacks.
///
/// # Safety
/// Function pointers must remain valid for the process lifetime and be thread-safe.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cc_platform_register_audio_loopback(
    start_fn: Option<AudioTapStartFn>,
    stop_fn: Option<AudioTapStopFn>,
    passthrough_fn: Option<AudioLocalPassthroughFn>,
    ctx: *mut c_void,
) -> i32 {
    let (Some(start_fn), Some(stop_fn), Some(passthrough_fn)) = (start_fn, stop_fn, passthrough_fn)
    else {
        return -1;
    };
    let shim = Arc::new(CAudioLoopback {
        ctx: ctx as usize,
        start_fn,
        stop_fn,
        passthrough_fn,
    });
    i32::from(HostShimRegistry::global().set_audio_loopback(shim).is_err())
}

/// Registers macOS `CcMediaControl` NX media-key sink.
///
/// # Safety
/// Function pointer must remain valid for the process lifetime and be thread-safe.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cc_platform_register_media_key_sink(
    inject_fn: Option<MediaKeyFn>,
    ctx: *mut c_void,
) -> i32 {
    let Some(inject_fn) = inject_fn else {
        return -1;
    };
    let sink = Arc::new(CMediaKeySink {
        ctx: ctx as usize,
        inject_fn,
    });
    i32::from(HostShimRegistry::global().set_media_key_sink(sink).is_err())
}

/// Registers macOS `CcGamepadKbm` wrapped inside [`OjdGamepadOutput`] so OJD automatically
/// takes priority whenever installed & granted, falling back cleanly to KB/M presets.
///
/// # Safety
/// Function pointers must remain valid for the process lifetime and be thread-safe.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cc_platform_register_gamepad_kbm(
    state_fn: Option<KbmPadStateFn>,
    preset_fn: Option<KbmPresetFn>,
    ctx: *mut c_void,
) -> i32 {
    let Some(state_fn) = state_fn else {
        return -1;
    };
    if let Some(preset_fn) = preset_fn {
        let _ = KBM_PRESET_HOOK.set((preset_fn, ctx as usize));
    }
    let fallback: Arc<dyn GamepadOutput> = Arc::new(CKbmGamepadOutput {
        ctx: ctx as usize,
        state_fn,
    });
    let ojd = Arc::new(OjdGamepadOutput::new(fallback));
    let _ = ojd.set_rumble_callback(Box::new(|pad_id, low_freq, high_freq, duration_ms| {
        if let Some(rt) = crate::runtime::global_runtime() {
            let owned = PAD_OWNERS
                .get()
                .and_then(|m| m.lock().ok())
                .and_then(|g| g.get(&pad_id).copied());
            let target = owned.or_else(|| {
                rt.gamepad_router
                    .snapshot()
                    .pads
                    .into_iter()
                    .find(|p| p.pad_id == pad_id)
                    .map(|p| p.peer_id)
            });
            let is_stop = low_freq == 0 && high_freq == 0;
            if let Some(pid) = target
                && (is_stop
                    || rt
                        .gamepad_router
                        .allow_rumble(pid, pad_id, u32::from(duration_ms))
                        .is_some())
                && let Some(conn) = rt.get_live_conn_public(pid)
            {
                let msg = cc_protocol::wire::proto::PeripheralControlMessage {
                    body: Some(
                        cc_protocol::wire::proto::peripheral_control_message::Body::GamepadRumble(
                            cc_protocol::wire::proto::GamepadRumble {
                                pad_id: u32::from(pad_id),
                                low_freq_0_65535: u32::from(low_freq),
                                high_freq_0_65535: u32::from(high_freq),
                                duration_ms: u32::from(duration_ms),
                            },
                        ),
                    ),
                };
                let handle = rt.tokio_handle.clone();
                handle.spawn(async move {
                    let _ = crate::peripheral_io::send_peripheral_msg(&conn, msg).await;
                });
            }
        }
    }));
    let _ = OJD_OUTPUT.set(ojd.clone());
    i32::from(HostShimRegistry::global().set_gamepad_output(ojd).is_err())
}

/// Pushes interleaved `48 kHz` stereo little-endian `i16` PCM directly from Swift into Rust.
///
/// # Safety
/// `ptr` must remain valid for `len` bytes for the duration of this call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cc_core_push_loopback_pcm(ptr: *const u8, len: usize) {
    if ptr.is_null() || len == 0 {
        return;
    }
    let bytes = unsafe { std::slice::from_raw_parts(ptr, len) };
    if let Some(slot) = LOOPBACK_CB.get()
        && let Ok(g) = slot.lock()
        && let Some(cb) = g.as_ref()
    {
        cb(bytes);
    }
}
