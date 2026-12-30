//! Phase 2 C-ABI registration & hot-path entrypoints for Clipboard and KVM (macOS Swift).
//!
//! All payloads and HID input deltas bypass Dart completely.

use std::ffi::{CStr, c_char, c_void};
use std::sync::Arc;

use cc_platform::{
    CapturedInput, ClipboardBridge, ClipboardCallback, ClipboardItem, HostShimRegistry,
    InputInject, PlatformError, PlatformResult,
};
use cc_protocol::hid::{HidKeyEvent, MouseButtonEvent};

use crate::clipboard_service::broadcast_local_clipboard;
use crate::kvm_io::handle_local_captured_input;
use crate::runtime::global_runtime;

/// C-ABI callback writing a remote clipboard item (`mime` UTF-8, `data` bytes). Returns `0` on success.
pub type ClipWriteFn =
    extern "C" fn(ctx: *mut c_void, mime: *const c_char, data: *const u8, len: usize) -> i32;
/// C-ABI callback triggering a synchronous local clipboard read (pushes back via `cc_core_push_clipboard_item`).
pub type ClipReadNowFn = extern "C" fn(ctx: *mut c_void) -> i32;

/// C-ABI callbacks for direct Native <- Rust HID injection.
pub type InjectKeyFn =
    extern "C" fn(ctx: *mut c_void, page: u16, id: u16, pressed: bool, mask: u8) -> i32;
pub type InjectMouseDeltaFn =
    extern "C" fn(ctx: *mut c_void, dx: i16, dy: i16, sx: i16, sy: i16, buttons: u8) -> i32;
pub type InjectMouseAbsFn =
    extern "C" fn(ctx: *mut c_void, x_norm: u16, y_norm: u16, display_idx: u8, buttons: u8) -> i32;
pub type InjectMouseBtnFn = extern "C" fn(ctx: *mut c_void, button: u8, pressed: bool) -> i32;
pub type InjectReleaseAllFn = extern "C" fn(ctx: *mut c_void) -> i32;
/// C-ABI callback toggling native capture mode (returns `0` if tap active, `< 0` if TCC missing).
pub type CaptureModeFn = extern "C" fn(ctx: *mut c_void, active: bool) -> i32;

static CAPTURE_MODE_HOOK: std::sync::OnceLock<(CaptureModeFn, usize)> = std::sync::OnceLock::new();

pub(crate) fn has_capture_mode_hook() -> bool {
    CAPTURE_MODE_HOOK.get().is_some()
}

pub(crate) fn set_native_capture_active(active: bool) -> bool {
    let Some((cb, ctx)) = CAPTURE_MODE_HOOK.get() else {
        // When no native capture hook is attached (tests/Android), report cleanly.
        return !active;
    };
    cb(*ctx as *mut c_void, active) == 0
}

/// Registers macOS Swift `CcInputShim.setCapturingRemote` mode toggle.
///
/// # Safety
/// Function pointer must remain valid for the process lifetime and be thread-safe.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cc_platform_register_capture_mode(
    cb: Option<CaptureModeFn>,
    ctx: *mut c_void,
) -> i32 {
    let Some(cb) = cb else { return -1 };
    let _ = CAPTURE_MODE_HOOK.set((cb, ctx as usize));
    0
}

struct CClipboardBridge {
    ctx: usize,
    bg_text_supported: bool,
    read_now: ClipReadNowFn,
    write: ClipWriteFn,
}

impl ClipboardBridge for CClipboardBridge {
    fn supports_background_text_read(&self) -> bool {
        self.bg_text_supported
    }

    fn watch(&self, _on_item: ClipboardCallback) -> PlatformResult<()> {
        Ok(())
    }

    fn read_now(&self) -> PlatformResult<Option<ClipboardItem>> {
        let rc = (self.read_now)(self.ctx as *mut c_void);
        if rc >= 0 {
            Ok(None)
        } else {
            Err(PlatformError::Io(format!(
                "clipboard read_now failed ({rc})"
            )))
        }
    }

    fn write(&self, item: ClipboardItem) -> PlatformResult<()> {
        let c_mime = std::ffi::CString::new(item.mime_type)
            .map_err(|_| PlatformError::Io("invalid clipboard mime".to_owned()))?;
        let rc = (self.write)(
            self.ctx as *mut c_void,
            c_mime.as_ptr(),
            item.bytes.as_ptr(),
            item.bytes.len(),
        );
        if rc == 0 {
            Ok(())
        } else {
            Err(PlatformError::Io(format!("clipboard write failed ({rc})")))
        }
    }
}

struct CInputInject {
    ctx: usize,
    key: InjectKeyFn,
    mouse_delta: InjectMouseDeltaFn,
    mouse_abs: InjectMouseAbsFn,
    mouse_btn: InjectMouseBtnFn,
    release_all: InjectReleaseAllFn,
}

impl InputInject for CInputInject {
    fn inject_key(&self, ev: HidKeyEvent) -> PlatformResult<()> {
        let rc = (self.key)(
            self.ctx as *mut c_void,
            ev.usage_page,
            ev.usage_id,
            ev.pressed,
            ev.modifiers_mask,
        );
        map_rc(rc, "inject_key")
    }

    fn inject_mouse_delta(
        &self,
        dx: i16,
        dy: i16,
        sx: i16,
        sy: i16,
        buttons: u8,
    ) -> PlatformResult<()> {
        let rc = (self.mouse_delta)(self.ctx as *mut c_void, dx, dy, sx, sy, buttons);
        map_rc(rc, "inject_mouse_delta")
    }

    fn inject_mouse_abs(
        &self,
        x_norm: u16,
        y_norm: u16,
        display_idx: u8,
        buttons: u8,
    ) -> PlatformResult<()> {
        let rc = (self.mouse_abs)(
            self.ctx as *mut c_void,
            x_norm,
            y_norm,
            display_idx,
            buttons,
        );
        map_rc(rc, "inject_mouse_abs")
    }

    fn inject_mouse_button(&self, ev: MouseButtonEvent) -> PlatformResult<()> {
        let rc = (self.mouse_btn)(self.ctx as *mut c_void, ev.button, ev.pressed);
        map_rc(rc, "inject_mouse_button")
    }

    fn release_all(&self) -> PlatformResult<()> {
        let rc = (self.release_all)(self.ctx as *mut c_void);
        map_rc(rc, "release_all")
    }
}

fn map_rc(rc: i32, op: &'static str) -> PlatformResult<()> {
    if rc == 0 {
        Ok(())
    } else {
        Err(PlatformError::Io(format!("{op} failed ({rc})")))
    }
}

/// Registers macOS Swift `CcClipboard` callbacks.
///
/// # Safety
/// Function pointers must remain valid for the process lifetime and be thread-safe.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cc_platform_register_clipboard(
    bg_text_supported: bool,
    read_now: Option<ClipReadNowFn>,
    write: Option<ClipWriteFn>,
    ctx: *mut c_void,
) -> i32 {
    let (Some(read_now), Some(write)) = (read_now, write) else {
        return -1;
    };
    let bridge = Arc::new(CClipboardBridge {
        ctx: ctx as usize,
        bg_text_supported,
        read_now,
        write,
    });
    i32::from(
        HostShimRegistry::global()
            .set_clipboard_bridge(bridge)
            .is_err(),
    )
}

/// Registers macOS Swift `CGEvent` injection callbacks.
///
/// # Safety
/// Function pointers must remain valid for the process lifetime and be thread-safe.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cc_platform_register_input_inject(
    key: Option<InjectKeyFn>,
    mouse_delta: Option<InjectMouseDeltaFn>,
    mouse_abs: Option<InjectMouseAbsFn>,
    mouse_btn: Option<InjectMouseBtnFn>,
    release_all: Option<InjectReleaseAllFn>,
    ctx: *mut c_void,
) -> i32 {
    let (Some(key), Some(mouse_delta), Some(mouse_abs), Some(mouse_btn), Some(release_all)) =
        (key, mouse_delta, mouse_abs, mouse_btn, release_all)
    else {
        return -1;
    };
    let inj = Arc::new(CInputInject {
        ctx: ctx as usize,
        key,
        mouse_delta,
        mouse_abs,
        mouse_btn,
        release_all,
    });
    i32::from(HostShimRegistry::global().set_input_inject(inj).is_err())
}

/// Pushes a local clipboard item directly from Swift into Rust (never logged or sent to Dart).
///
/// # Safety
/// `mime_ptr` must be a valid NUL-terminated UTF-8 string; `data_ptr` valid for `len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cc_core_push_clipboard_item(
    mime_ptr: *const c_char,
    data_ptr: *const u8,
    len: usize,
    concealed: bool,
    is_screenshot: bool,
) -> i32 {
    let Some(rt) = global_runtime() else {
        return -1;
    };
    if mime_ptr.is_null() || len as u64 > cc_protocol::wire::MAX_CLIPBOARD_TOTAL_BYTES {
        return -2;
    }
    let mime_type = unsafe { CStr::from_ptr(mime_ptr) }
        .to_string_lossy()
        .into_owned();
    let bytes = if len == 0 || data_ptr.is_null() {
        Vec::new()
    } else {
        unsafe { std::slice::from_raw_parts(data_ptr, len) }.to_vec()
    };
    broadcast_local_clipboard(
        rt,
        ClipboardItem {
            mime_type,
            bytes,
            concealed,
            is_screenshot,
        },
    );
    0
}

/// Pushes a captured USB HID key event directly from Swift into Rust.
#[unsafe(no_mangle)]
pub extern "C" fn cc_core_push_input_key(
    usage_page: u16,
    usage_id: u16,
    pressed: bool,
    modifiers_mask: u8,
) {
    if let Some(rt) = global_runtime() {
        handle_local_captured_input(
            rt,
            CapturedInput::Key(HidKeyEvent {
                usage_page,
                usage_id,
                pressed,
                modifiers_mask,
            }),
        );
    }
}

/// Pushes a captured relative pointer delta directly from Swift into Rust.
#[unsafe(no_mangle)]
pub extern "C" fn cc_core_push_input_mouse_delta(
    dx: i16,
    dy: i16,
    scroll_x: i16,
    scroll_y: i16,
    buttons: u8,
) {
    if let Some(rt) = global_runtime() {
        handle_local_captured_input(
            rt,
            CapturedInput::MouseDelta {
                dx,
                dy,
                scroll_x,
                scroll_y,
                buttons,
            },
        );
    }
}

/// Pushes a captured mouse button transition directly from Swift into Rust.
#[unsafe(no_mangle)]
pub extern "C" fn cc_core_push_input_mouse_button(button: u8, pressed: bool) {
    if let Some(rt) = global_runtime() {
        handle_local_captured_input(
            rt,
            CapturedInput::MouseButton(MouseButtonEvent { button, pressed }),
        );
    }
}

/// Triggers local panic release immediately from native code.
#[unsafe(no_mangle)]
pub extern "C" fn cc_core_trigger_local_panic() {
    if let Some(rt) = global_runtime() {
        rt.kvm_router
            .trigger_local_panic("Panic hotkey pressed — control returned locally.");
        rt.notify_changed();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    extern "C" fn fake_read_pushed(_ctx: *mut c_void) -> i32 {
        1
    }
    extern "C" fn fake_read_empty(_ctx: *mut c_void) -> i32 {
        0
    }
    extern "C" fn fake_read_err(_ctx: *mut c_void) -> i32 {
        -2
    }
    extern "C" fn fake_write(
        _ctx: *mut c_void,
        _mime: *const c_char,
        _data: *const u8,
        _len: usize,
    ) -> i32 {
        0
    }

    #[test]
    fn c_clipboard_read_now_accepts_non_negative_return_codes() {
        let pushed = CClipboardBridge {
            ctx: 0,
            bg_text_supported: true,
            read_now: fake_read_pushed,
            write: fake_write,
        };
        let empty = CClipboardBridge {
            ctx: 0,
            bg_text_supported: true,
            read_now: fake_read_empty,
            write: fake_write,
        };
        let failed = CClipboardBridge {
            ctx: 0,
            bg_text_supported: true,
            read_now: fake_read_err,
            write: fake_write,
        };
        assert_eq!(pushed.read_now(), Ok(None));
        assert_eq!(empty.read_now(), Ok(None));
        assert!(failed.read_now().is_err());
    }
}
