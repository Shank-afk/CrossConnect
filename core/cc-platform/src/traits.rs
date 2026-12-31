//! OS capability trait contracts (11 ISP traits + `SecretStore` + `PermissionProbe`).

use cc_protocol::hid::{HidKeyEvent, MouseButtonEvent};

pub use crate::traits_meta::{
    PermissionEntry, PermissionProbe, PermissionState, PermissionStatusSnapshot, PermissionTarget,
    SecretStore,
};
pub use crate::traits_storage::{ChunkReader, ChunkWriter, StorageCopyRequest, StorageProvider};

/// Convenience alias for fallible platform shim operations.
pub type PlatformResult<T> = Result<T, PlatformError>;

/// Errors returned by platform capability implementations.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PlatformError {
    /// OS permission has not been granted yet.
    #[error("permission denied: {0}")]
    PermissionDenied(&'static str),

    /// Capability is unsupported on this OS or backend mode.
    #[error("unsupported capability: {0}")]
    Unsupported(&'static str),

    /// User dismissed or declined an interactive OS consent prompt.
    #[error("user cancelled OS prompt")]
    UserCancelled,

    /// Underlying hardware, service, or native bridge is unavailable.
    #[error("resource unavailable: {0}")]
    Unavailable(String),

    /// Generic I/O or OS API failure.
    #[error("io error: {0}")]
    Io(String),
}

/// Captured local input event emitted by [`InputCapture`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CapturedInput {
    /// Normalized USB HID keyboard transition.
    Key(HidKeyEvent),
    /// Normalized mouse button transition.
    MouseButton(MouseButtonEvent),
    /// Relative pointer motion and scroll deltas.
    MouseDelta {
        /// Horizontal delta.
        dx: i16,
        /// Vertical delta.
        dy: i16,
        /// Horizontal scroll delta.
        scroll_x: i16,
        /// Vertical scroll delta.
        scroll_y: i16,
        /// Button bitmask.
        buttons: u8,
    },
}

/// Configuration for starting a [`DisplayCapture`] stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DisplayStreamConfig {
    /// Stream identifier.
    pub stream_id: u32,
    /// `true` for extended virtual display, `false` for mirror.
    pub extend: bool,
    /// Requested pixel width.
    pub width: u32,
    /// Requested pixel height.
    pub height: u32,
    /// Requested frames per second.
    pub fps: u32,
    /// Target bitrate in kilobits per second.
    pub target_bitrate_kbps: u32,
}

/// Opaque handle identifying an active display capture stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct StreamHandle(pub u64);

/// Opaque native texture/surface handle passed directly from Swift/Kotlin to Rust.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct NativeSurfaceHandle(pub u64);

/// Decoded or polled gamepad state frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GamepadStateFrame {
    /// Gamepad slot identifier.
    pub pad_id: u8,
    /// Monotonic sequence number.
    pub seq: u16,
    /// Button bitmask.
    pub buttons: u32,
    /// Four signed 16-bit stick axes.
    pub axes: [i16; 4],
    /// Two unsigned 8-bit trigger values.
    pub triggers: [u8; 2],
}

/// Clipboard item exchanged at the native boundary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClipboardItem {
    /// MIME type (`text/plain;charset=utf-8`, `image/png`, `image/jpeg`).
    pub mime_type: String,
    /// Raw payload bytes (never logged or written to SQLite).
    pub bytes: Vec<u8>,
    /// True when OS marked the item concealed/transient (must never sync).
    pub concealed: bool,
    /// True when originating from a screenshot event.
    pub is_screenshot: bool,
}

/// Local storage root descriptor exposed by [`StorageProvider`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalRoot {
    /// Stable root identifier.
    pub root_id: String,
    /// User-friendly label.
    pub label: String,
    /// Canonical filesystem root path.
    pub abs_path: String,
}

/// Local directory entry descriptor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalEntry {
    /// Entry basename.
    pub name: String,
    /// Forward-slash path relative to root.
    pub relative_path: String,
    /// Whether entry is a directory.
    pub is_dir: bool,
    /// Size in bytes (0 for directories).
    pub size_bytes: u64,
    /// Last modification time in Unix milliseconds.
    pub modified_at_ms: i64,
}

/// Mutation requested via [`StorageProvider::mutate`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StorageMutation {
    /// Create directory relative to root.
    Mkdir {
        /// Target root.
        root: LocalRoot,
        /// Relative directory path.
        relative_path: String,
    },
    /// Rename/move within root.
    Move {
        /// Target root.
        root: LocalRoot,
        /// Source relative path.
        src_rel: String,
        /// Destination relative path.
        dst_rel: String,
    },
    /// Delete relative path within root.
    Delete {
        /// Target root.
        root: LocalRoot,
        /// Relative path.
        relative_path: String,
        /// Recursive delete flag for directories.
        recursive: bool,
    },
}

/// Callback receiving captured local input events.
pub type InputCallback = Box<dyn Fn(CapturedInput) + Send + Sync>;
/// Callback receiving encoded H.264 NAL slices (`nal`, `pts_us`, `is_idr`).
pub type NalCallback = Box<dyn Fn(&[u8], u64, bool) + Send + Sync>;
/// Callback receiving raw captured PCM audio frames (`pcm_bytes`).
pub type PcmCallback = Box<dyn Fn(&[u8]) + Send + Sync>;
/// Callback receiving encoded Opus microphone frames (`seq`, `pts_ms`, `opus_frame`).
pub type OpusCallback = Box<dyn Fn(u16, u32, &[u8]) + Send + Sync>;
/// Callback receiving polled gamepad frames.
pub type GamepadCallback = Box<dyn Fn(GamepadStateFrame) + Send + Sync>;
/// Callback receiving desktop rumble requests (`pad_id`, `low`, `high`, `duration_ms`).
pub type RumbleCallback = Box<dyn Fn(u8, u16, u16, u16) + Send + Sync>;
/// Callback receiving local clipboard changes.
pub type ClipboardCallback = Box<dyn Fn(ClipboardItem) + Send + Sync>;

/// 1. Captures local keyboard/mouse events and intercepts the local panic hotkey.
pub trait InputCapture: Send + Sync {
    /// Begins capturing input and emitting normalized events to `sink`.
    fn start(&self, sink: InputCallback) -> PlatformResult<()>;
    /// Stops input capture.
    fn stop(&self) -> PlatformResult<()>;
    /// Registers the local-only panic hotkey (`Ctrl+Alt+Shift+Esc`).
    fn register_local_panic_hotkey(
        &self,
        on_panic: Box<dyn Fn() + Send + Sync>,
    ) -> PlatformResult<()>;
}

/// 2. Injects normalized USB HID events and guarantees `release_all` on watchdog/panic.
pub trait InputInject: Send + Sync {
    /// Injects a normalized keyboard event.
    fn inject_key(&self, ev: HidKeyEvent) -> PlatformResult<()>;
    /// Injects relative pointer motion and scroll deltas.
    fn inject_mouse_delta(
        &self,
        dx: i16,
        dy: i16,
        sx: i16,
        sy: i16,
        buttons: u8,
    ) -> PlatformResult<()>;
    /// Injects normalized absolute pointer coordinates (`0..=65535`).
    fn inject_mouse_abs(
        &self,
        x_norm: u16,
        y_norm: u16,
        display_idx: u8,
        buttons: u8,
    ) -> PlatformResult<()>;
    /// Injects a mouse button transition.
    fn inject_mouse_button(&self, ev: MouseButtonEvent) -> PlatformResult<()>;
    /// Releases all currently held modifiers, keys, and buttons.
    fn release_all(&self) -> PlatformResult<()>;
}

/// 3. Captures local display content as H.264 NAL units.
pub trait DisplayCapture: Send + Sync {
    /// Returns `false` on platforms unable to create extended virtual displays (e.g. unrooted Android).
    fn can_source_extend(&self) -> bool;
    /// Starts a capture stream.
    fn start_stream(
        &self,
        cfg: DisplayStreamConfig,
        on_nal: NalCallback,
    ) -> PlatformResult<StreamHandle>;
    /// Requests an immediate IDR keyframe for `handle`.
    fn request_keyframe(&self, handle: StreamHandle) -> PlatformResult<()>;
    /// Stops capture for `handle`.
    fn stop_stream(&self, handle: StreamHandle) -> PlatformResult<()>;
}

/// 4. Decodes incoming H.264 NAL units directly into a native zero-copy texture surface.
pub trait DisplaySink: Send + Sync {
    /// Attaches a native `FlutterTexture` / `SurfaceProducer` handle.
    fn attach_texture_surface(
        &self,
        stream_id: u32,
        native_handle: NativeSurfaceHandle,
    ) -> PlatformResult<()>;
    /// Configures the hardware decoder with SPS/PPS and rotation metadata.
    fn configure_decoder(
        &self,
        stream_id: u32,
        sps: &[u8],
        pps: &[u8],
        rotation_deg: u16,
    ) -> PlatformResult<()>;
    /// Submits an H.264 NAL slice for decoding.
    fn push_nal(&self, stream_id: u32, nal: &[u8], pts_us: u64, is_idr: bool)
    -> PlatformResult<()>;
    /// Detaches the native surface when UI backgrounds or unmounts.
    fn detach_texture_surface(&self, stream_id: u32) -> PlatformResult<()>;
}

/// Media transport key injected on desktop sources from Android `MediaSession`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MediaKey {
    /// Toggle play/pause.
    PlayPause,
    /// Skip to next track.
    Next,
    /// Skip to previous track.
    Prev,
    /// Stop playback.
    Stop,
    /// Step system volume up.
    VolUp,
    /// Step system volume down.
    VolDown,
}

/// Backend readiness state for [`GamepadOutput`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GamepadOutputStatus {
    /// Native virtual gamepad via OpenJoystickDriver (macOS) or `/dev/uinput` (Linux).
    NativeReady,
    /// External companion app (OpenJoystickDriver) not installed; KB/M fallback active.
    CompanionMissing,
    /// Companion app installed but local socket endpoint disabled or ungranted.
    CompanionPermissionRequired,
    /// Zero-driver keyboard/mouse preset fallback active.
    KbmFallback,
}

/// 5. Captures system loopback audio as interleaved `48 kHz` stereo `i16` PCM frames.
pub trait AudioLoopback: Send + Sync {
    /// Starts loopback capture; when `mute_original` is `true`, silences the un-delayed OS path.
    fn start(&self, mute_original: bool, on_pcm: PcmCallback) -> PlatformResult<()>;
    /// Enables/disables delayed local speaker playback (for simultaneous Mac + remote sync).
    fn set_local_passthrough(&self, enabled: bool, delay_ms: u32) -> PlatformResult<()>;
    /// Stops loopback capture and local passthrough.
    fn stop(&self) -> PlatformResult<()>;
}

/// 6. Plays incoming decoded PCM audio frames (`AudioTrack` behind `CcAudioSink` on Android).
pub trait AudioOutput: Send + Sync {
    /// Starts playback at the requested sample rate and channel count.
    fn start(&self, sample_rate: u32, channels: u8) -> PlatformResult<()>;
    /// Writes decoded interleaved `i16` PCM scheduled for `play_at_local_us` (`0` = immediate).
    fn write_pcm_frame(
        &self,
        sample_rate: u32,
        channels: u8,
        pcm: &[i16],
        play_at_local_us: u64,
    ) -> PlatformResult<()>;
    /// Adjusts call-ducking volume percentage (`0..=100`).
    fn set_ducking(&self, percent: u8) -> PlatformResult<()>;
    /// Stops playback.
    fn stop(&self) -> PlatformResult<()>;
}

/// Injects OS media transport keys forwarded from Android TWS `MediaSession`.
pub trait MediaKeySink: Send + Sync {
    /// Emits a single media control key event.
    fn inject_media_key(&self, key: MediaKey) -> PlatformResult<()>;
}

/// 7. Captures opt-in microphone audio (Phase 5 TWS Mic Call Mode).
pub trait AudioInput: Send + Sync {
    /// Starts microphone capture.
    fn start_mic(&self, on_opus: OpusCallback) -> PlatformResult<()>;
    /// Stops microphone capture.
    fn stop_mic(&self) -> PlatformResult<()>;
}

/// 8. Reads connected Android gamepads and applies haptic rumble feedback.
pub trait GamepadInput: Send + Sync {
    /// Starts polling gamepads.
    fn start(&self, on_state: GamepadCallback) -> PlatformResult<()>;
    /// Triggers rumble motors for `duration_ms`.
    fn set_rumble(&self, pad_id: u8, low: u16, high: u16, duration_ms: u16) -> PlatformResult<()>;
    /// Stops polling.
    fn stop(&self) -> PlatformResult<()>;
}

/// 9. Injects virtual gamepad state on desktop targets (OJD `AF_UNIX` or KB/M fallback).
pub trait GamepadOutput: Send + Sync {
    /// Returns `true` when backed by a native virtual gamepad driver.
    fn supports_native_virtual_pad(&self) -> bool;
    /// Returns current readiness state (used by UI setup prompts).
    fn status(&self) -> GamepadOutputStatus;
    /// Returns canonical mode label (`ojd_ready`, `ojd_missing`, `ojd_permission_required`, `kbm_fallback`).
    fn mode_label(&self) -> &'static str {
        match self.status() {
            GamepadOutputStatus::NativeReady => "ojd_ready",
            GamepadOutputStatus::CompanionMissing => "ojd_missing",
            GamepadOutputStatus::CompanionPermissionRequired => "ojd_permission_required",
            GamepadOutputStatus::KbmFallback => "kbm_fallback",
        }
    }
    /// Updates virtual controller state.
    fn update_state(&self, state: GamepadStateFrame) -> PlatformResult<()>;
    /// Releases all held virtual buttons/keys/triggers for `pad_id` (disconnect safety).
    fn release_all(&self, _pad_id: u8) -> PlatformResult<()> {
        Ok(())
    }
    /// Registers a callback for game-generated rumble events.
    fn set_rumble_callback(&self, cb: RumbleCallback) -> PlatformResult<()>;
}

/// 10. Reads/writes OS clipboard while honoring concealed/transient markers.
pub trait ClipboardBridge: Send + Sync {
    /// Returns `false` on Android App-only mode; `true` on desktops and Shizuku Pro Mode.
    fn supports_background_text_read(&self) -> bool;
    /// Watches clipboard changes and emits non-concealed items to `on_item`.
    fn watch(&self, on_item: ClipboardCallback) -> PlatformResult<()>;
    /// Reads the current clipboard synchronously (focus / Quick Settings tile).
    fn read_now(&self) -> PlatformResult<Option<ClipboardItem>>;
    /// Writes a remote item to the OS clipboard.
    fn write(&self, item: ClipboardItem) -> PlatformResult<()>;
}
