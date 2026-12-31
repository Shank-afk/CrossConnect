//! Thread-safe registry for native OS shim implementations (`SecretStore`, `PermissionProbe`).

use std::sync::{Arc, OnceLock, RwLock};

use zeroize::Zeroizing;

use crate::traits::{
    AudioLoopback, AudioOutput, ClipboardBridge, GamepadInput, GamepadOutput, InputCapture,
    InputInject, MediaKeySink, PermissionEntry, PermissionProbe, PermissionState,
    PermissionStatusSnapshot, PermissionTarget, PlatformError, PlatformResult, SecretStore,
};

/// Process-wide registry populated by macOS Swift (`CcKeychain`/`CcPermissions`) or
/// Android Kotlin (`CcKeystore`/`CcPermissions`) before the Rust runtime initializes.
#[derive(Default)]
pub struct HostShimRegistry {
    secret_store: RwLock<Option<Arc<dyn SecretStore>>>,
    permission_probe: RwLock<Option<Arc<dyn PermissionProbe>>>,
    clipboard_bridge: RwLock<Option<Arc<dyn ClipboardBridge>>>,
    input_capture: RwLock<Option<Arc<dyn InputCapture>>>,
    input_inject: RwLock<Option<Arc<dyn InputInject>>>,
    audio_loopback: RwLock<Option<Arc<dyn AudioLoopback>>>,
    audio_output: RwLock<Option<Arc<dyn AudioOutput>>>,
    media_key_sink: RwLock<Option<Arc<dyn MediaKeySink>>>,
    gamepad_input: RwLock<Option<Arc<dyn GamepadInput>>>,
    gamepad_output: RwLock<Option<Arc<dyn GamepadOutput>>>,
}

static GLOBAL_SHIMS: OnceLock<HostShimRegistry> = OnceLock::new();

impl HostShimRegistry {
    /// Returns the process-wide [`HostShimRegistry`].
    #[must_use]
    pub fn global() -> &'static Self {
        GLOBAL_SHIMS.get_or_init(Self::default)
    }

    /// Registers the native OS [`SecretStore`] backend.
    pub fn set_secret_store(&self, store: Arc<dyn SecretStore>) -> PlatformResult<()> {
        let mut guard = self
            .secret_store
            .write()
            .map_err(|_| PlatformError::Unavailable("secret store lock poisoned".to_owned()))?;
        *guard = Some(store);
        Ok(())
    }

    /// Returns the registered native [`SecretStore`], if any.
    #[must_use]
    pub fn secret_store(&self) -> Option<Arc<dyn SecretStore>> {
        self.secret_store.read().ok().and_then(|g| g.clone())
    }

    /// Registers the native OS [`PermissionProbe`] backend.
    pub fn set_permission_probe(&self, probe: Arc<dyn PermissionProbe>) -> PlatformResult<()> {
        let mut guard = self
            .permission_probe
            .write()
            .map_err(|_| PlatformError::Unavailable("permission probe lock poisoned".to_owned()))?;
        *guard = Some(probe);
        Ok(())
    }

    /// Returns the registered [`PermissionProbe`], or an honest fallback probe reporting
    /// `not_determined` states (never faking `granted`).
    #[must_use]
    pub fn permission_probe(&self) -> Arc<dyn PermissionProbe> {
        self.permission_probe
            .read()
            .ok()
            .and_then(|g| g.clone())
            .unwrap_or_else(|| Arc::new(FallbackPermissionProbe))
    }

    /// Registers the native OS [`ClipboardBridge`] backend.
    pub fn set_clipboard_bridge(&self, bridge: Arc<dyn ClipboardBridge>) -> PlatformResult<()> {
        let mut guard = self
            .clipboard_bridge
            .write()
            .map_err(|_| PlatformError::Unavailable("clipboard lock poisoned".to_owned()))?;
        *guard = Some(bridge);
        Ok(())
    }

    /// Returns the registered native [`ClipboardBridge`], if any.
    #[must_use]
    pub fn clipboard_bridge(&self) -> Option<Arc<dyn ClipboardBridge>> {
        self.clipboard_bridge.read().ok().and_then(|g| g.clone())
    }

    /// Registers the native OS [`InputCapture`] backend.
    pub fn set_input_capture(&self, cap: Arc<dyn InputCapture>) -> PlatformResult<()> {
        let mut guard = self
            .input_capture
            .write()
            .map_err(|_| PlatformError::Unavailable("input capture lock poisoned".to_owned()))?;
        *guard = Some(cap);
        Ok(())
    }

    /// Returns the registered native [`InputCapture`], if any.
    #[must_use]
    pub fn input_capture(&self) -> Option<Arc<dyn InputCapture>> {
        self.input_capture.read().ok().and_then(|g| g.clone())
    }

    /// Registers the native OS [`InputInject`] backend.
    pub fn set_input_inject(&self, inj: Arc<dyn InputInject>) -> PlatformResult<()> {
        let mut guard = self
            .input_inject
            .write()
            .map_err(|_| PlatformError::Unavailable("input inject lock poisoned".to_owned()))?;
        *guard = Some(inj);
        Ok(())
    }

    /// Clears the registered native [`InputInject`] backend (e.g. Android Accessibility disabled).
    pub fn clear_input_inject(&self) {
        if let Ok(mut guard) = self.input_inject.write() {
            *guard = None;
        }
    }

    /// Returns the registered native [`InputInject`], if any.
    #[must_use]
    pub fn input_inject(&self) -> Option<Arc<dyn InputInject>> {
        self.input_inject.read().ok().and_then(|g| g.clone())
    }

    /// Registers the native OS [`AudioLoopback`] backend.
    pub fn set_audio_loopback(&self, cap: Arc<dyn AudioLoopback>) -> PlatformResult<()> {
        *self
            .audio_loopback
            .write()
            .map_err(|_| PlatformError::Unavailable("audio loopback lock poisoned".to_owned()))? =
            Some(cap);
        Ok(())
    }
    /// Returns the registered [`AudioLoopback`], if any.
    #[must_use]
    pub fn audio_loopback(&self) -> Option<Arc<dyn AudioLoopback>> {
        self.audio_loopback.read().ok().and_then(|g| g.clone())
    }

    /// Registers the native OS [`AudioOutput`] backend.
    pub fn set_audio_output(&self, out: Arc<dyn AudioOutput>) -> PlatformResult<()> {
        *self
            .audio_output
            .write()
            .map_err(|_| PlatformError::Unavailable("audio output lock poisoned".to_owned()))? =
            Some(out);
        Ok(())
    }
    /// Clears the registered native [`AudioOutput`] backend (avoids leaking Android Service refs).
    pub fn clear_audio_output(&self) {
        if let Ok(mut guard) = self.audio_output.write() {
            *guard = None;
        }
    }
    /// Returns the registered [`AudioOutput`], if any.
    #[must_use]
    pub fn audio_output(&self) -> Option<Arc<dyn AudioOutput>> {
        self.audio_output.read().ok().and_then(|g| g.clone())
    }

    /// Registers the native OS [`MediaKeySink`] backend.
    pub fn set_media_key_sink(&self, sink: Arc<dyn MediaKeySink>) -> PlatformResult<()> {
        *self
            .media_key_sink
            .write()
            .map_err(|_| PlatformError::Unavailable("media key lock poisoned".to_owned()))? =
            Some(sink);
        Ok(())
    }
    /// Returns the registered [`MediaKeySink`], if any.
    #[must_use]
    pub fn media_key_sink(&self) -> Option<Arc<dyn MediaKeySink>> {
        self.media_key_sink.read().ok().and_then(|g| g.clone())
    }

    /// Registers the native OS [`GamepadInput`] backend.
    pub fn set_gamepad_input(&self, input: Arc<dyn GamepadInput>) -> PlatformResult<()> {
        *self
            .gamepad_input
            .write()
            .map_err(|_| PlatformError::Unavailable("gamepad input lock poisoned".to_owned()))? =
            Some(input);
        Ok(())
    }
    /// Clears the registered native [`GamepadInput`] backend on host teardown.
    pub fn clear_gamepad_input(&self) {
        if let Ok(mut guard) = self.gamepad_input.write() {
            *guard = None;
        }
    }
    /// Returns the registered [`GamepadInput`], if any.
    #[must_use]
    pub fn gamepad_input(&self) -> Option<Arc<dyn GamepadInput>> {
        self.gamepad_input.read().ok().and_then(|g| g.clone())
    }

    /// Registers the native OS [`GamepadOutput`] backend.
    pub fn set_gamepad_output(&self, output: Arc<dyn GamepadOutput>) -> PlatformResult<()> {
        *self
            .gamepad_output
            .write()
            .map_err(|_| PlatformError::Unavailable("gamepad output lock poisoned".to_owned()))? =
            Some(output);
        Ok(())
    }
    /// Returns the registered [`GamepadOutput`], if any.
    #[must_use]
    pub fn gamepad_output(&self) -> Option<Arc<dyn GamepadOutput>> {
        self.gamepad_output.read().ok().and_then(|g| g.clone())
    }
}

/// Ephemeral in-memory [`SecretStore`] used only for tests or headless hosts lacking
/// a registered Keychain/Keystore bridge. Never persists keys to plaintext disk.
#[derive(Default)]
pub struct InMemorySecretStore {
    seed: RwLock<Option<Zeroizing<[u8; 32]>>>,
}

impl InMemorySecretStore {
    /// Creates an empty in-memory seed store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

impl SecretStore for InMemorySecretStore {
    fn load_identity_seed(&self) -> PlatformResult<Option<Zeroizing<[u8; 32]>>> {
        let guard = self
            .seed
            .read()
            .map_err(|_| PlatformError::Unavailable("in-memory secret lock poisoned".to_owned()))?;
        Ok(guard.as_ref().map(|s| Zeroizing::new(**s)))
    }

    fn save_identity_seed(&self, seed: &[u8; 32]) -> PlatformResult<()> {
        let mut guard = self
            .seed
            .write()
            .map_err(|_| PlatformError::Unavailable("in-memory secret lock poisoned".to_owned()))?;
        *guard = Some(Zeroizing::new(*seed));
        Ok(())
    }

    fn delete_identity_seed(&self) -> PlatformResult<()> {
        let mut guard = self
            .seed
            .write()
            .map_err(|_| PlatformError::Unavailable("in-memory secret lock poisoned".to_owned()))?;
        *guard = None;
        Ok(())
    }
}

/// Honest default probe used when no native Swift/Kotlin probe is attached.
#[derive(Debug, Default)]
pub struct FallbackPermissionProbe;

impl PermissionProbe for FallbackPermissionProbe {
    fn snapshot(&self) -> PermissionStatusSnapshot {
        default_permission_snapshot(crate::target_os_name())
    }

    fn open_os_settings(&self, _target: PermissionTarget) -> PlatformResult<()> {
        Err(PlatformError::Unsupported(
            "native settings launcher not attached",
        ))
    }
}

/// Builds the honest baseline readiness snapshot for `os_name` when native probes are absent.
#[must_use]
pub fn default_permission_snapshot(os_name: &str) -> PermissionStatusSnapshot {
    match os_name {
        "macos" => PermissionStatusSnapshot {
            platform: "macos".to_owned(),
            distribution_channel: "Direct notarized DMG (ADR-014)".to_owned(),
            entries: vec![
                PermissionEntry {
                    target: PermissionTarget::LocalNetwork,
                    label: "Local Network".to_owned(),
                    state: PermissionState::NotDetermined,
                    required_phase: 1,
                    explanation: "Needed on macOS 15+ to discover nearby devices over mDNS and connect over LAN UDP.".to_owned(),
                },
                PermissionEntry {
                    target: PermissionTarget::Camera,
                    label: "Camera (QR Scan)".to_owned(),
                    state: PermissionState::NotDetermined,
                    required_phase: 1,
                    explanation: "Requested only when you tap Scan QR with Camera. URI paste and 6-digit PIN work without camera access.".to_owned(),
                },
                PermissionEntry {
                    target: PermissionTarget::Accessibility,
                    label: "Accessibility".to_owned(),
                    state: PermissionState::NotDetermined,
                    required_phase: 2,
                    explanation: "Optional in Phase 1. Enables keyboard and mouse injection for KVM in Phase 2.".to_owned(),
                },
                PermissionEntry {
                    target: PermissionTarget::InputMonitoring,
                    label: "Input Monitoring".to_owned(),
                    state: PermissionState::NotDetermined,
                    required_phase: 2,
                    explanation: "Optional in Phase 1. Reads global edge-crossing and local panic hotkey (Ctrl+Alt+Shift+Esc) in Phase 2.".to_owned(),
                },
                PermissionEntry {
                    target: PermissionTarget::ScreenRecording,
                    label: "Screen Recording".to_owned(),
                    state: PermissionState::NotDetermined,
                    required_phase: 3,
                    explanation: "Optional in Phase 1. Enables system audio loopback (Phase 3) and Mirror/Extend (Phase 4).".to_owned(),
                },
            ],
            notes: vec![
                "macOS Sequoia 15+ shows a recurring (~monthly) Screen Recording confirmation and menu-bar orange indicator only while capture is active.".to_owned(),
                "Unsigned dev builds may ask for login Keychain access after rebuilds.".to_owned(),
            ],
        },
        "android" => PermissionStatusSnapshot {
            platform: "android".to_owned(),
            distribution_channel: "Sideload / GitHub APK / F-Droid-style (ADR-014)".to_owned(),
            entries: vec![
                PermissionEntry {
                    target: PermissionTarget::Notifications,
                    label: "Notifications".to_owned(),
                    state: PermissionState::NotDetermined,
                    required_phase: 1,
                    explanation: "Displays the persistent connectedDevice Foreground Service status notification on Android 13+.".to_owned(),
                },
                PermissionEntry {
                    target: PermissionTarget::Camera,
                    label: "Camera (QR Scan)".to_owned(),
                    state: PermissionState::NotDetermined,
                    required_phase: 1,
                    explanation: "Requested only when you tap Scan QR with Camera. URI paste and 6-digit PIN work without camera access.".to_owned(),
                },
                PermissionEntry {
                    target: PermissionTarget::BatteryOptimization,
                    label: "Unrestricted Battery".to_owned(),
                    state: PermissionState::NotDetermined,
                    required_phase: 1,
                    explanation: "Keeps the Foreground Service and QUIC connection alive when the screen turns off.".to_owned(),
                },
                PermissionEntry {
                    target: PermissionTarget::MediaImages,
                    label: "Photos & Screenshots".to_owned(),
                    state: PermissionState::NotDetermined,
                    required_phase: 2,
                    explanation: "Optional in Phase 1. Choose Allow All in Phase 2 for automatic background screenshot sync.".to_owned(),
                },
                PermissionEntry {
                    target: PermissionTarget::AllFilesStorage,
                    label: "All Files Access".to_owned(),
                    state: PermissionState::NotDetermined,
                    required_phase: 2,
                    explanation: "Enables full /sdcard browsing in the Phase 2 Unified File Manager (ADR-014 sideload/APK channel; Android/data & Android/obb stay blocked).".to_owned(),
                },
                PermissionEntry {
                    target: PermissionTarget::AndroidAccessibility,
                    label: "Accessibility Control".to_owned(),
                    state: PermissionState::NotDetermined,
                    required_phase: 2,
                    explanation: "Optional in Phase 1. Enables App-only KVM gestures in Phase 2 (Shizuku Pro Mode planned Phase 5).".to_owned(),
                },
            ],
            notes: vec![
                "Android 10+ blocks background text clipboard reads in App-only mode; Shizuku Pro Mode lands in Phase 5.".to_owned(),
                "Android 14+ asks to confirm screen sharing once per MediaProjection session (Phase 4).".to_owned(),
                "Cloud Auto Backup is disabled (allowBackup=false) so keys and history stay strictly local.".to_owned(),
            ],
        },
        other => PermissionStatusSnapshot {
            platform: other.to_owned(),
            distribution_channel: "Local desktop build".to_owned(),
            entries: Vec::new(),
            notes: vec!["Platform permission probes will be implemented in Phase 5.".to_owned()],
        },
    }
}
