//! OS secret storage and non-prompting permission readiness contracts.

use zeroize::Zeroizing;

use crate::traits::PlatformResult;

/// OS-protected storage for the 32-byte Ed25519 identity private seed.
pub trait SecretStore: Send + Sync {
    /// Loads the wrapped identity seed if present, returning zeroized memory.
    fn load_identity_seed(&self) -> PlatformResult<Option<Zeroizing<[u8; 32]>>>;
    /// Persists the 32-byte identity seed in Keychain/Keystore.
    fn save_identity_seed(&self, seed: &[u8; 32]) -> PlatformResult<()>;
    /// Deletes the stored identity seed.
    fn delete_identity_seed(&self) -> PlatformResult<()>;
}

/// Permission readiness identifiers shared across Rust, Swift, Kotlin, and Flutter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PermissionTarget {
    /// macOS 15+ Local Network privacy.
    LocalNetwork,
    /// macOS Accessibility (`CGEvent` injection).
    Accessibility,
    /// macOS Input Monitoring (`CGEventTap` capture).
    InputMonitoring,
    /// macOS Screen Recording (`ScreenCaptureKit`).
    ScreenRecording,
    /// Android 13+ Foreground Service notifications (`POST_NOTIFICATIONS`).
    Notifications,
    /// Camera (QR scanning on macOS/Android, requested only on demand).
    Camera,
    /// Android battery optimization exemption for screen-off survival.
    BatteryOptimization,
    /// Android `READ_MEDIA_IMAGES` (Phase 2 screenshot sync).
    MediaImages,
    /// Android `AccessibilityService` (Phase 2 KVM input).
    AndroidAccessibility,
    /// Android `MANAGE_EXTERNAL_STORAGE` (Phase 2 full `/sdcard` browsing, `ADR-014`).
    AllFilesStorage,
}

impl PermissionTarget {
    /// Stable wire/UI string identifier for this permission target.
    #[must_use]
    pub const fn as_id(self) -> &'static str {
        match self {
            Self::LocalNetwork => "local_network",
            Self::Accessibility => "accessibility",
            Self::InputMonitoring => "input_monitoring",
            Self::ScreenRecording => "screen_recording",
            Self::Notifications => "notifications",
            Self::Camera => "camera",
            Self::BatteryOptimization => "battery_optimization",
            Self::MediaImages => "media_images",
            Self::AndroidAccessibility => "android_accessibility",
            Self::AllFilesStorage => "all_files_storage",
        }
    }

    /// Parses a stable UI identifier back into a [`PermissionTarget`].
    #[must_use]
    pub fn from_id(raw: &str) -> Option<Self> {
        match raw {
            "local_network" => Some(Self::LocalNetwork),
            "accessibility" => Some(Self::Accessibility),
            "input_monitoring" => Some(Self::InputMonitoring),
            "screen_recording" => Some(Self::ScreenRecording),
            "notifications" => Some(Self::Notifications),
            "camera" => Some(Self::Camera),
            "battery_optimization" => Some(Self::BatteryOptimization),
            "media_images" => Some(Self::MediaImages),
            "android_accessibility" => Some(Self::AndroidAccessibility),
            "all_files_storage" => Some(Self::AllFilesStorage),
            _ => None,
        }
    }
}

/// Non-color semantic state of a single OS permission.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PermissionState {
    /// Permission is granted and ready.
    Granted,
    /// Permission is denied or disabled by user/OS.
    Denied,
    /// OS has not prompted yet or exposes no non-prompting probe.
    NotDetermined,
    /// Partial access granted (e.g. Android `READ_MEDIA_VISUAL_USER_SELECTED`).
    Partial,
    /// Not applicable on this OS version.
    NotRequired,
}

impl PermissionState {
    /// Stable wire/UI string identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Granted => "granted",
            Self::Denied => "denied",
            Self::NotDetermined => "not_determined",
            Self::Partial => "partial",
            Self::NotRequired => "not_required",
        }
    }

    /// Parses a native probe status string cleanly.
    #[must_use]
    pub fn from_str_lossy(raw: &str) -> Self {
        match raw {
            "granted" => Self::Granted,
            "denied" => Self::Denied,
            "partial" => Self::Partial,
            "not_required" => Self::NotRequired,
            _ => Self::NotDetermined,
        }
    }
}

/// Single permission entry reported by [`PermissionProbe`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PermissionEntry {
    /// Target identifier.
    pub target: PermissionTarget,
    /// Short user-facing title.
    pub label: String,
    /// Current readiness state.
    pub state: PermissionState,
    /// Phase in which this permission becomes mandatory (`1`–`5`).
    pub required_phase: u8,
    /// Actionable privacy-preserving explanation.
    pub explanation: String,
}

/// Complete permission readiness snapshot for the current host OS.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PermissionStatusSnapshot {
    /// Host OS name (`"macos"`, `"android"`, etc.).
    pub platform: String,
    /// Primary distribution channel (`ADR-014`).
    pub distribution_channel: String,
    /// Individual permission readiness entries.
    pub entries: Vec<PermissionEntry>,
    /// Platform-specific caveat notes displayed in the wizard.
    pub notes: Vec<String>,
}

/// Read-only permission probe and System Settings deep-link opener.
///
/// Implementations must NEVER trigger surprise OS permission prompts on launch.
pub trait PermissionProbe: Send + Sync {
    /// Returns the current permission readiness snapshot without prompting.
    fn snapshot(&self) -> PermissionStatusSnapshot;
    /// Opens the OS Settings pane for `target`.
    fn open_os_settings(&self, target: PermissionTarget) -> PlatformResult<()>;
}
