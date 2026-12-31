//! OS capability traits and platform shim boundary for CrossConnect.

pub mod host;
pub mod storage_fs;
mod storage_fs_io;
pub mod traits;
mod traits_meta;
mod traits_storage;

pub use host::{
    FallbackPermissionProbe, HostShimRegistry, InMemorySecretStore, default_permission_snapshot,
};
pub use storage_fs::{FsStorageProvider, MAX_RANGE_READ_BYTES, default_download_dir};
pub use traits::{
    AudioInput, AudioLoopback, AudioOutput, CapturedInput, ChunkReader, ChunkWriter,
    ClipboardBridge, ClipboardCallback, ClipboardItem, DisplayCapture, DisplaySink,
    DisplayStreamConfig, GamepadCallback, GamepadInput, GamepadOutput, GamepadOutputStatus,
    GamepadStateFrame, InputCallback, InputCapture, InputInject, LocalEntry, LocalRoot, MediaKey,
    MediaKeySink, NalCallback, NativeSurfaceHandle, OpusCallback, PcmCallback, PermissionEntry,
    PermissionProbe, PermissionState, PermissionStatusSnapshot, PermissionTarget, PlatformError,
    PlatformResult, RumbleCallback, SecretStore, StorageCopyRequest, StorageMutation,
    StorageProvider, StreamHandle,
};

/// Returns the compile-time target OS identifier (`macos`, `android`, etc.).
#[must_use]
pub const fn target_os_name() -> &'static str {
    std::env::consts::OS
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn target_os_is_non_empty() {
        assert!(!target_os_name().is_empty());
    }

    #[test]
    fn in_memory_secret_store_round_trips_and_deletes() {
        let store = InMemorySecretStore::new();
        assert!(store.load_identity_seed().ok().flatten().is_none());
        let seed = [0xABu8; 32];
        assert!(store.save_identity_seed(&seed).is_ok());
        let loaded = store.load_identity_seed().ok().flatten();
        assert_eq!(loaded.as_deref(), Some(&seed));
        assert!(store.delete_identity_seed().is_ok());
        assert!(store.load_identity_seed().ok().flatten().is_none());
    }

    #[test]
    fn fallback_probe_never_fakes_granted() {
        let probe = FallbackPermissionProbe;
        let snap = probe.snapshot();
        assert!(
            snap.entries
                .iter()
                .all(|e| e.state == PermissionState::NotDetermined)
        );
        assert!(matches!(
            probe.open_os_settings(PermissionTarget::Accessibility),
            Err(PlatformError::Unsupported(_))
        ));
    }
}
