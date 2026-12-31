//! Native OS shim registration hooks: C-ABI (macOS Swift) and JNI (Android Kotlin).
//!
//! Keeps Ed25519 private seeds strictly inside Native ↔ Rust memory (never Dart).

use std::ffi::{CStr, CString, c_char, c_void};
use std::sync::Arc;

use cc_platform::{
    HostShimRegistry, PermissionEntry, PermissionProbe, PermissionState, PermissionStatusSnapshot,
    PermissionTarget, PlatformError, PlatformResult, SecretStore, default_permission_snapshot,
};
use zeroize::Zeroizing;

#[cfg(target_os = "android")]
#[path = "ffi_bridge_android.rs"]
mod android_jni;
#[cfg(target_os = "android")]
#[path = "ffi_bridge_android_p2.rs"]
mod android_jni_p2;
#[cfg(target_os = "android")]
#[path = "ffi_bridge_android_p3.rs"]
mod android_jni_p3;

/// C-ABI callback loading a 32-byte identity seed into `out_seed`.
/// Return codes: `0` = found, `1` = not present, `< 0` = error.
pub type SecretLoadFn = extern "C" fn(ctx: *mut c_void, out_seed: *mut u8, out_len: usize) -> i32;
/// C-ABI callback saving a 32-byte identity seed. Return `0` on success.
pub type SecretSaveFn = extern "C" fn(ctx: *mut c_void, seed: *const u8, seed_len: usize) -> i32;
/// C-ABI callback deleting the identity seed. Return `0` on success.
pub type SecretDeleteFn = extern "C" fn(ctx: *mut c_void) -> i32;

/// C-ABI callback returning a heap-allocated NUL-terminated UTF-8 permission status string
/// formatted as `id=status;id=status` (freed via `free_fn`).
pub type PermSnapshotFn = extern "C" fn(ctx: *mut c_void) -> *mut c_char;
/// C-ABI callback freeing the string returned by [`PermSnapshotFn`].
pub type PermFreeFn = extern "C" fn(ptr: *mut c_char);
/// C-ABI callback opening OS Settings for a NUL-terminated `target_id`. Return `0` on success.
pub type PermOpenSettingsFn = extern "C" fn(ctx: *mut c_void, target_id: *const c_char) -> i32;

/// Notifies the Android Foreground Service (if attached) to refresh its status notification.
pub(crate) fn notify_host_status_changed() {
    #[cfg(target_os = "android")]
    android_jni::notify_status_changed();
}

struct CSecretStore {
    ctx: usize,
    load: SecretLoadFn,
    save: SecretSaveFn,
    delete: SecretDeleteFn,
}

impl SecretStore for CSecretStore {
    fn load_identity_seed(&self) -> PlatformResult<Option<Zeroizing<[u8; 32]>>> {
        let mut buf = Zeroizing::new([0u8; 32]);
        let rc = (self.load)(self.ctx as *mut c_void, buf.as_mut_ptr(), buf.len());
        match rc {
            0 => Ok(Some(buf)),
            1 => Ok(None),
            other => Err(PlatformError::Io(format!("keychain load failed ({other})"))),
        }
    }

    fn save_identity_seed(&self, seed: &[u8; 32]) -> PlatformResult<()> {
        let rc = (self.save)(self.ctx as *mut c_void, seed.as_ptr(), seed.len());
        if rc == 0 {
            Ok(())
        } else {
            Err(PlatformError::Io(format!("keychain save failed ({rc})")))
        }
    }

    fn delete_identity_seed(&self) -> PlatformResult<()> {
        let rc = (self.delete)(self.ctx as *mut c_void);
        if rc == 0 {
            Ok(())
        } else {
            Err(PlatformError::Io(format!("keychain delete failed ({rc})")))
        }
    }
}

struct CPermissionProbe {
    ctx: usize,
    snapshot: PermSnapshotFn,
    free_str: PermFreeFn,
    open_settings: PermOpenSettingsFn,
}

impl PermissionProbe for CPermissionProbe {
    fn snapshot(&self) -> PermissionStatusSnapshot {
        let mut snap = default_permission_snapshot(cc_platform::target_os_name());
        let ptr = (self.snapshot)(self.ctx as *mut c_void);
        if ptr.is_null() {
            return snap;
        }
        // SAFETY: native Swift shim returns a valid NUL-terminated UTF-8 string
        // released immediately via `self.free_str`.
        let parsed = unsafe { CStr::from_ptr(ptr) }
            .to_string_lossy()
            .into_owned();
        (self.free_str)(ptr);
        apply_compact_perm_map(&mut snap.entries, &parsed);
        snap
    }

    fn open_os_settings(&self, target: PermissionTarget) -> PlatformResult<()> {
        let c_id = CString::new(target.as_id())
            .map_err(|_| PlatformError::Io("invalid permission target id".to_owned()))?;
        let rc = (self.open_settings)(self.ctx as *mut c_void, c_id.as_ptr());
        if rc == 0 {
            Ok(())
        } else {
            Err(PlatformError::Io(format!("open OS settings failed ({rc})")))
        }
    }
}

pub(crate) fn apply_compact_perm_map(entries: &mut [PermissionEntry], encoded: &str) {
    for pair in encoded.split(';') {
        if let Some((id, state_str)) = pair.split_once('=') {
            let trimmed_id = id.trim();
            let trimmed_state = state_str.trim();
            if let Some(entry) = entries.iter_mut().find(|e| e.target.as_id() == trimmed_id) {
                entry.state = PermissionState::from_str_lossy(trimmed_state);
            }
        }
    }
}

/// Registers macOS Swift Keychain callbacks into [`HostShimRegistry`].
///
/// # Safety
/// The function pointers must remain valid for the lifetime of the process and
/// be safe to invoke concurrently from Rust background threads.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cc_platform_register_secret_store(
    load: Option<SecretLoadFn>,
    save: Option<SecretSaveFn>,
    delete: Option<SecretDeleteFn>,
    ctx: *mut c_void,
) -> i32 {
    let (Some(load), Some(save), Some(delete)) = (load, save, delete) else {
        return -1;
    };
    let store = Arc::new(CSecretStore {
        ctx: ctx as usize,
        load,
        save,
        delete,
    });
    i32::from(HostShimRegistry::global().set_secret_store(store).is_err())
}

/// Registers macOS Swift TCC readiness probe callbacks into [`HostShimRegistry`].
///
/// # Safety
/// The function pointers must remain valid for the lifetime of the process and
/// be safe to invoke concurrently from Rust background threads.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cc_platform_register_permission_probe(
    snapshot: Option<PermSnapshotFn>,
    free_str: Option<PermFreeFn>,
    open_settings: Option<PermOpenSettingsFn>,
    ctx: *mut c_void,
) -> i32 {
    let (Some(snapshot), Some(free_str), Some(open_settings)) = (snapshot, free_str, open_settings)
    else {
        return -1;
    };
    let probe = Arc::new(CPermissionProbe {
        ctx: ctx as usize,
        snapshot,
        free_str,
        open_settings,
    });
    i32::from(
        HostShimRegistry::global()
            .set_permission_probe(probe)
            .is_err(),
    )
}

/// Supplies host Application Support path and default display name prior to Dart startup.
///
/// # Safety
/// Non-null pointers must reference valid NUL-terminated UTF-8 strings.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cc_core_bootstrap_host(
    data_dir: *const c_char,
    display_name: *const c_char,
) -> i32 {
    if data_dir.is_null() {
        return -1;
    }
    // SAFETY: Caller guarantees valid NUL-terminated C strings.
    let dir = unsafe { CStr::from_ptr(data_dir) }
        .to_string_lossy()
        .into_owned();
    let name = if display_name.is_null() {
        "CrossConnect Mac".to_owned()
    } else {
        unsafe { CStr::from_ptr(display_name) }
            .to_string_lossy()
            .into_owned()
    };
    crate::runtime::set_host_bootstrap(dir, name);
    0
}

/// Shuts down the global `cc-core` runtime gracefully during host termination.
#[unsafe(no_mangle)]
pub extern "C" fn cc_core_shutdown() {
    crate::runtime::shutdown_global_runtime();
}
