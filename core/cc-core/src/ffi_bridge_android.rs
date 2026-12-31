//! Android JNI bindings for `CcKeystore`, `CcPermissions`, and `CrossConnectService`.
//!
//! `CcKeystore.loadIdentitySeed(): ByteArray?` return contract:
//! - Empty `ByteArray(0)` -> `Ok(None)` (first launch, no stored seed yet).
//! - 32-byte `ByteArray`  -> `Ok(Some(Zeroizing<[u8; 32]>))` (JVM buffer zeroed).
//! - `null` / exception / unexpected length -> `Err(PlatformError::Io(...))`.
//!
//! Status refresh hook contract:
//! - Calls `CrossConnectService.onNativeStatusChanged()V` if present (safe no-op if absent).

use std::ffi::c_void;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};

use cc_platform::{
    HostShimRegistry, PermissionProbe, PermissionStatusSnapshot, PermissionTarget, PlatformError,
    PlatformResult, SecretStore, default_permission_snapshot,
};
use jni::JNIEnv;
use jni::JavaVM;
use jni::objects::{GlobalRef, JByteArray, JClass, JObject, JString, JValue};
use jni::sys::{JNI_VERSION_1_6, jboolean, jint, jsize, jstring};
use zeroize::Zeroizing;

use super::apply_compact_perm_map;
use crate::runtime::{
    global_runtime, init_global_runtime, set_host_bootstrap, shutdown_global_runtime,
};

static JAVA_VM: OnceLock<JavaVM> = OnceLock::new();
static SERVICE_CLASS: OnceLock<GlobalRef> = OnceLock::new();
static STATUS_HOOK_ABSENT: AtomicBool = AtomicBool::new(false);

fn clear_jni_exception(env: &mut JNIEnv<'_>) {
    if env.exception_check().unwrap_or(false) {
        let _ = env.exception_clear();
    }
}

/// Zeros a JVM `byte[]` in fixed 32-byte stack chunks (no allocation from untrusted length).
fn zero_jbyte_array_bounded(env: &mut JNIEnv<'_>, arr: &JByteArray<'_>, len: jsize) {
    let zeros = [0i8; 32];
    let mut offset = 0;
    while offset < len {
        let chunk = (len - offset).min(32);
        let Ok(chunk_len) = usize::try_from(chunk) else {
            break;
        };
        if env
            .set_byte_array_region(arr, offset, &zeros[..chunk_len])
            .is_err()
        {
            clear_jni_exception(env);
            break;
        }
        offset += chunk;
    }
}

pub(super) fn notify_status_changed() {
    if STATUS_HOOK_ABSENT.load(Ordering::Relaxed) {
        return;
    }
    let (Some(vm), Some(cls_ref)) = (JAVA_VM.get(), SERVICE_CLASS.get()) else {
        return;
    };
    let Ok(mut env) = vm.attach_current_thread() else {
        return;
    };
    let cls = <&JClass<'_>>::from(cls_ref.as_obj());
    if env
        .call_static_method(cls, "onNativeStatusChanged", "()V", &[])
        .is_err()
    {
        let is_missing_method = match env.exception_occurred() {
            Ok(exc) if !exc.is_null() => {
                let _ = env.exception_clear();
                match env.is_instance_of(&exc, "java/lang/NoSuchMethodError") {
                    Ok(flag) => flag,
                    Err(_) => {
                        clear_jni_exception(&mut env);
                        false
                    }
                }
            }
            _ => {
                clear_jni_exception(&mut env);
                false
            }
        };
        if is_missing_method {
            // Only disable permanently when the Kotlin companion method is genuinely absent.
            STATUS_HOOK_ABSENT.store(true, Ordering::Relaxed);
        }
    }
}

struct AndroidSecretStore {
    keystore: GlobalRef,
}

impl SecretStore for AndroidSecretStore {
    fn load_identity_seed(&self) -> PlatformResult<Option<Zeroizing<[u8; 32]>>> {
        let vm = JAVA_VM
            .get()
            .ok_or_else(|| PlatformError::Unavailable("JavaVM not initialized".to_owned()))?;
        let mut env = vm
            .attach_current_thread()
            .map_err(|e| PlatformError::Io(format!("JNI attach failed: {e}")))?;
        let val = match env.call_method(&self.keystore, "loadIdentitySeed", "()[B", &[]) {
            Ok(v) => v,
            Err(e) => {
                clear_jni_exception(&mut env);
                return Err(PlatformError::Io(format!("loadIdentitySeed failed: {e}")));
            }
        };
        let obj = val.l().map_err(|e| {
            clear_jni_exception(&mut env);
            PlatformError::Io(format!("bad return type: {e}"))
        })?;
        // Contract: null signals Keystore/decrypt failure (never first-launch absence).
        if obj.is_null() {
            return Err(PlatformError::Io(
                "Android Keystore failed to load identity seed".to_owned(),
            ));
        }
        let arr = JByteArray::from(obj);
        let len = env.get_array_length(&arr).map_err(|e| {
            clear_jni_exception(&mut env);
            PlatformError::Io(format!("array length failed: {e}"))
        })?;
        // Contract: empty byte array signals missing seed (first launch).
        if len == 0 {
            return Ok(None);
        }
        if len != 32 {
            if len > 0 {
                zero_jbyte_array_bounded(&mut env, &arr, len);
            }
            return Err(PlatformError::Io(
                "wrapped identity seed had unexpected length".to_owned(),
            ));
        }
        let mut raw = Zeroizing::new([0i8; 32]);
        let read_res = env.get_byte_array_region(&arr, 0, &mut *raw);
        if let Err(err) = read_res {
            // Clear pending exception BEFORE any subsequent JNI call.
            clear_jni_exception(&mut env);
            zero_jbyte_array_bounded(&mut env, &arr, 32);
            return Err(PlatformError::Io(format!("array read failed: {err}")));
        }
        zero_jbyte_array_bounded(&mut env, &arr, 32);

        let mut out = Zeroizing::new([0u8; 32]);
        for (dst, &src) in out.iter_mut().zip(raw.iter()) {
            *dst = src.to_ne_bytes()[0];
        }
        Ok(Some(out))
    }

    fn save_identity_seed(&self, seed: &[u8; 32]) -> PlatformResult<()> {
        let vm = JAVA_VM
            .get()
            .ok_or_else(|| PlatformError::Unavailable("JavaVM not initialized".to_owned()))?;
        let mut env = vm
            .attach_current_thread()
            .map_err(|e| PlatformError::Io(format!("JNI attach failed: {e}")))?;
        let arr = env.byte_array_from_slice(seed).map_err(|e| {
            clear_jni_exception(&mut env);
            PlatformError::Io(format!("byte_array_from_slice failed: {e}"))
        })?;
        let call_res = env
            .call_method(
                &self.keystore,
                "saveIdentitySeed",
                "([B)Z",
                &[JValue::Object(&arr)],
            )
            .and_then(|v| v.z());
        if call_res.is_err() {
            // Clear pending exception BEFORE zeroing the JVM array.
            clear_jni_exception(&mut env);
        }
        zero_jbyte_array_bounded(&mut env, &arr, 32);
        match call_res {
            Ok(true) => Ok(()),
            Ok(false) => Err(PlatformError::Io("Android Keystore save failed".to_owned())),
            Err(e) => Err(PlatformError::Io(format!("saveIdentitySeed failed: {e}"))),
        }
    }

    fn delete_identity_seed(&self) -> PlatformResult<()> {
        let vm = JAVA_VM
            .get()
            .ok_or_else(|| PlatformError::Unavailable("JavaVM not initialized".to_owned()))?;
        let mut env = vm
            .attach_current_thread()
            .map_err(|e| PlatformError::Io(format!("JNI attach failed: {e}")))?;
        match env
            .call_method(&self.keystore, "deleteIdentitySeed", "()Z", &[])
            .and_then(|v| v.z())
        {
            Ok(true) => Ok(()),
            Ok(false) => Err(PlatformError::Io(
                "Android Keystore delete failed".to_owned(),
            )),
            Err(e) => {
                clear_jni_exception(&mut env);
                Err(PlatformError::Io(format!("deleteIdentitySeed failed: {e}")))
            }
        }
    }
}

struct AndroidPermissionProbe {
    probe: GlobalRef,
}

impl PermissionProbe for AndroidPermissionProbe {
    fn snapshot(&self) -> PermissionStatusSnapshot {
        let mut snap = default_permission_snapshot("android");
        let Some(vm) = JAVA_VM.get() else {
            return snap;
        };
        let Ok(mut env) = vm.attach_current_thread() else {
            return snap;
        };
        let val = match env.call_method(&self.probe, "snapshotCompact", "()Ljava/lang/String;", &[])
        {
            Ok(v) => v,
            Err(_) => {
                clear_jni_exception(&mut env);
                return snap;
            }
        };
        let Ok(obj) = val.l() else {
            clear_jni_exception(&mut env);
            return snap;
        };
        if obj.is_null() {
            return snap;
        }
        let jstr = JString::from(obj);
        match env.get_string(&jstr) {
            Ok(text) => apply_compact_perm_map(&mut snap.entries, &String::from(text)),
            Err(_) => clear_jni_exception(&mut env),
        }
        snap
    }

    fn open_os_settings(&self, target: PermissionTarget) -> PlatformResult<()> {
        let vm = JAVA_VM
            .get()
            .ok_or_else(|| PlatformError::Unavailable("JavaVM not initialized".to_owned()))?;
        let mut env = vm
            .attach_current_thread()
            .map_err(|e| PlatformError::Io(format!("JNI attach failed: {e}")))?;
        let jtarget = env.new_string(target.as_id()).map_err(|e| {
            clear_jni_exception(&mut env);
            PlatformError::Io(format!("new_string failed: {e}"))
        })?;
        match env
            .call_method(
                &self.probe,
                "openSettings",
                "(Ljava/lang/String;)Z",
                &[JValue::Object(&jtarget)],
            )
            .and_then(|v| v.z())
        {
            Ok(true) => Ok(()),
            Ok(false) => Err(PlatformError::Io(
                "failed to open Android settings".to_owned(),
            )),
            Err(e) => {
                clear_jni_exception(&mut env);
                Err(PlatformError::Io(format!("openSettings failed: {e}")))
            }
        }
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn JNI_OnLoad(vm: JavaVM, _reserved: *mut c_void) -> jint {
    if let Ok(vm_ptr) = unsafe { JavaVM::from_raw(vm.get_java_vm_pointer()) } {
        super::android_jni_p2::set_java_vm(vm_ptr);
    }
    if let Ok(vm_ptr) = unsafe { JavaVM::from_raw(vm.get_java_vm_pointer()) } {
        super::android_jni_p3::set_java_vm(vm_ptr);
    }
    let _ = JAVA_VM.set(vm);
    JNI_VERSION_1_6
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_crossconnect_crossconnect_1app_crossconnect_CrossConnectService_nativeRegisterBridges(
    mut env: JNIEnv<'_>,
    class: JClass<'_>,
    keystore: JObject<'_>,
    permissions: JObject<'_>,
) -> jboolean {
    if let Ok(cls_ref) = env.new_global_ref(class) {
        let _ = SERVICE_CLASS.set(cls_ref);
    } else {
        clear_jni_exception(&mut env);
    }
    let Ok(ks_ref) = env.new_global_ref(keystore) else {
        clear_jni_exception(&mut env);
        return 0;
    };
    let Ok(pm_ref) = env.new_global_ref(permissions) else {
        clear_jni_exception(&mut env);
        return 0;
    };
    let r1 = HostShimRegistry::global()
        .set_secret_store(Arc::new(AndroidSecretStore { keystore: ks_ref }));
    let r2 = HostShimRegistry::global()
        .set_permission_probe(Arc::new(AndroidPermissionProbe { probe: pm_ref }));
    u8::from(r1.is_ok() && r2.is_ok())
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_crossconnect_crossconnect_1app_crossconnect_CrossConnectService_nativeSetHostBootstrap(
    mut env: JNIEnv<'_>,
    _class: JClass<'_>,
    data_dir: JString<'_>,
    display_name: JString<'_>,
) -> jboolean {
    let Ok(dir) = env.get_string(&data_dir).map(String::from) else {
        clear_jni_exception(&mut env);
        return 0;
    };
    let name = match env.get_string(&display_name).map(String::from) {
        Ok(s) => s,
        Err(_) => {
            clear_jni_exception(&mut env);
            "CrossConnect Android".to_owned()
        }
    };
    set_host_bootstrap(dir, name);
    1
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_crossconnect_crossconnect_1app_crossconnect_CrossConnectService_nativeStartCore(
    mut env: JNIEnv<'_>,
    _class: JClass<'_>,
    data_dir: JString<'_>,
    display_name: JString<'_>,
) -> jboolean {
    let Ok(dir) = env.get_string(&data_dir).map(String::from) else {
        clear_jni_exception(&mut env);
        return 0;
    };
    let name = match env.get_string(&display_name).map(String::from) {
        Ok(s) => s,
        Err(_) => {
            clear_jni_exception(&mut env);
            "CrossConnect Android".to_owned()
        }
    };
    set_host_bootstrap(dir.clone(), name.clone());
    u8::from(init_global_runtime(&dir, &name).is_ok())
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_crossconnect_crossconnect_1app_crossconnect_CrossConnectService_nativeStopCore(
    _env: JNIEnv<'_>,
    _class: JClass<'_>,
) {
    shutdown_global_runtime();
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_crossconnect_crossconnect_1app_crossconnect_CrossConnectService_nativeHasActiveOrPairedPeers(
    _env: JNIEnv<'_>,
    _class: JClass<'_>,
) -> jboolean {
    u8::from(global_runtime().is_some_and(|rt| rt.has_paired_or_active_peers()))
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_crossconnect_crossconnect_1app_crossconnect_CrossConnectService_nativeGetStatusSummary(
    mut env: JNIEnv<'_>,
    _class: JClass<'_>,
) -> jstring {
    let summary = global_runtime().map_or_else(
        || "CrossConnect · Idle".to_owned(),
        |rt| rt.status_summary(),
    );
    match env.new_string(summary) {
        Ok(s) => s.into_raw(),
        Err(_) => {
            clear_jni_exception(&mut env);
            std::ptr::null_mut()
        }
    }
}
