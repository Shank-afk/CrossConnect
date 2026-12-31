//! Phase 2 Android JNI bindings for `CcClipboard` and `CrossConnectAccessibilityService`.

use std::sync::{Arc, OnceLock};

use cc_platform::{
    ClipboardBridge, ClipboardCallback, ClipboardItem, HostShimRegistry, InputInject,
    PlatformError, PlatformResult,
};
use cc_protocol::hid::{HidKeyEvent, MouseButtonEvent};
use jni::objects::{GlobalRef, JByteArray, JClass, JObject, JString, JValue};
use jni::sys::{jboolean, jint};
use jni::{JNIEnv, JavaVM};

use crate::clipboard_service::broadcast_local_clipboard;
use crate::runtime::global_runtime;

static P2_JAVA_VM: OnceLock<JavaVM> = OnceLock::new();

pub(super) fn set_java_vm(vm: JavaVM) {
    let _ = P2_JAVA_VM.set(vm);
}

fn clear_exc(env: &mut JNIEnv<'_>) {
    if env.exception_check().unwrap_or(false) {
        let _ = env.exception_clear();
    }
}

struct AndroidClipboardBridge {
    obj: GlobalRef,
}

impl ClipboardBridge for AndroidClipboardBridge {
    fn supports_background_text_read(&self) -> bool {
        false
    }

    fn watch(&self, _on_item: ClipboardCallback) -> PlatformResult<()> {
        Ok(())
    }

    fn read_now(&self) -> PlatformResult<Option<ClipboardItem>> {
        let vm = P2_JAVA_VM
            .get()
            .ok_or_else(|| PlatformError::Unavailable("JavaVM missing".to_owned()))?;
        let mut env = vm
            .attach_current_thread()
            .map_err(|e| PlatformError::Io(format!("JNI attach failed: {e}")))?;
        let res = env.call_method(&self.obj, "readAndPushNow", "()Z", &[]);
        if res.is_err() {
            clear_exc(&mut env);
            return Err(PlatformError::Io("readAndPushNow failed".to_owned()));
        }
        Ok(None)
    }

    fn write(&self, item: ClipboardItem) -> PlatformResult<()> {
        let vm = P2_JAVA_VM
            .get()
            .ok_or_else(|| PlatformError::Unavailable("JavaVM missing".to_owned()))?;
        let mut env = vm
            .attach_current_thread()
            .map_err(|e| PlatformError::Io(format!("JNI attach failed: {e}")))?;
        let jmime = env.new_string(&item.mime_type).map_err(|e| {
            clear_exc(&mut env);
            PlatformError::Io(format!("new_string failed: {e}"))
        })?;
        let jbytes = env.byte_array_from_slice(&item.bytes).map_err(|e| {
            clear_exc(&mut env);
            PlatformError::Io(format!("byte_array_from_slice failed: {e}"))
        })?;
        let res = env
            .call_method(
                &self.obj,
                "writeRemoteItem",
                "(Ljava/lang/String;[B)Z",
                &[JValue::Object(&jmime), JValue::Object(&jbytes)],
            )
            .and_then(|v| v.z());
        match res {
            Ok(true) => Ok(()),
            Ok(false) => Err(PlatformError::Io(
                "writeRemoteItem returned false".to_owned(),
            )),
            Err(_) => {
                clear_exc(&mut env);
                Err(PlatformError::Io("writeRemoteItem failed".to_owned()))
            }
        }
    }
}

struct AndroidInputInject {
    obj: GlobalRef,
}

impl InputInject for AndroidInputInject {
    fn inject_key(&self, ev: HidKeyEvent) -> PlatformResult<()> {
        let vm = P2_JAVA_VM
            .get()
            .ok_or_else(|| PlatformError::Unavailable("JavaVM missing".to_owned()))?;
        let mut env = vm
            .attach_current_thread()
            .map_err(|e| PlatformError::Io(format!("JNI attach failed: {e}")))?;
        let res = env.call_method(
            &self.obj,
            "injectHidKey",
            "(IIZI)Z",
            &[
                JValue::Int(i32::from(ev.usage_page)),
                JValue::Int(i32::from(ev.usage_id)),
                JValue::Bool(u8::from(ev.pressed)),
                JValue::Int(i32::from(ev.modifiers_mask)),
            ],
        );
        if res.is_err() {
            clear_exc(&mut env);
            return Err(PlatformError::Io("injectHidKey failed".to_owned()));
        }
        Ok(())
    }

    fn inject_mouse_delta(
        &self,
        dx: i16,
        dy: i16,
        sx: i16,
        sy: i16,
        buttons: u8,
    ) -> PlatformResult<()> {
        let vm = P2_JAVA_VM
            .get()
            .ok_or_else(|| PlatformError::Unavailable("JavaVM missing".to_owned()))?;
        let mut env = vm
            .attach_current_thread()
            .map_err(|e| PlatformError::Io(format!("JNI attach failed: {e}")))?;
        let res = env.call_method(
            &self.obj,
            "injectMouseDelta",
            "(IIIII)Z",
            &[
                JValue::Int(i32::from(dx)),
                JValue::Int(i32::from(dy)),
                JValue::Int(i32::from(sx)),
                JValue::Int(i32::from(sy)),
                JValue::Int(i32::from(buttons)),
            ],
        );
        if res.is_err() {
            clear_exc(&mut env);
            return Err(PlatformError::Io("injectMouseDelta failed".to_owned()));
        }
        Ok(())
    }

    fn inject_mouse_abs(
        &self,
        x_norm: u16,
        y_norm: u16,
        display_idx: u8,
        buttons: u8,
    ) -> PlatformResult<()> {
        let vm = P2_JAVA_VM
            .get()
            .ok_or_else(|| PlatformError::Unavailable("JavaVM missing".to_owned()))?;
        let mut env = vm
            .attach_current_thread()
            .map_err(|e| PlatformError::Io(format!("JNI attach failed: {e}")))?;
        let res = env.call_method(
            &self.obj,
            "injectMouseAbs",
            "(IIII)Z",
            &[
                JValue::Int(i32::from(x_norm)),
                JValue::Int(i32::from(y_norm)),
                JValue::Int(i32::from(display_idx)),
                JValue::Int(i32::from(buttons)),
            ],
        );
        if res.is_err() {
            clear_exc(&mut env);
            return Err(PlatformError::Io("injectMouseAbs failed".to_owned()));
        }
        Ok(())
    }

    fn inject_mouse_button(&self, ev: MouseButtonEvent) -> PlatformResult<()> {
        let vm = P2_JAVA_VM
            .get()
            .ok_or_else(|| PlatformError::Unavailable("JavaVM missing".to_owned()))?;
        let mut env = vm
            .attach_current_thread()
            .map_err(|e| PlatformError::Io(format!("JNI attach failed: {e}")))?;
        let res = env.call_method(
            &self.obj,
            "injectMouseButton",
            "(IZ)Z",
            &[
                JValue::Int(i32::from(ev.button)),
                JValue::Bool(u8::from(ev.pressed)),
            ],
        );
        if res.is_err() {
            clear_exc(&mut env);
            return Err(PlatformError::Io("injectMouseButton failed".to_owned()));
        }
        Ok(())
    }

    fn release_all(&self) -> PlatformResult<()> {
        let vm = P2_JAVA_VM
            .get()
            .ok_or_else(|| PlatformError::Unavailable("JavaVM missing".to_owned()))?;
        let mut env = vm
            .attach_current_thread()
            .map_err(|e| PlatformError::Io(format!("JNI attach failed: {e}")))?;
        let res = env.call_method(&self.obj, "releaseAll", "()V", &[]);
        if res.is_err() {
            clear_exc(&mut env);
        }
        Ok(())
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_crossconnect_crossconnect_1app_crossconnect_CrossConnectService_nativeRegisterClipboardBridge(
    mut env: JNIEnv<'_>,
    _class: JClass<'_>,
    clipboard: JObject<'_>,
) -> jboolean {
    let Ok(obj) = env.new_global_ref(clipboard) else {
        clear_exc(&mut env);
        return 0;
    };
    u8::from(
        HostShimRegistry::global()
            .set_clipboard_bridge(Arc::new(AndroidClipboardBridge { obj }))
            .is_ok(),
    )
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_crossconnect_crossconnect_1app_crossconnect_CrossConnectService_nativeRegisterInputInjectBridge(
    mut env: JNIEnv<'_>,
    _class: JClass<'_>,
    injector: JObject<'_>,
) -> jboolean {
    if injector.is_null() {
        HostShimRegistry::global().clear_input_inject();
        return 1;
    }
    let Ok(obj) = env.new_global_ref(injector) else {
        clear_exc(&mut env);
        return 0;
    };
    u8::from(
        HostShimRegistry::global()
            .set_input_inject(Arc::new(AndroidInputInject { obj }))
            .is_ok(),
    )
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_crossconnect_crossconnect_1app_crossconnect_CrossConnectService_nativePushClipboardItem(
    mut env: JNIEnv<'_>,
    _class: JClass<'_>,
    mime: JString<'_>,
    bytes: JByteArray<'_>,
    concealed: jboolean,
    is_screenshot: jboolean,
) -> jint {
    let Some(rt) = global_runtime() else {
        return -1;
    };
    let Ok(mime_type) = env.get_string(&mime).map(String::from) else {
        clear_exc(&mut env);
        return -2;
    };
    let len = env.get_array_length(&bytes).unwrap_or(0);
    if len < 0 || len as u64 > cc_protocol::wire::MAX_CLIPBOARD_TOTAL_BYTES {
        return -3;
    }
    let Ok(raw_bytes) = env.convert_byte_array(bytes) else {
        clear_exc(&mut env);
        return -4;
    };
    broadcast_local_clipboard(
        rt,
        ClipboardItem {
            mime_type,
            bytes: raw_bytes,
            concealed: concealed != 0,
            is_screenshot: is_screenshot != 0,
        },
    );
    0
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_crossconnect_crossconnect_1app_crossconnect_CrossConnectService_nativeTriggerLocalPanic(
    _env: JNIEnv<'_>,
    _class: JClass<'_>,
) {
    if let Some(rt) = global_runtime() {
        rt.kvm_router
            .trigger_local_panic("Control returned locally.");
        rt.notify_changed();
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_crossconnect_crossconnect_1app_crossconnect_CrossConnectService_nativeOnNetworkChanged(
    _env: JNIEnv<'_>,
    _class: JClass<'_>,
) {
    if let Some(rt) = global_runtime() {
        rt.wake_auto_reconnect();
    }
}
