//! Phase 3 Android JNI bindings for `CcAudioHub` (`AudioTrack`) and `CcGamepadHub`.

use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use cc_platform::{
    AudioOutput, GamepadCallback, GamepadInput, HostShimRegistry, PlatformError, PlatformResult,
};
use cc_protocol::wire::proto::{
    GamepadPresence, PeripheralControlMessage, peripheral_control_message,
};
use cc_protocol::wire::{Datagram, GamepadStateDatagram};
use jni::objects::{GlobalRef, JClass, JObject, JShortArray, JString, JValue};
use jni::sys::{jboolean, jint, jlong};
use jni::{JNIEnv, JavaVM};

use crate::peripheral_io::{send_media_command, send_peripheral_msg};
use crate::runtime::global_runtime;

static P3_JAVA_VM: OnceLock<JavaVM> = OnceLock::new();
static GAMEPAD_SEQ: AtomicU16 = AtomicU16::new(1);

pub(super) fn set_java_vm(vm: JavaVM) {
    let _ = P3_JAVA_VM.set(vm);
}

fn clear_exc(env: &mut JNIEnv<'_>) {
    if env.exception_check().unwrap_or(false) {
        let _ = env.exception_clear();
    }
}

struct AndroidAudioOutput {
    obj: GlobalRef,
    pcm_buf: Mutex<Option<(usize, GlobalRef)>>,
}

impl AudioOutput for AndroidAudioOutput {
    fn start(&self, sample_rate: u32, channels: u8) -> PlatformResult<()> {
        let vm = P3_JAVA_VM
            .get()
            .ok_or_else(|| PlatformError::Unavailable("JavaVM missing".to_owned()))?;
        let mut env = vm
            .attach_current_thread()
            .map_err(|e| PlatformError::Io(format!("JNI attach failed: {e}")))?;
        let res = env
            .call_method(
                &self.obj,
                "start",
                "(II)Z",
                &[
                    JValue::Int(i32::try_from(sample_rate).unwrap_or(48_000)),
                    JValue::Int(i32::from(channels)),
                ],
            )
            .and_then(|v| v.z());
        match res {
            Ok(true) => Ok(()),
            Ok(false) => Err(PlatformError::Io(
                "CcAudioHub.start returned false".to_owned(),
            )),
            Err(_) => {
                clear_exc(&mut env);
                Err(PlatformError::Io("CcAudioHub.start threw".to_owned()))
            }
        }
    }

    fn write_pcm_frame(
        &self,
        _sample_rate: u32,
        _channels: u8,
        pcm: &[i16],
        play_at_local_us: u64,
    ) -> PlatformResult<()> {
        let vm = P3_JAVA_VM
            .get()
            .ok_or_else(|| PlatformError::Unavailable("JavaVM missing".to_owned()))?;
        let mut env = vm
            .attach_current_thread()
            .map_err(|e| PlatformError::Io(format!("JNI attach failed: {e}")))?;
        let cached_ref = {
            let mut guard = self
                .pcm_buf
                .lock()
                .map_err(|_| PlatformError::Io("pcm_buf lock poisoned".to_owned()))?;
            let need_new = guard.as_ref().is_none_or(|(cap, _)| *cap < pcm.len());
            if need_new {
                let arr = env
                    .new_short_array(i32::try_from(pcm.len()).unwrap_or(0))
                    .map_err(|e| {
                        clear_exc(&mut env);
                        PlatformError::Io(format!("new_short_array failed: {e}"))
                    })?;
                let gref = env.new_global_ref(arr).map_err(|e| {
                    clear_exc(&mut env);
                    PlatformError::Io(format!("new_global_ref failed: {e}"))
                })?;
                *guard = Some((pcm.len(), gref));
            }
            guard.as_ref().map(|(_, g)| g.clone())
        };
        let Some(gref) = cached_ref else {
            return Err(PlatformError::Io("missing pcm buffer".to_owned()));
        };
        let jarr = <&JShortArray<'_>>::from(gref.as_obj());
        if env.set_short_array_region(jarr, 0, pcm).is_err() {
            clear_exc(&mut env);
            return Err(PlatformError::Io(
                "set_short_array_region failed".to_owned(),
            ));
        }
        let res = env
            .call_method(
                &self.obj,
                "writePcm",
                "([SIJ)Z",
                &[
                    JValue::Object(jarr),
                    JValue::Int(i32::try_from(pcm.len()).unwrap_or(0)),
                    JValue::Long(jlong::try_from(play_at_local_us).unwrap_or(0)),
                ],
            )
            .and_then(|v| v.z());
        match res {
            Ok(true) => Ok(()),
            Ok(false) => Err(PlatformError::Io(
                "CcAudioHub.writePcm returned false".to_owned(),
            )),
            Err(_) => {
                clear_exc(&mut env);
                Err(PlatformError::Io("CcAudioHub.writePcm threw".to_owned()))
            }
        }
    }

    fn set_ducking(&self, percent: u8) -> PlatformResult<()> {
        let vm = P3_JAVA_VM
            .get()
            .ok_or_else(|| PlatformError::Unavailable("JavaVM missing".to_owned()))?;
        let mut env = vm
            .attach_current_thread()
            .map_err(|e| PlatformError::Io(format!("JNI attach failed: {e}")))?;
        let res = env
            .call_method(
                &self.obj,
                "setDucking",
                "(I)Z",
                &[JValue::Int(i32::from(percent.min(100)))],
            )
            .and_then(|v| v.z());
        match res {
            Ok(true) => Ok(()),
            Ok(false) => Err(PlatformError::Io(
                "CcAudioHub.setDucking returned false".to_owned(),
            )),
            Err(_) => {
                clear_exc(&mut env);
                Err(PlatformError::Io("CcAudioHub.setDucking threw".to_owned()))
            }
        }
    }

    fn stop(&self) -> PlatformResult<()> {
        let vm = P3_JAVA_VM
            .get()
            .ok_or_else(|| PlatformError::Unavailable("JavaVM missing".to_owned()))?;
        let mut env = vm
            .attach_current_thread()
            .map_err(|e| PlatformError::Io(format!("JNI attach failed: {e}")))?;
        let res = env.call_method(&self.obj, "stop", "()V", &[]);
        if res.is_err() {
            clear_exc(&mut env);
        }
        Ok(())
    }
}

struct AndroidGamepadInput {
    obj: GlobalRef,
}

impl GamepadInput for AndroidGamepadInput {
    fn start(&self, _on_state: GamepadCallback) -> PlatformResult<()> {
        Ok(())
    }

    fn stop(&self) -> PlatformResult<()> {
        Ok(())
    }

    fn set_rumble(
        &self,
        pad_id: u8,
        low_freq: u16,
        high_freq: u16,
        duration_ms: u16,
    ) -> PlatformResult<()> {
        let vm = P3_JAVA_VM
            .get()
            .ok_or_else(|| PlatformError::Unavailable("JavaVM missing".to_owned()))?;
        let mut env = vm
            .attach_current_thread()
            .map_err(|e| PlatformError::Io(format!("JNI attach failed: {e}")))?;
        let res = env
            .call_method(
                &self.obj,
                "setRumble",
                "(IIII)Z",
                &[
                    JValue::Int(i32::from(pad_id)),
                    JValue::Int(i32::from(low_freq)),
                    JValue::Int(i32::from(high_freq)),
                    JValue::Int(i32::from(duration_ms)),
                ],
            )
            .and_then(|v| v.z());
        match res {
            Ok(true) => Ok(()),
            Ok(false) => Err(PlatformError::Io(
                "CcGamepadHub.setRumble returned false".to_owned(),
            )),
            Err(_) => {
                clear_exc(&mut env);
                Err(PlatformError::Io("CcGamepadHub.setRumble threw".to_owned()))
            }
        }
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_crossconnect_crossconnect_1app_crossconnect_CrossConnectService_nativeRegisterPhase3Bridges(
    mut env: JNIEnv<'_>,
    _class: JClass<'_>,
    audio_hub: JObject<'_>,
    gamepad_hub: JObject<'_>,
) -> jboolean {
    let mut ok = true;
    if !audio_hub.is_null() {
        match env.new_global_ref(audio_hub) {
            Ok(obj) => {
                let _ = HostShimRegistry::global().set_audio_output(Arc::new(AndroidAudioOutput {
                    obj,
                    pcm_buf: Mutex::new(None),
                }));
            }
            Err(_) => {
                clear_exc(&mut env);
                ok = false;
            }
        }
    }
    if !gamepad_hub.is_null() {
        match env.new_global_ref(gamepad_hub) {
            Ok(obj) => {
                let _ = HostShimRegistry::global()
                    .set_gamepad_input(Arc::new(AndroidGamepadInput { obj }));
            }
            Err(_) => {
                clear_exc(&mut env);
                ok = false;
            }
        }
    }
    u8::from(ok)
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_crossconnect_crossconnect_1app_crossconnect_CrossConnectService_nativeUnregisterPhase3Bridges(
    _env: JNIEnv<'_>,
    _class: JClass<'_>,
) {
    HostShimRegistry::global().clear_audio_output();
    HostShimRegistry::global().clear_gamepad_input();
}

#[allow(clippy::too_many_arguments)]
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_crossconnect_crossconnect_1app_crossconnect_CrossConnectService_nativePushGamepadState(
    _env: JNIEnv<'_>,
    _class: JClass<'_>,
    pad_id: jint,
    buttons: jint,
    lx: jint,
    ly: jint,
    rx: jint,
    ry: jint,
    lt: jint,
    rt: jint,
) {
    let Some(rt_core) = global_runtime() else {
        return;
    };
    let dg = Datagram::GamepadState(GamepadStateDatagram {
        pad_id: u8::try_from(pad_id.clamp(0, 255)).unwrap_or(0),
        seq: GAMEPAD_SEQ.fetch_add(1, Ordering::Relaxed),
        buttons: buttons as u32,
        axes: [
            i16::try_from(lx.clamp(-32_767, 32_767)).unwrap_or(0),
            i16::try_from(ly.clamp(-32_767, 32_767)).unwrap_or(0),
            i16::try_from(rx.clamp(-32_767, 32_767)).unwrap_or(0),
            i16::try_from(ry.clamp(-32_767, 32_767)).unwrap_or(0),
        ],
        triggers: [
            u8::try_from(lt.clamp(0, 255)).unwrap_or(0),
            u8::try_from(rt.clamp(0, 255)).unwrap_or(0),
        ],
    });
    // UI-thread safe: reads in-memory cached `allow_audio_gamepad` peers (never SQLite).
    for peer_id in rt_core.gamepad_router.authorized_peers() {
        if let Some(conn) = rt_core.get_live_conn_public(peer_id) {
            let _ = conn.send_datagram(&dg);
        }
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_crossconnect_crossconnect_1app_crossconnect_CrossConnectService_nativeAnnounceGamepad(
    mut env: JNIEnv<'_>,
    _class: JClass<'_>,
    pad_id: jint,
    connected: jboolean,
    name: JString<'_>,
    has_rumble: jboolean,
) {
    let Some(rt) = global_runtime() else {
        return;
    };
    let pad_name = env.get_string(&name).map(String::from).unwrap_or_default();
    if env.exception_check().unwrap_or(false) {
        let _ = env.exception_clear();
    }
    let msg = PeripheralControlMessage {
        body: Some(peripheral_control_message::Body::GamepadPresence(
            GamepadPresence {
                pad_id: u32::try_from(pad_id.max(0)).unwrap_or(0),
                connected: connected != 0,
                name: pad_name,
                has_rumble: has_rumble != 0,
                using_kbm_fallback: false,
            },
        )),
    };
    let handle = rt.tokio_handle.clone();
    for peer_id in rt.gamepad_router.authorized_peers() {
        if let Some(conn) = rt.get_live_conn_public(peer_id) {
            let m = msg.clone();
            handle.spawn(async move {
                let _ = send_peripheral_msg(&conn, m).await;
            });
        }
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_crossconnect_crossconnect_1app_crossconnect_CrossConnectService_nativeSendMediaCommand(
    _env: JNIEnv<'_>,
    _class: JClass<'_>,
    key_code: jint,
) {
    let Some(rt) = global_runtime() else {
        return;
    };
    let key = match key_code {
        1 => cc_protocol::wire::proto::media_session_command::Key::PlayPause,
        2 => cc_protocol::wire::proto::media_session_command::Key::Next,
        3 => cc_protocol::wire::proto::media_session_command::Key::Prev,
        4 => cc_protocol::wire::proto::media_session_command::Key::Stop,
        5 => cc_protocol::wire::proto::media_session_command::Key::VolUp,
        6 => cc_protocol::wire::proto::media_session_command::Key::VolDown,
        _ => return,
    };
    let handle = rt.tokio_handle.clone();
    handle.spawn(async move {
        let _ = send_media_command(&rt, key).await;
    });
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_crossconnect_crossconnect_1app_crossconnect_CrossConnectService_nativeSetCallDucking(
    _env: JNIEnv<'_>,
    _class: JClass<'_>,
    active: jboolean,
    percent: jint,
) {
    let Some(rt) = global_runtime() else {
        return;
    };
    let pct = if active != 0 {
        u8::try_from(percent.clamp(0, 100)).unwrap_or(20)
    } else {
        100
    };
    rt.audio_router.set_ducking(pct);
    rt.notify_changed();
}
