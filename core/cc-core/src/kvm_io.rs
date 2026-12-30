//! KVM focus switching, outbound capture dispatch, incoming stream loop, and watchdog task.

use std::sync::Arc;

use cc_net::framing::read_proto_frame;
use cc_platform::{CapturedInput, HostShimRegistry};
use cc_protocol::hid::{HidKeyEvent, MouseButtonEvent, is_local_panic_hotkey, remap_cmd_ctrl};
use cc_protocol::identity::PeerId;
use cc_protocol::wire::proto::{self, kvm_event::Body as KvmBody};
use cc_protocol::wire::{Datagram, MouseAbsDatagram, MouseDeltaDatagram, StreamKind};
use quinn::{RecvStream, SendStream, VarInt};

use crate::authz::authorize_stream;
use crate::kvm_router::{
    KvmEdge, KvmLayoutConfig, SETTING_KVM_LAYOUT, WATCHDOG_INTERVAL, release_local_injector,
};
use crate::runtime::CoreRuntime;

/// Switches outbound KVM focus to `target` (or reclaims local control when `None`).
pub(crate) async fn switch_kvm_focus(
    rt: Arc<CoreRuntime>,
    target: Option<PeerId>,
) -> Result<(), String> {
    if let Some(peer_id) = target {
        let peer = rt
            .store
            .get_peer(peer_id)
            .map_err(|e| e.to_string())?
            .ok_or_else(|| "peer not found".to_owned())?;
        if !peer.permissions.allow_kvm {
            return Err("KVM permission is disabled for this peer".to_owned());
        }
        let conn = rt
            .get_live_conn_public(peer_id)
            .ok_or_else(|| "peer is offline".to_owned())?;
        if !crate::ffi_bridge_phase2::set_native_capture_active(true) {
            let msg = if cfg!(target_os = "android")
                || !crate::ffi_bridge_phase2::has_capture_mode_hook()
            {
                "Outgoing KVM control from Android is not available in App-only mode. Use macOS/desktop to control Android."
            } else {
                "Grant Accessibility and Input Monitoring in System Settings before enabling KVM capture."
            };
            return Err(msg.to_owned());
        }
        let (send, _recv) = conn
            .open_stream(StreamKind::KvmReliable)
            .await
            .map_err(|e| {
                crate::ffi_bridge_phase2::set_native_capture_active(false);
                format!("failed to open KVM stream: {e}")
            })?;
        let router = rt.kvm_router.clone();
        let rt_notify = rt.clone();
        rt.kvm_router.attach_outbound_stream(
            &rt.tokio_handle,
            peer_id,
            conn.connection().stable_id(),
            peer.permissions.remap_cmd_ctrl,
            send,
            move |p, stream_gen| {
                router.on_stream_failed(p, stream_gen);
                rt_notify.notify_changed();
            },
        );
        let task = spawn_watchdog_sender(rt.clone(), peer_id);
        rt.kvm_router.set_watchdog_task(task);
        // Align remote pointer with the crossed edge so virtualOffset tracks the real edge.
        let (x_norm, y_norm) = rt
            .store
            .get_setting(SETTING_KVM_LAYOUT)
            .ok()
            .flatten()
            .map(|raw| match KvmLayoutConfig::decode(&raw).edge {
                KvmEdge::Right => (0u16, 32768u16),
                KvmEdge::Left => (65535u16, 32768u16),
                KvmEdge::Top => (32768u16, 65535u16),
                KvmEdge::Bottom => (32768u16, 0u16),
            })
            .unwrap_or((0, 32768));
        let _ = conn.send_datagram(&Datagram::MouseAbs(MouseAbsDatagram {
            seq: rt.kvm_router.next_mouse_seq(),
            x_norm,
            y_norm,
            buttons: 0,
            display_idx: 0,
        }));
        rt.notify_changed();
        Ok(())
    } else {
        rt.kvm_router
            .trigger_local_panic("Control returned to local device.");
        rt.notify_changed();
        Ok(())
    }
}

/// Dispatches one locally captured HID/mouse event straight into Rust -> QUIC (no Dart).
pub(crate) fn handle_local_captured_input(rt: Arc<CoreRuntime>, ev: CapturedInput) {
    if let CapturedInput::Key(k) = ev
        && is_local_panic_hotkey(&k)
    {
        rt.kvm_router
            .trigger_local_panic("Panic hotkey pressed — control returned locally.");
        rt.notify_changed();
        return;
    }
    let Some(peer_id) = rt.kvm_router.controlling_peer() else {
        return;
    };
    let Some(conn) = rt.get_live_conn_public(peer_id) else {
        rt.kvm_router.on_peer_disconnected(peer_id);
        rt.notify_changed();
        return;
    };
    match ev {
        CapturedInput::MouseDelta {
            dx,
            dy,
            scroll_x,
            scroll_y,
            buttons,
        } => {
            let seq = rt.kvm_router.next_mouse_seq();
            let _ = conn.send_datagram(&Datagram::MouseDelta(MouseDeltaDatagram {
                seq,
                dx,
                dy,
                scroll_x,
                scroll_y,
                buttons,
                flags: 0,
            }));
        }
        CapturedInput::Key(key) => {
            let remap = rt.kvm_router.controlling_remap_cmd_ctrl();
            let mapped = remap_cmd_ctrl(key, remap);
            rt.kvm_router.enqueue_reliable(KvmBody::Key(mapped.into()));
        }
        CapturedInput::MouseButton(btn) => {
            rt.kvm_router
                .enqueue_reliable(KvmBody::MouseButton(btn.into()));
        }
    }
}

/// Serves an incoming `StreamKind::KvmReliable` stream (`authz`-checked on every frame).
pub(crate) async fn handle_incoming_kvm_stream(
    rt: Arc<CoreRuntime>,
    peer_id: PeerId,
    mut send: SendStream,
    mut recv: RecvStream,
) {
    while let Ok(ev) = read_proto_frame::<proto::KvmEvent>(&mut recv, StreamKind::KvmReliable).await
    {
        if authorize_stream(&rt.store, peer_id, StreamKind::KvmReliable).is_err() {
            release_local_injector();
            let _ = recv.stop(VarInt::from_u32(cc_protocol::ERR_PROTOCOL_VIOLATION));
            break;
        }
        rt.kvm_router.touch_controlled_by(peer_id);
        match ev.body {
            Some(KvmBody::Key(k)) => {
                if let Ok(hid) = HidKeyEvent::try_from(k)
                    && let Some(inj) = HostShimRegistry::global().input_inject()
                {
                    let _ = inj.inject_key(hid);
                }
            }
            Some(KvmBody::MouseButton(b)) => {
                if let Ok(btn) = MouseButtonEvent::try_from(b)
                    && let Some(inj) = HostShimRegistry::global().input_inject()
                {
                    let _ = inj.inject_mouse_button(btn);
                }
            }
            Some(KvmBody::ReleaseAll(_)) => {
                release_local_injector();
                rt.kvm_router.on_peer_disconnected(peer_id);
                rt.notify_changed();
            }
            Some(KvmBody::Watchdog(_)) | Some(KvmBody::Focus(_)) | None => {}
        }
    }
    rt.kvm_router.on_peer_disconnected(peer_id);
    rt.notify_changed();
    let _ = send.finish();
}

fn spawn_watchdog_sender(rt: Arc<CoreRuntime>, peer_id: PeerId) -> tokio::task::JoinHandle<()> {
    let handle = rt.tokio_handle.clone();
    handle.spawn(async move {
        let mut ticker = tokio::time::interval(WATCHDOG_INTERVAL);
        loop {
            ticker.tick().await;
            if rt.kvm_router.controlling_peer() != Some(peer_id) {
                break;
            }
            rt.kvm_router
                .enqueue_reliable(KvmBody::Watchdog(proto::WatchdogTick {
                    last_input_seq: rt.kvm_router.current_seq(),
                }));
        }
    })
}
