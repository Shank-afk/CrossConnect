//! Incoming `STORAGE_RPC`, `STORAGE_RANGE`, uni `FILE_BULK`, and datagram router (`authz`-gated).

use std::sync::Arc;

use cc_net::PeerConnection;
use cc_protocol::wire::{Datagram, StreamKind};
use quinn::VarInt;
use tracing::warn;

use crate::authz::{authorize_control_message, authorize_datagram, authorize_stream};
use crate::clipboard_service::handle_incoming_clipboard_stream;
use crate::history_sync_service::{handle_history_sync_stream, trigger_history_sync_with_peer};
use crate::kvm_io::handle_incoming_kvm_stream;
use crate::peripheral_io::handle_incoming_peripheral_stream;
use crate::runtime::CoreRuntime;
use crate::storage_service::{handle_storage_range_stream, handle_storage_rpc_stream};
use crate::transfer_bulk::handle_incoming_file_bulk;

/// Serves all bidi streams, uni `FILE_BULK` streams, and hot-path datagrams for `conn`.
pub(crate) async fn serve_authenticated_peer(rt: Arc<CoreRuntime>, conn: PeerConnection) {
    let peer_id = conn.peer_id();
    let audio_ok = rt
        .store
        .get_peer(peer_id)
        .ok()
        .flatten()
        .is_some_and(|p| p.permissions.allow_audio_gamepad);
    rt.gamepad_router.set_peer_authorized(peer_id, audio_ok);
    // Auto-pull/push history metadata with eligible Own peers upon connect.
    trigger_history_sync_with_peer(rt.clone(), conn.clone());

    let rt_uni = rt.clone();
    let conn_uni = conn.clone();
    let uni_task = tokio::spawn(async move {
        while let Ok((StreamKind::FileBulk, mut recv)) = conn_uni.accept_uni_stream().await {
            if authorize_stream(&rt_uni.store, peer_id, StreamKind::FileBulk).is_err() {
                let _ = recv.stop(VarInt::from_u32(cc_protocol::ERR_PROTOCOL_VIOLATION));
                continue;
            }
            let rt_item = rt_uni.clone();
            tokio::spawn(async move {
                handle_incoming_file_bulk(rt_item, peer_id, recv).await;
            });
        }
    });

    let rt_dg = rt.clone();
    let conn_dg = conn.clone();
    let dg_task = tokio::spawn(async move {
        while let Ok(dg) = conn_dg.recv_datagram().await {
            let kind = dg.kind();
            if authorize_datagram(&rt_dg.store, peer_id, kind).is_err() {
                continue;
            }
            match dg {
                Datagram::MouseDelta(m) => {
                    rt_dg.kvm_router.on_remote_mouse_delta(
                        peer_id, m.dx, m.dy, m.scroll_x, m.scroll_y, m.buttons,
                    );
                }
                Datagram::MouseAbs(m) => {
                    rt_dg.kvm_router.on_remote_mouse_abs(
                        peer_id,
                        m.x_norm,
                        m.y_norm,
                        m.display_idx,
                        m.buttons,
                    );
                }
                Datagram::OpusAudio(a) => {
                    if a.seq.is_multiple_of(100) {
                        crate::audio_ctrl::spawn_clock_sync_if_needed(
                            rt_dg.clone(),
                            conn_dg.clone(),
                        );
                    }
                    rt_dg.audio_router.decode_incoming_frame(peer_id, a);
                }
                Datagram::GamepadState(gp) => {
                    rt_dg.gamepad_router.on_remote_state(peer_id, gp);
                }
                _ => {
                    // Video/mic datagrams land in Phases 4-5.
                }
            }
        }
    });

    while let Ok((kind, mut send, mut recv)) = conn.accept_stream().await {
        if kind == StreamKind::Control {
            if let Ok(msg) = conn.handle_control_once(&mut send, &mut recv).await
                && let Some(cc_protocol::wire::proto::control_message::Body::AudioRoute(ev)) =
                    &msg.body
                && authorize_control_message(&rt.store, peer_id, &msg).is_ok()
            {
                rt.audio_router.on_route_event(peer_id, ev);
                rt.notify_changed();
            }
            continue;
        }
        if authorize_stream(&rt.store, peer_id, kind).is_err() {
            let _ = recv.stop(VarInt::from_u32(cc_protocol::ERR_PROTOCOL_VIOLATION));
            let _ = send.reset(VarInt::from_u32(cc_protocol::ERR_PROTOCOL_VIOLATION));
            continue;
        }
        let rt_s = rt.clone();
        let conn_s = conn.clone();
        match kind {
            StreamKind::StorageRpc => {
                tokio::spawn(async move {
                    handle_storage_rpc_stream(rt_s, conn_s, send, recv).await;
                });
            }
            StreamKind::StorageRange => {
                tokio::spawn(async move {
                    handle_storage_range_stream(rt_s, peer_id, send, recv).await;
                });
            }
            StreamKind::HistorySync => {
                tokio::spawn(async move {
                    handle_history_sync_stream(rt_s, conn_s, send, recv).await;
                });
            }
            StreamKind::Clipboard => {
                tokio::spawn(async move {
                    handle_incoming_clipboard_stream(rt_s, peer_id, send, recv).await;
                });
            }
            StreamKind::KvmReliable => {
                tokio::spawn(async move {
                    handle_incoming_kvm_stream(rt_s, peer_id, send, recv).await;
                });
            }
            StreamKind::PeripheralCtrl => {
                tokio::spawn(async move {
                    handle_incoming_peripheral_stream(rt_s, peer_id, send, recv).await;
                });
            }
            other => {
                warn!(
                    subsystem = "authz",
                    event = "unhandled_stream_phase",
                    peer_id = %peer_id.short_hex(),
                    "stream kind {other:?} deferred to Phases 3-4"
                );
                let _ = recv.stop(VarInt::from_u32(cc_protocol::ERR_PROTOCOL_VIOLATION));
                let _ = send.reset(VarInt::from_u32(cc_protocol::ERR_PROTOCOL_VIOLATION));
            }
        }
    }

    uni_task.abort();
    dg_task.abort();
    // Never pause transfers or drop newer KVM if a newer live connection already replaced this socket.
    let closed_id = conn.connection().stable_id();
    if rt.has_other_live_conn(peer_id, closed_id) {
        rt.kvm_router.on_conn_closed(peer_id, closed_id);
        return;
    }
    // Safety guarantees: pause in-flight transfers & release stuck KVM keys immediately.
    let paused_ids = rt.transfer_mgr.pause_all_for_peer(&peer_id.to_hex());
    let now = crate::store::now_unix_ms();
    for event_id in paused_ids {
        if let Some(st) = rt.transfer_mgr.get_active(&event_id) {
            let part_path = rt
                .transfer_mgr
                .get_reservation_for_peer(&event_id, peer_id)
                .map(|r| r.part_path.to_string_lossy().into_owned())
                .or_else(|| {
                    rt.store
                        .get_transfer_event(&event_id)
                        .ok()
                        .flatten()
                        .and_then(|ev| ev.temp_part_path)
                });
            let _ = rt.store.update_transfer_progress(
                &event_id,
                cc_protocol::wire::proto::TransferStatus::Paused,
                i64::try_from(st.bytes_transferred).unwrap_or(0),
                part_path.as_deref(),
                None,
                now,
            );
        }
    }
    rt.kvm_router.on_peer_disconnected(peer_id);
    if rt.audio_router.on_peer_disconnected(peer_id) {
        crate::audio_ctrl::stop_loopback_if_present();
    }
    rt.gamepad_router.on_peer_disconnected(peer_id);
}

/// Returns the active Mesh Session ID, opening one immediately if none exists.
pub(crate) fn ensure_active_session_id(
    rt: &CoreRuntime,
    peer_id: cc_protocol::identity::PeerId,
) -> String {
    if let Ok(tracker) = rt.session_tracker.lock()
        && let cc_protocol::state::MeshSessionState::Open { session_id, .. } = tracker.state()
    {
        return session_id.clone();
    }
    rt.on_unique_peer_connected(peer_id);
    if let Ok(tracker) = rt.session_tracker.lock()
        && let cc_protocol::state::MeshSessionState::Open { session_id, .. } = tracker.state()
    {
        return session_id.clone();
    }
    let sid = crate::runtime_identity::new_session_id();
    let now_i64 = crate::store::now_unix_ms();
    let _ = rt
        .store
        .upsert_mesh_session(&crate::store::StoredMeshSession {
            session_id: sid.clone(),
            started_at_ms: now_i64,
            ended_at_ms: None,
            last_peer_left_at_ms: None,
            origin_peer_id: rt.peer_id(),
            participants: vec![rt.peer_id(), peer_id],
            updated_at_ms: now_i64,
        });
    sid
}
