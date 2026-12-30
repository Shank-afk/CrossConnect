//! `HISTORY_SYNC` (`0x40`) stream handlers strictly gated to `Own` devices (`allow_sync_history`).

use std::sync::Arc;

use cc_net::PeerConnection;
use cc_net::framing::{read_proto_frame, with_timeout, write_proto_frame};
use cc_protocol::wire::StreamKind;
use cc_protocol::wire::proto::{self, history_sync_message::Body as HistBody};
use quinn::{RecvStream, SendStream};
use tracing::warn;

use crate::authz::authorize_history_sync;
use crate::runtime::CoreRuntime;
use crate::store::now_unix_ms;

const HIST_READ_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(20);

/// Serves an incoming `StreamKind::HistorySync` stream (already pre-authorized on accept).
pub(crate) async fn handle_history_sync_stream(
    rt: Arc<CoreRuntime>,
    conn: PeerConnection,
    mut send: SendStream,
    mut recv: RecvStream,
) {
    let peer_id = conn.peer_id();
    while let Ok(msg) = with_timeout(
        HIST_READ_TIMEOUT,
        read_proto_frame::<proto::HistorySyncMessage>(&mut recv, StreamKind::HistorySync),
    )
    .await
    {
        if authorize_history_sync(&rt.store, peer_id).is_err() {
            let _ = recv.stop(quinn::VarInt::from_u32(cc_protocol::ERR_PROTOCOL_VIOLATION));
            break;
        }
        match msg.body {
            Some(HistBody::Request(req)) => {
                if let Ok(mut batch) = rt.store.build_history_delta_batch(&req) {
                    // Only sync sessions carrying transfer events (avoids duplicate empty open sessions).
                    if batch.events.is_empty() && batch.tombstones.is_empty() {
                        batch.sessions.clear();
                        batch.has_more = false;
                    }
                    let reply = proto::HistorySyncMessage {
                        body: Some(HistBody::Batch(batch)),
                    };
                    if write_proto_frame(&mut send, StreamKind::HistorySync, &reply)
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
            }
            Some(HistBody::Batch(batch)) => {
                if let Err(err) = rt.store.apply_history_delta_batch(&batch) {
                    warn!(
                        subsystem = "history",
                        event = "delta_apply_failed",
                        peer_id = %peer_id.short_hex(),
                        "failed applying history batch: {err}"
                    );
                } else {
                    rt.notify_changed();
                }
            }
            Some(HistBody::Clear(cmd)) => {
                if cmd.scope() != proto::ClearScope::AllOwnDevices {
                    continue;
                }
                let _ = rt.store.clear_history(
                    proto::ClearScope::AllOwnDevices,
                    cmd.clear_before_ms,
                    &cmd.tombstone_id,
                    now_unix_ms(),
                );
                rt.notify_changed();
            }
            None => {}
        }
    }
    let _ = send.finish();
}

/// Pulls delta pages from an online `Own` peer using independent composite cursors.
pub(crate) fn trigger_history_sync_with_peer(rt: Arc<CoreRuntime>, conn: PeerConnection) {
    let peer_id = conn.peer_id();
    if authorize_history_sync(&rt.store, peer_id).is_err() {
        return;
    }
    let handle = rt.tokio_handle.clone();
    handle.spawn(async move {
        let Ok((mut send, mut recv)) = conn.open_stream(StreamKind::HistorySync).await else {
            return;
        };
        let mut cursor = proto::HistoryDeltaRequest {
            since_sessions_updated_at_ms: 0,
            after_session_id: String::new(),
            since_events_updated_at_ms: 0,
            after_event_id: String::new(),
            since_tombstones_created_at_ms: 0,
            after_tombstone_id: String::new(),
            limit: 200,
        };
        for _ in 0..25u8 {
            let msg = proto::HistorySyncMessage {
                body: Some(HistBody::Request(cursor.clone())),
            };
            if write_proto_frame(&mut send, StreamKind::HistorySync, &msg)
                .await
                .is_err()
            {
                break;
            }
            let Ok(reply) = with_timeout(
                HIST_READ_TIMEOUT,
                read_proto_frame::<proto::HistorySyncMessage>(&mut recv, StreamKind::HistorySync),
            )
            .await
            else {
                break;
            };
            let Some(HistBody::Batch(batch)) = reply.body else {
                break;
            };
            advance_cursors(&mut cursor, &batch);
            let has_more = batch.has_more;
            if rt.store.apply_history_delta_batch(&batch).is_ok() {
                rt.notify_changed();
            }
            if !has_more {
                break;
            }
        }
        // Push our own local delta pages (skip empty session-only churn).
        let mut push_cursor = proto::HistoryDeltaRequest {
            limit: 200,
            ..Default::default()
        };
        for _ in 0..25u8 {
            let Ok(mut local_batch) = rt.store.build_history_delta_batch(&push_cursor) else {
                break;
            };
            if local_batch.events.is_empty() && local_batch.tombstones.is_empty() {
                break;
            }
            advance_cursors(&mut push_cursor, &local_batch);
            let more = local_batch.has_more;
            local_batch.has_more = false;
            let push = proto::HistorySyncMessage {
                body: Some(HistBody::Batch(local_batch)),
            };
            if write_proto_frame(&mut send, StreamKind::HistorySync, &push)
                .await
                .is_err()
                || !more
            {
                break;
            }
        }
        let _ = send.finish();
    });
}

/// Broadcasts recent local metadata updates to every online eligible `Own` peer.
pub(crate) fn broadcast_history_delta_to_own_peers(rt: Arc<CoreRuntime>) {
    let Ok(peers) = rt.store.list_own_history_sync_peers() else {
        return;
    };
    for peer in peers {
        if let Some(conn) = rt.get_live_conn_public(peer.peer_id) {
            trigger_history_sync_with_peer(rt.clone(), conn);
        }
    }
}

/// Broadcasts an `ALL_OWN_DEVICES` clear command to all online eligible `Own` peers.
pub(crate) fn broadcast_history_clear(
    rt: Arc<CoreRuntime>,
    clear_before_ms: i64,
    tombstone_id: String,
) {
    let Ok(peers) = rt.store.list_own_history_sync_peers() else {
        return;
    };
    for peer in peers {
        if let Some(conn) = rt.get_live_conn_public(peer.peer_id) {
            let tid = tombstone_id.clone();
            let handle = rt.tokio_handle.clone();
            handle.spawn(async move {
                let Ok((mut send, _recv)) = conn.open_stream(StreamKind::HistorySync).await else {
                    return;
                };
                let cmd = proto::HistorySyncMessage {
                    body: Some(HistBody::Clear(proto::HistoryClearCommand {
                        scope: proto::ClearScope::AllOwnDevices as i32,
                        clear_before_ms,
                        tombstone_id: tid,
                    })),
                };
                let _ = write_proto_frame(&mut send, StreamKind::HistorySync, &cmd).await;
                let _ = send.finish();
            });
        }
    }
}

fn advance_cursors(req: &mut proto::HistoryDeltaRequest, batch: &proto::HistoryDeltaBatch) {
    if let Some(s) = batch.sessions.last() {
        req.since_sessions_updated_at_ms = s.updated_at_ms;
        req.after_session_id.clone_from(&s.session_id);
    }
    if let Some(e) = batch.events.last() {
        req.since_events_updated_at_ms = e.updated_at_ms;
        req.after_event_id.clone_from(&e.event_id);
    }
    if let Some(t) = batch.tombstones.last() {
        req.since_tombstones_created_at_ms = t.created_at_ms;
        req.after_tombstone_id.clone_from(&t.tombstone_id);
    }
}
