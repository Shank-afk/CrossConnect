//! Isolated unidirectional `FILE_BULK` (`0x32`, priority `-10`) streaming handlers.

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Instant;

use cc_net::PeerConnection;
use cc_net::framing::{read_proto_frame, with_timeout, write_proto_frame};
use cc_platform::{ChunkReader, LocalRoot, StorageProvider};
use cc_protocol::identity::PeerId;
use cc_protocol::permissions::StorageOp;
use cc_protocol::wire::{StreamKind, proto};
use quinn::{RecvStream, VarInt};
use tracing::{debug, info, warn};

use crate::authz::authorize_storage_op;
use crate::history_sync_service::broadcast_history_delta_to_own_peers;
use crate::runtime::CoreRuntime;
use crate::store::now_unix_ms;
use crate::transfer_mgr::ActiveTransferState;

const BULK_BUF_BYTES: usize = 512 * 1024;
const BULK_READ_STEP: usize = 64 * 1024;

/// Serves an incoming `StreamKind::FileBulk` uni stream backed by a prior reservation.
pub(crate) async fn handle_incoming_file_bulk(
    rt: Arc<CoreRuntime>,
    peer_id: PeerId,
    mut recv: RecvStream,
) {
    let header = match with_timeout(
        std::time::Duration::from_secs(20),
        read_proto_frame::<proto::FileStreamHeader>(&mut recv, StreamKind::FileBulk),
    )
    .await
    {
        Ok(h) => h,
        Err(_) => {
            let _ = recv.stop(VarInt::from_u32(cc_protocol::ERR_PROTOCOL_VIOLATION));
            return;
        }
    };
    let expected_tail = match cc_protocol::wire::validate_file_bulk_tail(&header) {
        Ok(n) => n,
        Err(_) => {
            let _ = recv.stop(VarInt::from_u32(cc_protocol::ERR_PROTOCOL_VIOLATION));
            return;
        }
    };
    let Some(res) = rt
        .transfer_mgr
        .get_reservation_for_peer(&header.event_id, peer_id)
    else {
        warn!(
            subsystem = "storage",
            event = "bulk_unreserved_denied",
            peer_id = %peer_id.short_hex(),
            "rejected unreserved FILE_BULK stream"
        );
        let _ = recv.stop(VarInt::from_u32(cc_protocol::ERR_PROTOCOL_VIOLATION));
        return;
    };
    if res.direction == proto::TransferDirection::Upload
        && authorize_storage_op(&rt.store, peer_id, &res.root_id, StorageOp::Write).is_err()
    {
        rt.transfer_mgr.remove_reservation(&res.event_id);
        let _ = recv.stop(VarInt::from_u32(cc_protocol::ERR_PROTOCOL_VIOLATION));
        return;
    }
    if header.total_bytes != res.total_bytes || header.start_offset > res.total_bytes {
        let _ = recv.stop(VarInt::from_u32(cc_protocol::ERR_PROTOCOL_VIOLATION));
        return;
    }

    let (cancel_flag, pause_flag) = rt.transfer_mgr.register_active(ActiveTransferState {
        event_id: res.event_id.clone(),
        peer_id_hex: peer_id.to_hex(),
        file_name: res.resolved_name.clone(),
        direction: res.direction,
        status: proto::TransferStatus::InProgress,
        bytes_transferred: header.start_offset,
        total_bytes: res.total_bytes,
        bytes_per_sec: 0,
        error_message: None,
        local_source_path: None,
        remote_root_id: (!res.root_id.is_empty()).then(|| res.root_id.clone()),
        remote_rel_path: res.remote_rel_path.clone(),
        cancel_flag: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        pause_requested: Arc::new(std::sync::atomic::AtomicBool::new(false)),
    });

    let storage = rt.storage.clone();
    let part = res.part_path.clone();
    let final_p = res.final_path.clone();
    let start_off = header.start_offset;
    let sha = res.expected_sha256;
    let mut writer = match tokio::task::spawn_blocking(move || {
        storage.open_writer_part(&part, &final_p, start_off, sha)
    })
    .await
    {
        Ok(Ok(w)) => w,
        _ => {
            finish_failed(&rt, &res.event_id, start_off, "cannot open target file");
            return;
        }
    };

    let mut remaining = expected_tail;
    let mut received = start_off;
    let mut batch = Vec::with_capacity(BULK_BUF_BYTES);
    let mut step_buf = vec![0u8; BULK_READ_STEP];
    let started = Instant::now();
    let mut aborted = false;

    while remaining > 0 && !aborted {
        if cancel_flag.load(Ordering::Acquire) {
            aborted = true;
            break;
        }
        // Coalesce multiple QUIC reads into one 512 KiB disk write so mobile threads
        // keep draining the UDP socket without blocking every 64 KiB.
        batch.clear();
        while remaining > 0 && batch.len() < BULK_BUF_BYTES {
            if cancel_flag.load(Ordering::Acquire) {
                aborted = true;
                break;
            }
            let space = (BULK_BUF_BYTES - batch.len()).min(step_buf.len());
            let want = usize::try_from(remaining.min(space as u64)).unwrap_or(space);
            match recv.read(&mut step_buf[..want]).await {
                Ok(Some(n)) if n > 0 => {
                    batch.extend_from_slice(&step_buf[..n]);
                    remaining -= n as u64;
                }
                _ => {
                    aborted = true;
                    break;
                }
            }
        }
        if !batch.is_empty() {
            let chunk_len = batch.len() as u64;
            let to_write = batch;
            let write_res = tokio::task::spawn_blocking(move || {
                writer.write_chunk(&to_write)?;
                Ok::<_, cc_platform::PlatformError>((writer, to_write))
            })
            .await;
            match write_res {
                Ok(Ok((w, reused))) => {
                    writer = w;
                    batch = reused;
                }
                _ => {
                    finish_failed(&rt, &res.event_id, received, "disk write error");
                    return;
                }
            }
            received += chunk_len;
            let elapsed = started.elapsed().as_secs_f64().max(0.05);
            let rate = ((received - start_off) as f64 / elapsed) as u64;
            if rt
                .transfer_mgr
                .update_progress(&res.event_id, received, rate)
            {
                rt.notify_changed();
            }
        }
    }

    if aborted {
        let paused = pause_flag.load(Ordering::Acquire) || !cancel_flag.load(Ordering::Acquire);
        let flushed =
            tokio::task::spawn_blocking(move || writer.flush_partial().unwrap_or(received))
                .await
                .unwrap_or(received);
        let now = now_unix_ms();
        let next_status = if paused {
            proto::TransferStatus::Paused
        } else {
            rt.transfer_mgr.remove_reservation(&res.event_id);
            let _ = std::fs::remove_file(&res.part_path);
            proto::TransferStatus::Cancelled
        };
        let temp_str = if paused {
            Some(res.part_path.to_string_lossy().into_owned())
        } else {
            None
        };
        let _ = rt.store.update_transfer_progress(
            &res.event_id,
            next_status,
            i64::try_from(flushed).unwrap_or(0),
            temp_str.as_deref(),
            (!paused).then_some(now),
            now,
        );
        rt.transfer_mgr
            .mark_state(&res.event_id, next_status, flushed, None);
        rt.notify_changed();
        return;
    }

    let finalize_res = tokio::task::spawn_blocking(move || writer.finalize()).await;
    let now = now_unix_ms();
    match finalize_res {
        Ok(Ok(())) => {
            rt.transfer_mgr.remove_reservation(&res.event_id);
            let _ = rt.store.update_transfer_progress(
                &res.event_id,
                proto::TransferStatus::Completed,
                i64::try_from(res.total_bytes).unwrap_or(0),
                None,
                Some(now),
                now,
            );
            rt.transfer_mgr.mark_state(
                &res.event_id,
                proto::TransferStatus::Completed,
                res.total_bytes,
                None,
            );
            info!(
                subsystem = "storage",
                event = "bulk_transfer_completed",
                peer_id = %peer_id.short_hex(),
                "completed FILE_BULK receive"
            );
            rt.notify_changed();
            broadcast_history_delta_to_own_peers(rt.clone());
        }
        _ => {
            rt.transfer_mgr.remove_reservation(&res.event_id);
            finish_failed(
                &rt,
                &res.event_id,
                received,
                "integrity verification failed",
            );
        }
    }
}

/// Streams a file from local storage over a background uni `FILE_BULK` stream.
pub(crate) fn spawn_outbound_file_bulk(
    rt: Arc<CoreRuntime>,
    conn: PeerConnection,
    event_id: String,
    root_id: String,
    relative_path: String,
    start_offset: u64,
    total_bytes: u64,
) {
    let handle = rt.tokio_handle.clone();
    handle.spawn(async move {
        if authorize_storage_op(&rt.store, conn.peer_id(), &root_id, StorageOp::Read).is_err() {
            return;
        }
        let Ok(Some(peer)) = rt.store.get_peer(conn.peer_id()) else {
            return;
        };
        let Some(root_row) = peer.shared_roots.into_iter().find(|r| r.root_id == root_id) else {
            return;
        };
        let root = LocalRoot {
            root_id: root_row.root_id,
            label: root_row.label,
            abs_path: root_row.abs_path,
        };
        let storage = rt.storage.clone();
        let reader = match tokio::task::spawn_blocking(move || {
            storage.open_reader(&root, &relative_path, start_offset)
        })
        .await
        {
            Ok(Ok(r)) => r,
            _ => return,
        };
        if let Err(err) =
            stream_reader_over_bulk(&conn, event_id, start_offset, total_bytes, reader, None).await
        {
            warn!(
                subsystem = "storage",
                event = "outbound_bulk_failed",
                peer_id = %conn.peer_id().short_hex(),
                "outbound FILE_BULK failed: {err}"
            );
        }
    });
}

/// Shared sender loop used for both outbound uploads and remote-requested downloads.
pub(crate) async fn stream_reader_over_bulk(
    conn: &PeerConnection,
    event_id: String,
    start_offset: u64,
    total_bytes: u64,
    mut reader: Box<dyn ChunkReader>,
    progress: Option<(&CoreRuntime, Arc<std::sync::atomic::AtomicBool>)>,
) -> Result<u64, String> {
    let mut send = conn
        .open_uni_file_bulk()
        .await
        .map_err(|e| format!("open FILE_BULK failed: {e}"))?;
    let header = proto::FileStreamHeader {
        event_id: event_id.clone(),
        start_offset,
        total_bytes,
    };
    write_proto_frame(&mut send, StreamKind::FileBulk, &header)
        .await
        .map_err(|e| format!("write FileStreamHeader failed: {e}"))?;
    let mut sent = start_offset;
    let mut read_buf = vec![0u8; BULK_BUF_BYTES];
    let started = Instant::now();
    let mut last_log = started;
    while sent < total_bytes {
        if let Some((_, ref cancel)) = progress
            && cancel.load(Ordering::Acquire)
        {
            let _ = send.reset(VarInt::from_u32(0));
            return Ok(sent);
        }
        read_buf.resize(BULK_BUF_BYTES, 0);
        let buf_in = read_buf;
        let chunk_res = tokio::task::spawn_blocking(move || {
            let mut buf = buf_in;
            let n = reader.read_chunk(&mut buf)?;
            Ok::<_, cc_platform::PlatformError>((reader, buf, n))
        })
        .await;
        let (next_reader, data, n) = match chunk_res {
            Ok(Ok(v)) => v,
            _ => return Err("local file read failed".to_owned()),
        };
        reader = next_reader;
        if n == 0 {
            break;
        }
        send.write_all(&data[..n])
            .await
            .map_err(|e| format!("bulk write failed: {e}"))?;
        read_buf = data;
        sent += n as u64;
        let elapsed = started.elapsed().as_secs_f64().max(0.05);
        let rate = ((sent - start_offset) as f64 / elapsed) as u64;
        if last_log.elapsed() >= std::time::Duration::from_secs(3) {
            let s = conn.connection().stats().path;
            debug!(
                subsystem = "storage",
                event = "bulk_send_stats",
                peer_id = %conn.peer_id().short_hex(),
                bytes_per_sec = rate,
                rtt_ms = u64::try_from(s.rtt.as_millis()).unwrap_or(u64::MAX),
                cwnd = s.cwnd,
                lost_packets = s.lost_packets,
                congestion_events = s.congestion_events,
                mtu = u64::from(s.current_mtu),
                sent_packets = s.sent_packets,
                "FILE_BULK send stats"
            );
            last_log = Instant::now();
        }
        if let Some((rt, _)) = progress
            && rt.transfer_mgr.update_progress(&event_id, sent, rate)
        {
            rt.notify_changed();
        }
    }
    let _ = send.finish();
    Ok(sent)
}

fn finish_failed(rt: &CoreRuntime, event_id: &str, bytes: u64, msg: &str) {
    rt.transfer_mgr.remove_reservation(event_id);
    let now = now_unix_ms();
    let _ = rt.store.update_transfer_progress(
        event_id,
        proto::TransferStatus::Failed,
        i64::try_from(bytes).unwrap_or(0),
        None,
        Some(now),
        now,
    );
    rt.transfer_mgr.mark_state(
        event_id,
        proto::TransferStatus::Failed,
        bytes,
        Some(msg.to_owned()),
    );
    rt.notify_changed();
}
