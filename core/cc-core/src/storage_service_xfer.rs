//! Inbound `UploadInit`, `UploadResume`, and `DownloadInit` reservation handlers.

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::Arc;

use cc_net::PeerConnection;
use cc_platform::{LocalRoot, StorageCopyRequest, StorageMutation, StorageProvider};
use cc_protocol::identity::PeerId;
use cc_protocol::mime::{ConflictResolution, guess_mime_type, resolve_conflict_name};
use cc_protocol::paths::{validate_file_name, validate_relative_path};
use cc_protocol::permissions::StorageOp;
use cc_protocol::wire::proto::{self, storage_response::Body as RespBody};

use crate::authz::authorize_storage_op;
use crate::runtime::CoreRuntime;
use crate::storage_service::{
    DEFAULT_CHUNK_SIZE, err_resp, ok_resp, platform_err_resp, resolve_authorized_root, with_id,
};
use crate::store::{StoredTransferEvent, now_unix_ms};
use crate::transfer_bulk::spawn_outbound_file_bulk;
use crate::transfer_mgr::PendingBulkTransfer;

pub(crate) async fn handle_upload_init(
    rt: &Arc<CoreRuntime>,
    peer_id: PeerId,
    req_id: u64,
    req: proto::UploadInitRequest,
) -> proto::StorageResponse {
    let (root, mode) = match resolve_authorized_root(rt, peer_id, &req.root_id, StorageOp::Write) {
        Ok(v) => v,
        Err(resp) => return with_id(req_id, *resp),
    };
    if !is_valid_event_id(&req.event_id) {
        return err_resp(req_id, "INVALID_RANGE", "invalid event_id");
    }
    if validate_file_name(&req.file_name).is_err()
        || validate_relative_path(&req.relative_dir).is_err()
    {
        return err_resp(req_id, "PATH_BLOCKED", "destination path blocked");
    }
    let expected_sha256 = if req.sha256.is_empty() {
        None
    } else if req.sha256.len() == 32 {
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&req.sha256);
        Some(arr)
    } else {
        return err_resp(req_id, "INVALID_RANGE", "sha256 must be 32 bytes");
    };
    let policy = req.conflict_policy();
    let storage = rt.storage.clone();
    let rel_dir = req.relative_dir.clone();
    let req_name = req.file_name.clone();
    let ev_id = req.event_id.clone();
    let prep = tokio::task::spawn_blocking(move || {
        let existing: BTreeSet<String> = storage
            .list_dir(&root, &rel_dir, mode)?
            .into_iter()
            .map(|e| e.name)
            .collect();
        let resolved_name = match resolve_conflict_name(&existing, &req_name, policy) {
            ConflictResolution::UseName(n) => n,
            ConflictResolution::Skip(_) => {
                return Err(cc_platform::PlatformError::Unavailable(
                    "CONFLICT".to_owned(),
                ));
            }
        };
        let target_rel = if rel_dir.is_empty() {
            resolved_name.clone()
        } else {
            format!("{rel_dir}/{resolved_name}")
        };
        let final_path = storage.resolve_dest(&root, &target_rel)?;
        let part_name = format!(".{ev_id}.ccpart");
        let part_path = final_path
            .parent()
            .map_or_else(|| PathBuf::from(&part_name), |p| p.join(&part_name));
        Ok((resolved_name, part_path, final_path))
    })
    .await;
    let (resolved_name, part_path, final_path) = match prep {
        Ok(Ok(v)) => v,
        Ok(Err(cc_platform::PlatformError::Unavailable(c))) if c == "CONFLICT" => {
            return err_resp(req_id, "CONFLICT", "file exists and policy is skip");
        }
        Ok(Err(e)) => return platform_err_resp(req_id, &e),
        Err(_) => return err_resp(req_id, "NOT_FOUND", "upload init worker failed"),
    };
    let now = now_unix_ms();
    let session_id = rt.ensure_active_session_id(peer_id);
    let mime = if req.mime_type.trim().is_empty() {
        guess_mime_type(&resolved_name).to_owned()
    } else {
        cc_protocol::mime::sanitize_mime_type(&req.mime_type)
    };
    let part_path_str = part_path.to_string_lossy().into_owned();
    if let Ok(Some(existing)) = rt.store.get_transfer_event(&req.event_id)
        && existing.source_peer_id != peer_id
    {
        return err_resp(req_id, "CONFLICT", "event_id owned by another peer");
    }
    let inserted = rt.transfer_mgr.insert_reservation(PendingBulkTransfer {
        event_id: req.event_id.clone(),
        peer_id,
        root_id: req.root_id,
        remote_rel_path: None,
        resolved_name: resolved_name.clone(),
        part_path,
        final_path,
        resume_offset: 0,
        total_bytes: req.total_bytes,
        expected_sha256,
        session_id: session_id.clone(),
        direction: proto::TransferDirection::Upload,
        initiated_by: peer_id,
        source_peer_id: peer_id,
        dest_peer_id: rt.peer_id(),
        mime_type: mime.clone(),
        started_at_ms: now,
    });
    if !inserted {
        return err_resp(req_id, "CONFLICT", "event_id owned by another peer");
    }
    let _ = rt.store.upsert_transfer_event(&StoredTransferEvent {
        event_id: req.event_id.clone(),
        session_id,
        file_name: resolved_name.clone(),
        mime_type: mime,
        size_bytes: i64::try_from(req.total_bytes).unwrap_or(0),
        source_peer_id: peer_id,
        dest_peer_id: rt.peer_id(),
        initiated_by_peer_id: peer_id,
        direction: proto::TransferDirection::Upload,
        status: proto::TransferStatus::Queued,
        started_at_ms: now,
        ended_at_ms: None,
        bytes_transferred: 0,
        temp_part_path: Some(part_path_str),
        updated_at_ms: now,
    });
    proto::StorageResponse {
        request_id: req_id,
        body: Some(RespBody::TransferInit(proto::TransferInitResponse {
            event_id: req.event_id,
            resolved_name,
            resume_offset: 0,
            chunk_size: DEFAULT_CHUNK_SIZE,
        })),
    }
}

pub(crate) fn handle_upload_resume(
    rt: &CoreRuntime,
    peer_id: PeerId,
    req_id: u64,
    req: proto::UploadResumeRequest,
) -> proto::StorageResponse {
    let Some(res) = rt
        .transfer_mgr
        .get_reservation_for_peer(&req.event_id, peer_id)
    else {
        return err_resp(req_id, "NOT_FOUND", "no resumable upload reservation");
    };
    if authorize_storage_op(&rt.store, peer_id, &res.root_id, StorageOp::Write).is_err() {
        return err_resp(
            req_id,
            "PERMISSION_DENIED",
            "storage write permission revoked",
        );
    }
    let on_disk = std::fs::metadata(&res.part_path)
        .map(|m| m.len())
        .unwrap_or(0)
        .min(res.total_bytes);
    rt.transfer_mgr
        .update_reservation_offset(&req.event_id, peer_id, on_disk);
    proto::StorageResponse {
        request_id: req_id,
        body: Some(RespBody::TransferInit(proto::TransferInitResponse {
            event_id: res.event_id,
            resolved_name: res.resolved_name,
            resume_offset: on_disk,
            chunk_size: DEFAULT_CHUNK_SIZE,
        })),
    }
}

pub(crate) async fn handle_download_init(
    rt: &Arc<CoreRuntime>,
    conn: &PeerConnection,
    peer_id: PeerId,
    req_id: u64,
    req: proto::DownloadInitRequest,
) -> proto::StorageResponse {
    let (root, _) = match resolve_authorized_root(rt, peer_id, &req.root_id, StorageOp::Read) {
        Ok(v) => v,
        Err(resp) => return with_id(req_id, *resp),
    };
    let storage = rt.storage.clone();
    let rel = req.relative_path.clone();
    let entry = match tokio::task::spawn_blocking(move || storage.stat(&root, &rel)).await {
        Ok(Ok(e)) if !e.is_dir => e,
        Ok(Ok(_)) => return err_resp(req_id, "INVALID_RANGE", "cannot download directory"),
        Ok(Err(e)) => return platform_err_resp(req_id, &e),
        Err(_) => return err_resp(req_id, "NOT_FOUND", "stat worker failed"),
    };
    if req.offset > entry.size_bytes {
        return err_resp(req_id, "INVALID_RANGE", "offset exceeds file size");
    }
    spawn_outbound_file_bulk(
        rt.clone(),
        conn.clone(),
        req.event_id.clone(),
        req.root_id,
        req.relative_path,
        req.offset,
        entry.size_bytes,
    );
    proto::StorageResponse {
        request_id: req_id,
        body: Some(RespBody::TransferInit(proto::TransferInitResponse {
            event_id: req.event_id,
            resolved_name: entry.name,
            resume_offset: req.offset,
            chunk_size: DEFAULT_CHUNK_SIZE,
        })),
    }
}

pub(crate) async fn handle_mkdir(
    rt: &CoreRuntime,
    peer_id: PeerId,
    req_id: u64,
    req: proto::MkdirRequest,
) -> proto::StorageResponse {
    mutate_common(rt, peer_id, req_id, &req.root_id, |root| {
        StorageMutation::Mkdir {
            root,
            relative_path: req.relative_path,
        }
    })
    .await
}

pub(crate) async fn handle_move(
    rt: &CoreRuntime,
    peer_id: PeerId,
    req_id: u64,
    req: proto::MoveRequest,
) -> proto::StorageResponse {
    let policy = req.conflict();
    let (root, mode) = match resolve_authorized_root(rt, peer_id, &req.root_id, StorageOp::Write) {
        Ok(v) => v,
        Err(resp) => return with_id(req_id, *resp),
    };
    let storage = rt.storage.clone();
    let res = tokio::task::spawn_blocking(move || {
        let dst = resolve_dest_conflict(&storage, &root, &req.dst_rel, mode, policy)?;
        match dst {
            None => Ok(()),
            Some(dst_rel) => storage.mutate(
                StorageMutation::Move {
                    root,
                    src_rel: req.src_rel,
                    dst_rel,
                },
                mode,
            ),
        }
    })
    .await;
    match res {
        Ok(Ok(())) => ok_resp(req_id),
        Ok(Err(e)) => platform_err_resp(req_id, &e),
        Err(_) => err_resp(req_id, "NOT_FOUND", "move worker failed"),
    }
}

pub(crate) async fn handle_copy(
    rt: &CoreRuntime,
    peer_id: PeerId,
    req_id: u64,
    req: proto::CopyRequest,
) -> proto::StorageResponse {
    let policy = req.conflict();
    let (root, mode) = match resolve_authorized_root(rt, peer_id, &req.root_id, StorageOp::Write) {
        Ok(v) => v,
        Err(resp) => return with_id(req_id, *resp),
    };
    let storage = rt.storage.clone();
    let res = tokio::task::spawn_blocking(move || {
        let dst = resolve_dest_conflict(&storage, &root, &req.dst_rel, mode, policy)?;
        match dst {
            None => Ok(()),
            Some(dst_rel) => storage.copy_entry(
                StorageCopyRequest {
                    root: &root,
                    src_rel: &req.src_rel,
                    dst_rel: &dst_rel,
                },
                mode,
            ),
        }
    })
    .await;
    match res {
        Ok(Ok(())) => ok_resp(req_id),
        Ok(Err(e)) => platform_err_resp(req_id, &e),
        Err(_) => err_resp(req_id, "NOT_FOUND", "copy worker failed"),
    }
}

fn resolve_dest_conflict(
    storage: &cc_platform::FsStorageProvider,
    root: &LocalRoot,
    dst_rel: &str,
    mode: cc_protocol::permissions::StorageMode,
    policy: proto::ConflictPolicy,
) -> cc_platform::PlatformResult<Option<String>> {
    let segs = validate_relative_path(dst_rel)
        .map_err(|_| cc_platform::PlatformError::PermissionDenied("invalid destination"))?;
    let Some((leaf, parent)) = segs.split_last() else {
        return Err(cc_platform::PlatformError::PermissionDenied(
            "destination required",
        ));
    };
    let parent_rel = parent.join("/");
    let existing: BTreeSet<String> = storage
        .list_dir(root, &parent_rel, mode)?
        .into_iter()
        .map(|e| e.name)
        .collect();
    match resolve_conflict_name(&existing, leaf, policy) {
        ConflictResolution::Skip(_) => Ok(None),
        ConflictResolution::UseName(name) => Ok(Some(if parent_rel.is_empty() {
            name
        } else {
            format!("{parent_rel}/{name}")
        })),
    }
}

fn is_valid_event_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

pub(crate) async fn handle_delete(
    rt: &CoreRuntime,
    peer_id: PeerId,
    req_id: u64,
    req: proto::DeleteRequest,
) -> proto::StorageResponse {
    mutate_common(rt, peer_id, req_id, &req.root_id, |root| {
        StorageMutation::Delete {
            root,
            relative_path: req.relative_path,
            recursive: req.recursive,
        }
    })
    .await
}

async fn mutate_common(
    rt: &CoreRuntime,
    peer_id: PeerId,
    req_id: u64,
    root_id: &str,
    build: impl FnOnce(LocalRoot) -> StorageMutation,
) -> proto::StorageResponse {
    let (root, mode) = match resolve_authorized_root(rt, peer_id, root_id, StorageOp::Write) {
        Ok(v) => v,
        Err(resp) => return with_id(req_id, *resp),
    };
    let op = build(root);
    let storage = rt.storage.clone();
    match tokio::task::spawn_blocking(move || storage.mutate(op, mode)).await {
        Ok(Ok(())) => ok_resp(req_id),
        Ok(Err(e)) => platform_err_resp(req_id, &e),
        Err(_) => err_resp(req_id, "NOT_FOUND", "storage mutation worker failed"),
    }
}
