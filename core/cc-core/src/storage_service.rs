//! Incoming `STORAGE_RPC` and `STORAGE_RANGE` stream handlers enforcing `authz` + `paths`.

use std::sync::Arc;

use cc_net::PeerConnection;
use cc_net::framing::{read_proto_frame, write_proto_frame};
use cc_platform::{LocalRoot, MAX_RANGE_READ_BYTES, StorageProvider};
use cc_protocol::identity::PeerId;
use cc_protocol::mime::guess_mime_type;
use cc_protocol::permissions::{StorageMode, StorageOp};
use cc_protocol::wire::StreamKind;
use cc_protocol::wire::proto::{
    self, storage_request::Body as ReqBody, storage_response::Body as RespBody,
};
use quinn::{RecvStream, SendStream};
use tracing::warn;

use crate::authz::{AuthzError, authorize_list_roots, authorize_storage_op};
use crate::runtime::CoreRuntime;
use crate::storage_service_xfer::{
    handle_copy, handle_delete, handle_download_init, handle_mkdir, handle_move,
    handle_upload_init, handle_upload_resume,
};

/// Default bulk transfer read/write chunk size (`64 KiB`).
pub const DEFAULT_CHUNK_SIZE: u32 = 65_536;

/// Serves one `StreamKind::StorageRpc` bidirectional stream (handles 1..N requests cleanly).
pub(crate) async fn handle_storage_rpc_stream(
    rt: Arc<CoreRuntime>,
    conn: PeerConnection,
    mut send: SendStream,
    mut recv: RecvStream,
) {
    let peer_id = conn.peer_id();
    while let Ok(req) =
        read_proto_frame::<proto::StorageRequest>(&mut recv, StreamKind::StorageRpc).await
    {
        let resp = dispatch_storage_req(&rt, &conn, peer_id, req).await;
        if write_proto_frame(&mut send, StreamKind::StorageRpc, &resp)
            .await
            .is_err()
        {
            break;
        }
    }
    let _ = send.finish();
}

/// Serves one `StreamKind::StorageRange` preview stream.
pub(crate) async fn handle_storage_range_stream(
    rt: Arc<CoreRuntime>,
    peer_id: PeerId,
    mut send: SendStream,
    mut recv: RecvStream,
) {
    while let Ok(req) =
        read_proto_frame::<proto::StorageRequest>(&mut recv, StreamKind::StorageRange).await
    {
        let resp = match req.body {
            Some(ReqBody::ReadRange(r)) => handle_read_range(&rt, peer_id, req.request_id, r).await,
            _ => err_resp(req.request_id, "INVALID_RANGE", "expected ReadRangeRequest"),
        };
        if write_proto_frame(&mut send, StreamKind::StorageRange, &resp)
            .await
            .is_err()
        {
            break;
        }
    }
    let _ = send.finish();
}

async fn dispatch_storage_req(
    rt: &Arc<CoreRuntime>,
    conn: &PeerConnection,
    peer_id: PeerId,
    req: proto::StorageRequest,
) -> proto::StorageResponse {
    let id = req.request_id;
    let Some(body) = req.body else {
        return err_resp(id, "INVALID_RANGE", "empty storage request");
    };
    match body {
        ReqBody::ListRoots(_) => handle_list_roots(rt, peer_id, id),
        ReqBody::ListDir(r) => handle_list_dir(rt, peer_id, id, r).await,
        ReqBody::Stat(r) => handle_stat(rt, peer_id, id, r).await,
        ReqBody::ReadRange(r) => handle_read_range(rt, peer_id, id, r).await,
        ReqBody::UploadInit(r) => handle_upload_init(rt, peer_id, id, r).await,
        ReqBody::UploadResume(r) => handle_upload_resume(rt, peer_id, id, r),
        ReqBody::DownloadInit(r) => handle_download_init(rt, conn, peer_id, id, r).await,
        ReqBody::Mkdir(r) => handle_mkdir(rt, peer_id, id, r).await,
        ReqBody::Move(r) => handle_move(rt, peer_id, id, r).await,
        ReqBody::Copy(r) => handle_copy(rt, peer_id, id, r).await,
        ReqBody::Delete(r) => handle_delete(rt, peer_id, id, r).await,
    }
}

fn handle_list_roots(rt: &CoreRuntime, peer_id: PeerId, req_id: u64) -> proto::StorageResponse {
    if let Err(err) = authorize_list_roots(&rt.store, peer_id) {
        return authz_err_resp(req_id, &err);
    }
    let Ok(Some(peer)) = rt.store.get_peer(peer_id) else {
        return err_resp(req_id, "PERMISSION_DENIED", "peer unavailable");
    };
    let roots = peer
        .shared_roots
        .into_iter()
        .filter_map(|r| {
            let eff = peer.permissions.effective_storage_mode(&r.root_id);
            (eff >= StorageMode::ReadOnly).then_some(proto::SharedRootInfo {
                root_id: r.root_id,
                label: r.label,
                effective_mode: eff.to_proto() as i32,
            })
        })
        .collect();
    proto::StorageResponse {
        request_id: req_id,
        body: Some(RespBody::Roots(proto::ListRootsResponse { roots })),
    }
}

async fn handle_list_dir(
    rt: &CoreRuntime,
    peer_id: PeerId,
    req_id: u64,
    req: proto::ListDirRequest,
) -> proto::StorageResponse {
    let (root, mode) = match resolve_authorized_root(rt, peer_id, &req.root_id, StorageOp::Read) {
        Ok(v) => v,
        Err(resp) => return with_id(req_id, *resp),
    };
    let storage = rt.storage.clone();
    let rel = req.relative_path;
    let res = tokio::task::spawn_blocking(move || storage.list_dir(&root, &rel, mode)).await;
    let entries = match res {
        Ok(Ok(v)) => v,
        Ok(Err(e)) => return platform_err_resp(req_id, &e),
        Err(_) => return err_resp(req_id, "NOT_FOUND", "storage worker failed"),
    };
    let page_size = usize::try_from(if req.page_size == 0 {
        200
    } else {
        req.page_size.min(500)
    })
    .unwrap_or(200);
    let filtered: Vec<_> = entries
        .into_iter()
        .filter(|e| {
            if req.cursor.is_empty() {
                return true;
            }
            let cur_key = parse_dir_cursor(&req.cursor);
            dir_sort_key(e.is_dir, &e.name) > cur_key
        })
        .collect();
    let has_more = filtered.len() > page_size;
    let page: Vec<_> = filtered.into_iter().take(page_size).collect();
    let next_cursor = if has_more {
        page.last()
            .map(|e| format!("{}:{}", if e.is_dir { 'd' } else { 'f' }, e.name))
            .unwrap_or_default()
    } else {
        String::new()
    };
    let root_id = req.root_id;
    let proto_entries = page
        .into_iter()
        .map(|e| proto::FileEntry {
            root_id: root_id.clone(),
            mime_type: if e.is_dir {
                "inode/directory".to_owned()
            } else {
                guess_mime_type(&e.name).to_owned()
            },
            relative_path: e.relative_path,
            name: e.name,
            is_dir: e.is_dir,
            size_bytes: e.size_bytes,
            modified_at_ms: e.modified_at_ms,
        })
        .collect();
    proto::StorageResponse {
        request_id: req_id,
        body: Some(RespBody::Dir(proto::ListDirResponse {
            entries: proto_entries,
            next_cursor,
        })),
    }
}

async fn handle_stat(
    rt: &CoreRuntime,
    peer_id: PeerId,
    req_id: u64,
    req: proto::StatRequest,
) -> proto::StorageResponse {
    let (root, _) = match resolve_authorized_root(rt, peer_id, &req.root_id, StorageOp::Read) {
        Ok(v) => v,
        Err(resp) => return with_id(req_id, *resp),
    };
    let storage = rt.storage.clone();
    let rel = req.relative_path;
    match tokio::task::spawn_blocking(move || storage.stat(&root, &rel)).await {
        Ok(Ok(e)) => proto::StorageResponse {
            request_id: req_id,
            body: Some(RespBody::Stat(proto::FileEntry {
                root_id: req.root_id,
                mime_type: if e.is_dir {
                    "inode/directory".to_owned()
                } else {
                    guess_mime_type(&e.name).to_owned()
                },
                relative_path: e.relative_path,
                name: e.name,
                is_dir: e.is_dir,
                size_bytes: e.size_bytes,
                modified_at_ms: e.modified_at_ms,
            })),
        },
        Ok(Err(e)) => platform_err_resp(req_id, &e),
        Err(_) => err_resp(req_id, "NOT_FOUND", "storage worker failed"),
    }
}

async fn handle_read_range(
    rt: &CoreRuntime,
    peer_id: PeerId,
    req_id: u64,
    req: proto::ReadRangeRequest,
) -> proto::StorageResponse {
    let (root, _) = match resolve_authorized_root(rt, peer_id, &req.root_id, StorageOp::Read) {
        Ok(v) => v,
        Err(resp) => return with_id(req_id, *resp),
    };
    let capped_len = req.length.min(MAX_RANGE_READ_BYTES);
    let storage = rt.storage.clone();
    let rel = req.relative_path;
    let offset = req.offset;
    let res = tokio::task::spawn_blocking(move || {
        let meta = storage.stat(&root, &rel)?;
        if meta.is_dir {
            return Err(cc_platform::PlatformError::Io(
                "cannot read directory".to_owned(),
            ));
        }
        let data = storage.read_range(&root, &rel, offset, capped_len)?;
        let eof = offset.saturating_add(data.len() as u64) >= meta.size_bytes;
        Ok((data, meta.size_bytes, eof))
    })
    .await;
    match res {
        Ok(Ok((data, total_bytes, eof))) => proto::StorageResponse {
            request_id: req_id,
            body: Some(RespBody::Range(proto::ReadRangeResponse {
                offset,
                data,
                total_bytes,
                eof,
            })),
        },
        Ok(Err(e)) => platform_err_resp(req_id, &e),
        Err(_) => err_resp(req_id, "INVALID_RANGE", "range worker failed"),
    }
}

pub(crate) fn resolve_authorized_root(
    rt: &CoreRuntime,
    peer_id: PeerId,
    root_id: &str,
    op: StorageOp,
) -> Result<(LocalRoot, StorageMode), Box<proto::StorageResponse>> {
    if let Err(err) = authorize_storage_op(&rt.store, peer_id, root_id, op) {
        return Err(Box::new(authz_err_resp(0, &err)));
    }
    let peer = rt
        .store
        .get_peer(peer_id)
        .ok()
        .flatten()
        .ok_or_else(|| Box::new(err_resp(0, "PERMISSION_DENIED", "peer unavailable")))?;
    let eff = peer.permissions.effective_storage_mode(root_id);
    let found = peer
        .shared_roots
        .into_iter()
        .find(|r| r.root_id == root_id)
        .ok_or_else(|| Box::new(err_resp(0, "PERMISSION_DENIED", "root not shared")))?;
    Ok((
        LocalRoot {
            root_id: found.root_id,
            label: found.label,
            abs_path: found.abs_path,
        },
        eff,
    ))
}

pub(crate) fn ok_resp(request_id: u64) -> proto::StorageResponse {
    proto::StorageResponse {
        request_id,
        body: Some(RespBody::Ok(proto::SimpleOk {})),
    }
}

pub(crate) fn err_resp(request_id: u64, code: &str, message: &str) -> proto::StorageResponse {
    warn!(
        subsystem = "storage",
        event = "rpc_error",
        "storage request rejected with code={code}"
    );
    proto::StorageResponse {
        request_id,
        body: Some(RespBody::Error(proto::StorageError {
            code: code.to_owned(),
            message: message.to_owned(),
        })),
    }
}

pub(crate) fn with_id(request_id: u64, mut resp: proto::StorageResponse) -> proto::StorageResponse {
    resp.request_id = request_id;
    resp
}

fn authz_err_resp(request_id: u64, err: &AuthzError) -> proto::StorageResponse {
    match err {
        AuthzError::Denied(cc_protocol::permissions::PermissionError::StorageDenied {
            op: StorageOp::Write,
            ..
        }) => err_resp(request_id, "READ_ONLY", "storage access is read-only"),
        _ => err_resp(request_id, "PERMISSION_DENIED", "storage permission denied"),
    }
}

fn dir_sort_key(is_dir: bool, name: &str) -> (u8, String, String) {
    (
        u8::from(!is_dir),
        name.to_ascii_lowercase(),
        name.to_owned(),
    )
}

fn parse_dir_cursor(raw: &str) -> (u8, String, String) {
    if let Some(rest) = raw.strip_prefix("d:") {
        (0, rest.to_ascii_lowercase(), rest.to_owned())
    } else if let Some(rest) = raw.strip_prefix("f:") {
        (1, rest.to_ascii_lowercase(), rest.to_owned())
    } else {
        (1, raw.to_ascii_lowercase(), raw.to_owned())
    }
}

pub(crate) fn platform_err_resp(
    request_id: u64,
    err: &cc_platform::PlatformError,
) -> proto::StorageResponse {
    match err {
        cc_platform::PlatformError::PermissionDenied(_) => {
            err_resp(request_id, "PATH_BLOCKED", "path blocked by policy")
        }
        cc_platform::PlatformError::Unavailable(_) => {
            err_resp(request_id, "NOT_FOUND", "path not found")
        }
        _ => err_resp(request_id, "INVALID_RANGE", "storage operation failed"),
    }
}
