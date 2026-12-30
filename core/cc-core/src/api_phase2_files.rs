//! Unannotated Phase 2 storage, transfer, and history FRB v2 helpers.

use std::sync::Arc;

use cc_protocol::permissions::StorageMode;
use cc_protocol::wire::StreamKind;
use cc_protocol::wire::proto::{
    self, storage_request::Body as ReqBody, storage_response::Body as RespBody,
};

use crate::api_types_phase2::{
    ActiveTransferDto, DirListingDto, FileEntryDto, FilePreviewRangeDto, RemoteRootDto,
};
use crate::runtime::{CoreRuntime, global_runtime};
use crate::runtime_dto::storage_to_dto;

pub(crate) fn require_runtime() -> Result<Arc<CoreRuntime>, String> {
    global_runtime().ok_or_else(|| "runtime is not initialized".to_owned())
}

pub async fn list_remote_roots_impl(peer_id_hex: String) -> Result<Vec<RemoteRootDto>, String> {
    let rt = require_runtime()?;
    let resp = rt
        .send_storage_rpc(
            &peer_id_hex,
            StreamKind::StorageRpc,
            ReqBody::ListRoots(proto::ListRootsRequest {}),
        )
        .await?;
    let RespBody::Roots(r) = resp else {
        return Err("unexpected list_roots response".to_owned());
    };
    Ok(r.roots
        .into_iter()
        .map(|root| {
            let mode = StorageMode::from_proto(root.effective_mode());
            RemoteRootDto {
                root_id: root.root_id,
                label: root.label,
                effective_mode: storage_to_dto(mode),
            }
        })
        .collect())
}

pub async fn list_remote_dir_impl(
    peer_id_hex: String,
    root_id: String,
    rel_path: String,
    cursor: String,
) -> Result<DirListingDto, String> {
    let rt = require_runtime()?;
    let resp = rt
        .send_storage_rpc(
            &peer_id_hex,
            StreamKind::StorageRpc,
            ReqBody::ListDir(proto::ListDirRequest {
                root_id,
                relative_path: rel_path,
                cursor,
                page_size: 200,
            }),
        )
        .await?;
    let RespBody::Dir(dir) = resp else {
        return Err("unexpected list_dir response".to_owned());
    };
    Ok(DirListingDto {
        entries: dir
            .entries
            .into_iter()
            .map(|e| FileEntryDto {
                root_id: e.root_id,
                relative_path: e.relative_path,
                name: e.name,
                is_dir: e.is_dir,
                size_bytes: e.size_bytes,
                mime_type: e.mime_type,
                modified_at_ms: e.modified_at_ms,
            })
            .collect(),
        next_cursor: dir.next_cursor,
    })
}

pub async fn read_remote_preview_impl(
    peer_id_hex: String,
    root_id: String,
    rel_path: String,
    offset: u64,
    length: u32,
) -> Result<FilePreviewRangeDto, String> {
    let rt = require_runtime()?;
    let resp = rt
        .send_storage_rpc(
            &peer_id_hex,
            StreamKind::StorageRange,
            ReqBody::ReadRange(proto::ReadRangeRequest {
                root_id,
                relative_path: rel_path,
                offset,
                length,
            }),
        )
        .await?;
    let RespBody::Range(r) = resp else {
        return Err("unexpected read_range response".to_owned());
    };
    Ok(FilePreviewRangeDto {
        offset: r.offset,
        total_bytes: r.total_bytes,
        eof: r.eof,
        data: r.data,
    })
}

pub async fn remote_mkdir_impl(
    peer_id_hex: String,
    root_id: String,
    rel_path: String,
) -> Result<(), String> {
    let _ = require_runtime()?
        .send_storage_rpc(
            &peer_id_hex,
            StreamKind::StorageRpc,
            ReqBody::Mkdir(proto::MkdirRequest {
                root_id,
                relative_path: rel_path,
            }),
        )
        .await?;
    Ok(())
}

pub async fn remote_move_impl(
    peer_id_hex: String,
    root_id: String,
    src_rel: String,
    dst_rel: String,
    policy: String,
) -> Result<(), String> {
    let _ = require_runtime()?
        .send_storage_rpc(
            &peer_id_hex,
            StreamKind::StorageRpc,
            ReqBody::Move(proto::MoveRequest {
                root_id,
                src_rel,
                dst_rel,
                conflict: parse_conflict_policy(&policy) as i32,
            }),
        )
        .await?;
    Ok(())
}

pub async fn remote_copy_impl(
    peer_id_hex: String,
    root_id: String,
    src_rel: String,
    dst_rel: String,
    policy: String,
) -> Result<(), String> {
    let _ = require_runtime()?
        .send_storage_rpc(
            &peer_id_hex,
            StreamKind::StorageRpc,
            ReqBody::Copy(proto::CopyRequest {
                root_id,
                src_rel,
                dst_rel,
                conflict: parse_conflict_policy(&policy) as i32,
            }),
        )
        .await?;
    Ok(())
}

pub async fn remote_delete_impl(
    peer_id_hex: String,
    root_id: String,
    rel_path: String,
    recursive: bool,
) -> Result<(), String> {
    let _ = require_runtime()?
        .send_storage_rpc(
            &peer_id_hex,
            StreamKind::StorageRpc,
            ReqBody::Delete(proto::DeleteRequest {
                root_id,
                relative_path: rel_path,
                recursive,
            }),
        )
        .await?;
    Ok(())
}

pub async fn start_upload_impl(
    peer_id_hex: String,
    root_id: String,
    remote_dir: String,
    local_file_path: String,
    conflict_policy: String,
) -> Result<String, String> {
    require_runtime()?
        .start_upload(
            &peer_id_hex,
            &root_id,
            &remote_dir,
            &local_file_path,
            parse_conflict_policy(&conflict_policy),
        )
        .await
}

pub async fn start_download_impl(
    peer_id_hex: String,
    root_id: String,
    remote_path: String,
    local_dest_dir: Option<String>,
) -> Result<String, String> {
    require_runtime()?
        .start_download(
            &peer_id_hex,
            &root_id,
            &remote_path,
            local_dest_dir.as_deref(),
        )
        .await
}

pub fn pause_transfer_impl(event_id: String) -> Result<bool, String> {
    let rt = require_runtime()?;
    let ok = rt.transfer_mgr.request_pause(&event_id);
    rt.notify_changed();
    Ok(ok)
}

pub async fn resume_transfer_impl(event_id: String) -> Result<(), String> {
    require_runtime()?.resume_transfer(&event_id).await
}

pub fn cancel_transfer_impl(event_id: String) -> Result<bool, String> {
    let rt = require_runtime()?;
    let ok = rt.transfer_mgr.request_cancel(&event_id);
    rt.notify_changed();
    Ok(ok)
}

pub fn list_active_transfers_impl() -> Result<Vec<ActiveTransferDto>, String> {
    Ok(require_runtime()?
        .transfer_mgr
        .list_active()
        .into_iter()
        .map(|st| ActiveTransferDto {
            event_id: st.event_id,
            peer_id_hex: st.peer_id_hex,
            file_name: st.file_name,
            direction: dir_to_str(st.direction).to_owned(),
            status: status_to_str(st.status).to_owned(),
            bytes_transferred: st.bytes_transferred,
            total_bytes: st.total_bytes,
            bytes_per_sec: st.bytes_per_sec,
            error_message: st.error_message,
        })
        .collect())
}

pub fn get_default_download_dir_impl() -> Result<String, String> {
    Ok(require_runtime()?.default_download_dir_str())
}

pub fn set_default_download_dir_impl(path: String) -> Result<String, String> {
    require_runtime()?.set_default_download_dir(&path)
}

fn parse_conflict_policy(raw: &str) -> proto::ConflictPolicy {
    match raw.trim().to_ascii_lowercase().as_str() {
        "skip" => proto::ConflictPolicy::Skip,
        "overwrite" => proto::ConflictPolicy::Overwrite,
        _ => proto::ConflictPolicy::AutoRename,
    }
}

pub(crate) const fn dir_to_str(dir: proto::TransferDirection) -> &'static str {
    match dir {
        proto::TransferDirection::Upload => "upload",
        proto::TransferDirection::Download => "download",
        proto::TransferDirection::DeviceToDevice => "device_to_device",
        proto::TransferDirection::Unspecified => "unspecified",
    }
}

pub(crate) const fn status_to_str(st: proto::TransferStatus) -> &'static str {
    match st {
        proto::TransferStatus::Queued => "queued",
        proto::TransferStatus::InProgress => "in_progress",
        proto::TransferStatus::Paused => "paused",
        proto::TransferStatus::Completed => "completed",
        proto::TransferStatus::Failed => "failed",
        proto::TransferStatus::Cancelled => "cancelled",
        proto::TransferStatus::Unspecified => "unspecified",
    }
}
