//! Outbound `STORAGE_RPC`, `STORAGE_RANGE`, and resumable upload/download client flows.

use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use cc_net::framing::{read_proto_frame, with_timeout, write_proto_frame};
use cc_platform::{StorageProvider, default_download_dir};
use cc_protocol::identity::PeerId;
use cc_protocol::mime::guess_mime_type;
use cc_protocol::paths::sanitize_file_name;
use cc_protocol::wire::StreamKind;
use cc_protocol::wire::proto::{
    self, storage_request::Body as ReqBody, storage_response::Body as RespBody,
};
use sha2::{Digest, Sha256};

use crate::runtime::CoreRuntime;
use crate::runtime_identity::new_session_id;
use crate::store::{StoredTransferEvent, now_unix_ms};
use crate::transfer_bulk::stream_reader_over_bulk;
use crate::transfer_mgr::ActiveTransferState;

const RPC_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15);
pub(crate) const SETTING_DOWNLOAD_DIR: &str = "default_download_dir";

impl CoreRuntime {
    /// Returns the configured default local download directory.
    #[must_use]
    pub fn default_download_dir_str(&self) -> String {
        self.store
            .get_setting(SETTING_DOWNLOAD_DIR)
            .ok()
            .flatten()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| default_download_dir().to_string_lossy().into_owned())
    }

    /// Updates the configured default local download directory (validated existing/creatable).
    pub fn set_default_download_dir(&self, path: &str) -> Result<String, String> {
        let trimmed = path.trim();
        let candidate = Path::new(trimmed);
        if trimmed.is_empty() || trimmed.contains('\0') || !candidate.is_absolute() {
            return Err("download directory must be a non-empty absolute path".to_owned());
        }
        fs::create_dir_all(candidate).map_err(|e| format!("cannot create download dir: {e}"))?;
        let canonical = fs::canonicalize(candidate).unwrap_or_else(|_| candidate.to_path_buf());
        let saved = canonical.to_string_lossy().into_owned();
        self.store
            .set_setting(SETTING_DOWNLOAD_DIR, &saved)
            .map_err(|e| e.to_string())?;
        self.notify_changed();
        Ok(saved)
    }

    /// Sends one `StorageRequest` on `STORAGE_RPC` (or `STORAGE_RANGE`) and awaits reply.
    pub(crate) async fn send_storage_rpc(
        &self,
        peer_id_hex: &str,
        kind: StreamKind,
        body: ReqBody,
    ) -> Result<RespBody, String> {
        let peer_id = PeerId::from_hex(peer_id_hex).map_err(|e| e.to_string())?;
        let conn = self
            .get_live_conn_public(peer_id)
            .ok_or_else(|| "peer is offline".to_owned())?;
        let (mut send, mut recv) = conn
            .open_stream(kind)
            .await
            .map_err(|e| format!("failed to open storage stream: {e}"))?;
        let req = proto::StorageRequest {
            request_id: u64::try_from(now_unix_ms()).unwrap_or(1),
            body: Some(body),
        };
        write_proto_frame(&mut send, kind, &req)
            .await
            .map_err(|e| e.to_string())?;
        let resp: proto::StorageResponse =
            with_timeout(RPC_TIMEOUT, read_proto_frame(&mut recv, kind))
                .await
                .map_err(|e| e.to_string())?;
        let _ = send.finish();
        match resp.body {
            Some(RespBody::Error(err)) => Err(format!("{}: {}", err.code, err.message)),
            Some(other) => Ok(other),
            None => Err("empty storage response".to_owned()),
        }
    }

    /// Initiates a chunked resumable upload from `local_file_path` to `peer_id_hex`.
    pub async fn start_upload(
        self: &Arc<Self>,
        peer_id_hex: &str,
        root_id: &str,
        remote_dir: &str,
        local_file_path: &str,
        conflict_policy: proto::ConflictPolicy,
    ) -> Result<String, String> {
        let peer_id = PeerId::from_hex(peer_id_hex).map_err(|e| e.to_string())?;
        let local_path = PathBuf::from(local_file_path.trim());
        let meta =
            fs::metadata(&local_path).map_err(|e| format!("cannot inspect local file: {e}"))?;
        if !meta.is_file() {
            return Err("selected path is not a regular file".to_owned());
        }
        let file_name = local_path
            .file_name()
            .map(|n| sanitize_file_name(&n.to_string_lossy()))
            .ok_or_else(|| "local file missing filename".to_owned())?;
        let total_bytes = meta.len();
        let path_for_hash = local_path.clone();
        let digest = tokio::task::spawn_blocking(move || compute_sha256_file(&path_for_hash))
            .await
            .map_err(|_| "hash worker failed".to_owned())??;

        let event_id = new_session_id();
        let mime = guess_mime_type(&file_name).to_owned();
        let init_resp = self
            .send_storage_rpc(
                peer_id_hex,
                StreamKind::StorageRpc,
                ReqBody::UploadInit(proto::UploadInitRequest {
                    event_id: event_id.clone(),
                    root_id: root_id.to_owned(),
                    relative_dir: remote_dir.to_owned(),
                    file_name: file_name.clone(),
                    total_bytes,
                    mime_type: mime.clone(),
                    sha256: digest.to_vec(),
                    conflict_policy: conflict_policy as i32,
                }),
            )
            .await?;
        let RespBody::TransferInit(init) = init_resp else {
            return Err("unexpected upload init response".to_owned());
        };
        let now = now_unix_ms();
        let session_id = self.ensure_active_session_id(peer_id);
        let _ = self.store.upsert_transfer_event(&StoredTransferEvent {
            event_id: event_id.clone(),
            session_id,
            file_name: init.resolved_name.clone(),
            mime_type: mime,
            size_bytes: i64::try_from(total_bytes).unwrap_or(0),
            source_peer_id: self.peer_id(),
            dest_peer_id: peer_id,
            initiated_by_peer_id: self.peer_id(),
            direction: proto::TransferDirection::Upload,
            status: proto::TransferStatus::InProgress,
            started_at_ms: now,
            ended_at_ms: None,
            bytes_transferred: i64::try_from(init.resume_offset).unwrap_or(0),
            temp_part_path: None,
            updated_at_ms: now,
        });
        let (cancel, _pause) = self.transfer_mgr.register_active(ActiveTransferState {
            event_id: event_id.clone(),
            peer_id_hex: peer_id_hex.to_owned(),
            file_name: init.resolved_name,
            direction: proto::TransferDirection::Upload,
            status: proto::TransferStatus::InProgress,
            bytes_transferred: init.resume_offset,
            total_bytes,
            bytes_per_sec: 0,
            error_message: None,
            local_source_path: Some(local_path.to_string_lossy().into_owned()),
            remote_root_id: Some(root_id.to_owned()),
            remote_rel_path: Some(remote_dir.to_owned()),
            cancel_flag: Arc::new(AtomicBool::new(false)),
            pause_requested: Arc::new(AtomicBool::new(false)),
        });
        self.spawn_upload_sender(
            peer_id,
            event_id.clone(),
            local_path,
            init.resume_offset,
            total_bytes,
            cancel,
        );
        self.notify_changed();
        Ok(event_id)
    }

    pub(crate) fn spawn_upload_sender(
        self: &Arc<Self>,
        peer_id: PeerId,
        event_id: String,
        local_path: PathBuf,
        start_offset: u64,
        total_bytes: u64,
        cancel: Arc<AtomicBool>,
    ) {
        let rt = self.clone();
        self.tokio_handle.spawn(async move {
            let Some(conn) = rt.get_live_conn_public(peer_id) else {
                rt.transfer_mgr.mark_state(
                    &event_id,
                    proto::TransferStatus::Paused,
                    start_offset,
                    None,
                );
                rt.notify_changed();
                return;
            };
            let storage = rt.storage.clone();
            let parent = local_path
                .parent()
                .map_or_else(|| PathBuf::from("."), Path::to_path_buf);
            let leaf = local_path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            let root = cc_platform::LocalRoot {
                root_id: "upload_src".to_owned(),
                label: "Source".to_owned(),
                abs_path: parent.to_string_lossy().into_owned(),
            };
            let reader = match tokio::task::spawn_blocking(move || {
                storage.open_reader(&root, &leaf, start_offset)
            })
            .await
            {
                Ok(Ok(r)) => r,
                _ => {
                    rt.transfer_mgr.mark_state(
                        &event_id,
                        proto::TransferStatus::Failed,
                        start_offset,
                        Some("cannot read local file".to_owned()),
                    );
                    rt.notify_changed();
                    return;
                }
            };
            match stream_reader_over_bulk(
                &conn,
                event_id.clone(),
                start_offset,
                total_bytes,
                reader,
                Some((&rt, cancel.clone())),
            )
            .await
            {
                Ok(sent) => {
                    let paused = rt.transfer_mgr.get_active(&event_id).is_some_and(|s| {
                        s.pause_requested.load(std::sync::atomic::Ordering::Acquire)
                    });
                    let status = if sent >= total_bytes
                        && !cancel.load(std::sync::atomic::Ordering::Acquire)
                    {
                        proto::TransferStatus::Completed
                    } else if paused {
                        proto::TransferStatus::Paused
                    } else {
                        proto::TransferStatus::Cancelled
                    };
                    let now = now_unix_ms();
                    let _ = rt.store.update_transfer_progress(
                        &event_id,
                        status,
                        i64::try_from(sent).unwrap_or(0),
                        None,
                        (status != proto::TransferStatus::Paused).then_some(now),
                        now,
                    );
                    rt.transfer_mgr.mark_state(&event_id, status, sent, None);
                }
                Err(err) => {
                    let now = now_unix_ms();
                    let _ = rt.store.update_transfer_progress(
                        &event_id,
                        proto::TransferStatus::Paused,
                        i64::try_from(start_offset).unwrap_or(0),
                        None,
                        None,
                        now,
                    );
                    rt.transfer_mgr.mark_state(
                        &event_id,
                        proto::TransferStatus::Paused,
                        start_offset,
                        Some(err),
                    );
                }
            }
            rt.notify_changed();
        });
    }
}

fn compute_sha256_file(path: &Path) -> Result<[u8; 32], String> {
    let mut f = File::open(path).map_err(|e| format!("open file for hash failed: {e}"))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = f.read(&mut buf).map_err(|e| format!("read failed: {e}"))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher.finalize().into())
}
