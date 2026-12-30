//! Outbound `start_download` and `resume_transfer` flows (split from `storage_client.rs`).

use std::collections::BTreeSet;
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use cc_protocol::identity::PeerId;
use cc_protocol::mime::{ConflictResolution, guess_mime_type, resolve_conflict_name};
use cc_protocol::wire::StreamKind;
use cc_protocol::wire::proto::{
    self, storage_request::Body as ReqBody, storage_response::Body as RespBody,
};

use crate::runtime::CoreRuntime;
use crate::runtime_identity::new_session_id;
use crate::store::{StoredTransferEvent, now_unix_ms};
use crate::transfer_mgr::PendingBulkTransfer;

impl CoreRuntime {
    /// Initiates a chunked resumable download from `peer_id_hex` into `local_dest_dir`.
    pub async fn start_download(
        self: &Arc<Self>,
        peer_id_hex: &str,
        root_id: &str,
        remote_path: &str,
        local_dest_dir: Option<&str>,
    ) -> Result<String, String> {
        let peer_id = PeerId::from_hex(peer_id_hex).map_err(|e| e.to_string())?;
        let dest_dir = local_dest_dir.filter(|s| !s.trim().is_empty()).map_or_else(
            || PathBuf::from(self.default_download_dir_str()),
            PathBuf::from,
        );
        fs::create_dir_all(&dest_dir).map_err(|e| format!("cannot create download dir: {e}"))?;
        let stat_resp = self
            .send_storage_rpc(
                peer_id_hex,
                StreamKind::StorageRpc,
                ReqBody::Stat(proto::StatRequest {
                    root_id: root_id.to_owned(),
                    relative_path: remote_path.to_owned(),
                }),
            )
            .await?;
        let RespBody::Stat(entry) = stat_resp else {
            return Err("unexpected stat response".to_owned());
        };
        if entry.is_dir {
            return Err("folder download is not supported yet; pick individual files".to_owned());
        }
        let existing: BTreeSet<String> = fs::read_dir(&dest_dir)
            .ok()
            .into_iter()
            .flatten()
            .filter_map(|e| e.ok().map(|x| x.file_name().to_string_lossy().into_owned()))
            .collect();
        let resolved_name = match resolve_conflict_name(
            &existing,
            &entry.name,
            proto::ConflictPolicy::AutoRename,
        ) {
            ConflictResolution::UseName(n) | ConflictResolution::Skip(n) => n,
        };
        let event_id = new_session_id();
        let final_path = dest_dir.join(&resolved_name);
        let part_path = dest_dir.join(format!(".{event_id}.ccpart"));
        let now = now_unix_ms();
        let session_id = self.ensure_active_session_id(peer_id);
        let mime = if entry.mime_type.is_empty() {
            guess_mime_type(&resolved_name).to_owned()
        } else {
            entry.mime_type
        };
        let _ = self.store.upsert_transfer_event(&StoredTransferEvent {
            event_id: event_id.clone(),
            session_id: session_id.clone(),
            file_name: resolved_name.clone(),
            mime_type: mime.clone(),
            size_bytes: i64::try_from(entry.size_bytes).unwrap_or(0),
            source_peer_id: peer_id,
            dest_peer_id: self.peer_id(),
            initiated_by_peer_id: self.peer_id(),
            direction: proto::TransferDirection::Download,
            status: proto::TransferStatus::Queued,
            started_at_ms: now,
            ended_at_ms: None,
            bytes_transferred: 0,
            temp_part_path: Some(part_path.to_string_lossy().into_owned()),
            updated_at_ms: now,
        });
        self.transfer_mgr.insert_reservation(PendingBulkTransfer {
            event_id: event_id.clone(),
            peer_id,
            root_id: root_id.to_owned(),
            remote_rel_path: Some(remote_path.to_owned()),
            resolved_name,
            part_path,
            final_path,
            resume_offset: 0,
            total_bytes: entry.size_bytes,
            expected_sha256: None,
            session_id,
            direction: proto::TransferDirection::Download,
            initiated_by: self.peer_id(),
            source_peer_id: peer_id,
            dest_peer_id: self.peer_id(),
            mime_type: mime,
            started_at_ms: now,
        });
        let rpc_res = self
            .send_storage_rpc(
                peer_id_hex,
                StreamKind::StorageRpc,
                ReqBody::DownloadInit(proto::DownloadInitRequest {
                    event_id: event_id.clone(),
                    root_id: root_id.to_owned(),
                    relative_path: remote_path.to_owned(),
                    offset: 0,
                }),
            )
            .await;
        if let Err(err) = rpc_res {
            self.transfer_mgr.remove_reservation(&event_id);
            let _ = self.store.update_transfer_progress(
                &event_id,
                proto::TransferStatus::Failed,
                0,
                None,
                Some(now_unix_ms()),
                now_unix_ms(),
            );
            return Err(err);
        }
        self.notify_changed();
        Ok(event_id)
    }

    /// Resumes a paused upload or download from its authoritative on-disk offset.
    pub async fn resume_transfer(self: &Arc<Self>, event_id: &str) -> Result<(), String> {
        let Some(state) = self.transfer_mgr.get_active(event_id) else {
            return Err("transfer not found or not resumable".to_owned());
        };
        let peer_id = PeerId::from_hex(&state.peer_id_hex).map_err(|e| e.to_string())?;
        if state.direction == proto::TransferDirection::Upload
            && let Some(src_path) = state.local_source_path.clone()
        {
            let resp = self
                .send_storage_rpc(
                    &state.peer_id_hex,
                    StreamKind::StorageRpc,
                    ReqBody::UploadResume(proto::UploadResumeRequest {
                        event_id: event_id.to_owned(),
                        expected_offset: state.bytes_transferred,
                    }),
                )
                .await?;
            let RespBody::TransferInit(init) = resp else {
                return Err("unexpected upload resume response".to_owned());
            };
            state.cancel_flag.store(false, Ordering::Release);
            state.pause_requested.store(false, Ordering::Release);
            self.spawn_upload_sender(
                peer_id,
                event_id.to_owned(),
                PathBuf::from(src_path),
                init.resume_offset,
                state.total_bytes,
                state.cancel_flag,
            );
            return Ok(());
        }
        let Some(res) = self
            .transfer_mgr
            .get_reservation_for_peer(event_id, peer_id)
        else {
            return Err("no paused download reservation found".to_owned());
        };
        let on_disk = fs::metadata(&res.part_path)
            .map(|m| m.len())
            .unwrap_or(0)
            .min(res.total_bytes);
        let rel = res
            .remote_rel_path
            .or(state.remote_rel_path)
            .unwrap_or_default();
        let _ = self
            .send_storage_rpc(
                &state.peer_id_hex,
                StreamKind::StorageRpc,
                ReqBody::DownloadInit(proto::DownloadInitRequest {
                    event_id: event_id.to_owned(),
                    root_id: res.root_id,
                    relative_path: rel,
                    offset: on_disk,
                }),
            )
            .await?;
        Ok(())
    }
}
