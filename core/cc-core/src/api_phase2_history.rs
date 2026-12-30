//! Unannotated Phase 2 Mesh Session history FRB v2 helpers.

use cc_protocol::identity::PeerId;
use cc_protocol::wire::proto;

use crate::api_phase2_files::{dir_to_str, require_runtime, status_to_str};
use crate::api_types_phase2::{MeshSessionDto, TransferHistoryItemDto};
use crate::history_sync_service::{broadcast_history_clear, broadcast_history_delta_to_own_peers};
use crate::runtime_identity::new_session_id;
use crate::store::{HistoryFilter, now_unix_ms};

pub fn list_mesh_sessions_impl(limit: u32) -> Result<Vec<MeshSessionDto>, String> {
    Ok(require_runtime()?
        .store
        .list_mesh_sessions(limit)
        .map_err(|e| e.to_string())?
        .into_iter()
        .map(|s| MeshSessionDto {
            session_id: s.session_id,
            started_at_ms: s.started_at_ms,
            ended_at_ms: s.ended_at_ms,
            origin_peer_short: s.origin_peer_id.display_short(),
            participant_count: u32::try_from(s.participants.len()).unwrap_or(u32::MAX),
        })
        .collect())
}

pub fn search_transfer_history_impl(
    query: Option<String>,
    direction: Option<String>,
    status: Option<String>,
    peer_id_hex: Option<String>,
    limit: u32,
) -> Result<Vec<TransferHistoryItemDto>, String> {
    let peer_id = peer_id_hex
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .map(PeerId::from_hex)
        .transpose()
        .map_err(|e| e.to_string())?;
    let filter = HistoryFilter {
        file_name_query: query,
        peer_id,
        direction: direction.as_deref().and_then(parse_direction),
        status: status.as_deref().and_then(parse_status),
        session_id: None,
        limit,
    };
    Ok(require_runtime()?
        .store
        .search_transfer_events(&filter)
        .map_err(|e| e.to_string())?
        .into_iter()
        .map(|ev| TransferHistoryItemDto {
            event_id: ev.event_id,
            session_id: ev.session_id,
            file_name: ev.file_name,
            mime_type: ev.mime_type,
            size_bytes: u64::try_from(ev.size_bytes).unwrap_or(0),
            source_peer_short: ev.source_peer_id.display_short(),
            dest_peer_short: ev.dest_peer_id.display_short(),
            initiated_by_short: ev.initiated_by_peer_id.display_short(),
            direction: dir_to_str(ev.direction).to_owned(),
            status: status_to_str(ev.status).to_owned(),
            started_at_ms: ev.started_at_ms,
            ended_at_ms: ev.ended_at_ms,
            bytes_transferred: u64::try_from(ev.bytes_transferred).unwrap_or(0),
        })
        .collect())
}

pub fn delete_history_event_impl(event_id: String, all_own_devices: bool) -> Result<(), String> {
    let rt = require_runtime()?;
    let scope = if all_own_devices {
        proto::ClearScope::AllOwnDevices
    } else {
        proto::ClearScope::ThisDevice
    };
    let res = rt
        .store
        .delete_event(&event_id, scope, &new_session_id(), now_unix_ms())
        .map_err(|e| e.to_string())?;
    if res.should_broadcast {
        broadcast_history_delta_to_own_peers(rt.clone());
    }
    rt.notify_changed();
    Ok(())
}

pub fn clear_history_impl(all_own_devices: bool) -> Result<(), String> {
    let rt = require_runtime()?;
    let now = now_unix_ms();
    let scope = if all_own_devices {
        proto::ClearScope::AllOwnDevices
    } else {
        proto::ClearScope::ThisDevice
    };
    let res = rt
        .store
        .clear_history(scope, now, &new_session_id(), now)
        .map_err(|e| e.to_string())?;
    if res.should_broadcast {
        broadcast_history_clear(rt.clone(), now, res.tombstone_id);
    }
    rt.notify_changed();
    Ok(())
}

fn parse_direction(raw: &str) -> Option<proto::TransferDirection> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "upload" => Some(proto::TransferDirection::Upload),
        "download" => Some(proto::TransferDirection::Download),
        "device_to_device" => Some(proto::TransferDirection::DeviceToDevice),
        _ => None,
    }
}

fn parse_status(raw: &str) -> Option<proto::TransferStatus> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "queued" => Some(proto::TransferStatus::Queued),
        "in_progress" => Some(proto::TransferStatus::InProgress),
        "paused" => Some(proto::TransferStatus::Paused),
        "completed" => Some(proto::TransferStatus::Completed),
        "failed" => Some(proto::TransferStatus::Failed),
        "cancelled" => Some(proto::TransferStatus::Cancelled),
        _ => None,
    }
}
