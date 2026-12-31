//! Thin control-plane API exposed to Flutter via `flutter_rust_bridge` v2.
//!
//! Note: `flutter_rust_bridge_macros 2.13.0`'s `#[frb(...)]` proc-macro rebuilds
//! token groups without preserving spans, so every annotated item here stays a
//! thin one-line wrapper delegating to unannotated functions in `api_impl.rs`.

use flutter_rust_bridge::frb;

pub use crate::api_types::{
    LocalDeviceDto, NearbyPeerDto, OsKindDto, PairingStatusDto, PeerConnectionStateDto,
    PeerPermissionsDto, PeerRoleDto, PeerSummaryDto, PendingPairDto, PermissionItemDto,
    PermissionSnapshotDto, PinOfferDto, QrOfferDto, RuntimeSnapshotDto, SharedRootDto,
    StorageModeDto, TransportKindDto,
};
pub use crate::api_types_phase2::{
    ActiveTransferDto, ClipboardStatusDto, DirListingDto, FileEntryDto, FilePreviewRangeDto,
    KvmLayoutDto, KvmStatusDto, MeshSessionDto, RemoteRootDto, TransferHistoryItemDto,
};
pub use crate::api_types_phase3::{
    AudioHubStatusDto, AudioOutputTargetDto, ConnectedGamepadDto, GamepadHubStatusDto,
};
use crate::frb_generated::StreamSink;

/// Lightweight runtime health and version snapshot for the UI shell.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HealthStatus {
    /// Version of the `cc-core` crate.
    pub core_version: String,
    /// Wire protocol version from `cc-protocol`.
    pub protocol_version: u32,
    /// Target OS reported by `cc-platform`.
    pub platform_os: String,
    /// Active `rustls` crypto provider identifier.
    pub crypto_provider: String,
    /// Bundled SQLite version reported by `rusqlite`.
    pub sqlite_version: String,
    /// Overall scaffold health indicator (`"ok"`).
    pub status: String,
}

/// Returns the `cc-core` crate version synchronously.
#[frb(sync)]
#[must_use]
pub fn core_version() -> String {
    crate::api_impl::core_version_impl()
}

/// Returns a health check confirming `cc-core` crates and bundled SQLite are wired cleanly.
#[must_use]
pub fn health_check() -> HealthStatus {
    crate::api_impl::health_check_impl()
}

/// Starts or attaches to the global runtime and returns its initial control-plane snapshot.
pub async fn init_runtime(
    data_dir: String,
    default_name: String,
) -> Result<RuntimeSnapshotDto, String> {
    crate::api_impl::init_runtime_impl(data_dir, default_name).await
}

/// Returns the latest control-plane snapshot from the global runtime.
pub async fn get_snapshot() -> Result<RuntimeSnapshotDto, String> {
    crate::api_impl::get_snapshot_impl().await
}

/// Streams control-plane snapshots from the global runtime.
pub async fn watch_events(sink: StreamSink<RuntimeSnapshotDto>) -> Result<(), String> {
    crate::api_impl::watch_events_impl(|snap| sink.add(snap).is_ok()).await
}

/// Persists onboarding completion and initial device name.
pub fn complete_onboarding(name: String) -> Result<LocalDeviceDto, String> {
    crate::api_impl::complete_onboarding_impl(name)
}

/// Updates the local device display name.
pub fn set_display_name(name: String) -> Result<LocalDeviceDto, String> {
    crate::api_impl::set_display_name_impl(name)
}

/// Rotates the stored Ed25519 identity seed atomically and revokes existing pins.
pub fn regenerate_identity() -> Result<LocalDeviceDto, String> {
    crate::api_impl::regenerate_identity_impl()
}

/// Broadcasts an immediate discovery refresh snapshot.
pub fn refresh_discovery() -> Result<(), String> {
    crate::api_impl::refresh_discovery_impl()
}

/// Opens a 120 s QR pairing offer on the isolated pairing endpoint.
pub async fn start_qr_pairing() -> Result<QrOfferDto, String> {
    crate::api_impl::start_qr_pairing_impl().await
}

/// Opens a 90 s 6-digit PIN pairing offer on the isolated pairing endpoint.
pub async fn start_pin_pairing() -> Result<PinOfferDto, String> {
    crate::api_impl::start_pin_pairing_impl().await
}

/// Initiates QR pairing from a scanned or pasted `cc://pair/v1?` URI.
pub async fn join_qr_pairing(uri: String) -> Result<PendingPairDto, String> {
    crate::api_impl::join_qr_pairing_impl(uri).await
}

/// Initiates SPAKE2 6-digit PIN pairing against `addr`.
pub async fn join_pin_pairing(addr: String, pin: String) -> Result<PendingPairDto, String> {
    crate::api_impl::join_pin_pairing_impl(addr, pin).await
}

/// Resolves a pending mutual pairing using strictly the local role choice.
pub async fn confirm_pairing(
    request_id: String,
    accepted: bool,
    local_role: PeerRoleDto,
) -> Result<(), String> {
    crate::api_impl::confirm_pairing_impl(request_id, accepted, local_role).await
}

/// Cancels any active pairing session (local UI action only).
pub async fn cancel_pairing() -> Result<(), String> {
    crate::api_impl::cancel_pairing_impl().await
}

/// Updates local role and canonical permissions for a paired peer.
pub fn update_peer_permissions(
    peer_id_hex: String,
    role: PeerRoleDto,
    perms: PeerPermissionsDto,
) -> Result<PeerSummaryDto, String> {
    crate::api_impl::update_peer_permissions_impl(peer_id_hex, role, perms)
}

/// Replaces scoped shared-folder roots for a paired peer after strict path validation.
pub fn set_peer_shared_roots(
    peer_id_hex: String,
    roots: Vec<SharedRootDto>,
) -> Result<PeerSummaryDto, String> {
    crate::api_impl::set_peer_shared_roots_impl(peer_id_hex, roots)
}

/// Connects manually to an already-paired peer at `addr`.
pub async fn connect_peer_manual(addr: String) -> Result<String, String> {
    crate::api_impl::connect_peer_manual_impl(addr).await
}

/// Reconnects an already-paired peer using its persisted last-known LAN address.
pub async fn reconnect_peer(peer_id_hex: String) -> Result<String, String> {
    crate::api_impl::reconnect_peer_impl(peer_id_hex).await
}

/// Pings `peer_id_hex` over `CONTROL` and returns measured RTT in ms.
pub async fn ping_peer(peer_id_hex: String) -> Result<u32, String> {
    crate::api_impl::ping_peer_impl(peer_id_hex).await
}

/// Atomically revokes `peer_id_hex` from pin cache, active QUIC, and SQLite.
pub fn revoke_peer(peer_id_hex: String) -> Result<(), String> {
    crate::api_impl::revoke_peer_impl(peer_id_hex)
}

/// Returns the non-prompting OS permission readiness snapshot.
pub fn get_permissions() -> Result<PermissionSnapshotDto, String> {
    crate::api_impl::get_permissions_impl()
}

/// Opens the OS Settings pane for `target_id`.
pub fn open_permission_settings(target_id: String) -> Result<(), String> {
    crate::api_impl::open_permission_settings_impl(target_id)
}

/// Gracefully shuts down the global runtime.
pub fn shutdown_runtime() -> Result<(), String> {
    crate::api_impl::shutdown_runtime_impl()
}

// ---------- Phase 2 Control-Plane Wrappers ----------

pub async fn list_remote_roots(peer_id_hex: String) -> Result<Vec<RemoteRootDto>, String> {
    crate::api_phase2_files::list_remote_roots_impl(peer_id_hex).await
}

pub async fn list_remote_dir(
    peer_id_hex: String,
    root_id: String,
    rel_path: String,
    cursor: String,
) -> Result<DirListingDto, String> {
    crate::api_phase2_files::list_remote_dir_impl(peer_id_hex, root_id, rel_path, cursor).await
}

pub async fn read_remote_preview(
    peer_id_hex: String,
    root_id: String,
    rel_path: String,
    offset: u64,
    length: u32,
) -> Result<FilePreviewRangeDto, String> {
    crate::api_phase2_files::read_remote_preview_impl(
        peer_id_hex,
        root_id,
        rel_path,
        offset,
        length,
    )
    .await
}

pub async fn remote_mkdir(
    peer_id_hex: String,
    root_id: String,
    rel_path: String,
) -> Result<(), String> {
    crate::api_phase2_files::remote_mkdir_impl(peer_id_hex, root_id, rel_path).await
}

pub async fn remote_move(
    peer_id_hex: String,
    root_id: String,
    src_rel: String,
    dst_rel: String,
    policy: String,
) -> Result<(), String> {
    crate::api_phase2_files::remote_move_impl(peer_id_hex, root_id, src_rel, dst_rel, policy).await
}

pub async fn remote_copy(
    peer_id_hex: String,
    root_id: String,
    src_rel: String,
    dst_rel: String,
    policy: String,
) -> Result<(), String> {
    crate::api_phase2_files::remote_copy_impl(peer_id_hex, root_id, src_rel, dst_rel, policy).await
}

pub async fn remote_delete(
    peer_id_hex: String,
    root_id: String,
    rel_path: String,
    recursive: bool,
) -> Result<(), String> {
    crate::api_phase2_files::remote_delete_impl(peer_id_hex, root_id, rel_path, recursive).await
}

pub async fn start_upload(
    peer_id_hex: String,
    root_id: String,
    remote_dir: String,
    local_file_path: String,
    conflict_policy: String,
) -> Result<String, String> {
    crate::api_phase2_files::start_upload_impl(
        peer_id_hex,
        root_id,
        remote_dir,
        local_file_path,
        conflict_policy,
    )
    .await
}

pub async fn start_download(
    peer_id_hex: String,
    root_id: String,
    remote_path: String,
    local_dest_dir: Option<String>,
) -> Result<String, String> {
    crate::api_phase2_files::start_download_impl(peer_id_hex, root_id, remote_path, local_dest_dir)
        .await
}

pub fn pause_transfer(event_id: String) -> Result<bool, String> {
    crate::api_phase2_files::pause_transfer_impl(event_id)
}

pub async fn resume_transfer(event_id: String) -> Result<(), String> {
    crate::api_phase2_files::resume_transfer_impl(event_id).await
}

pub fn cancel_transfer(event_id: String) -> Result<bool, String> {
    crate::api_phase2_files::cancel_transfer_impl(event_id)
}

pub fn list_active_transfers() -> Result<Vec<ActiveTransferDto>, String> {
    crate::api_phase2_files::list_active_transfers_impl()
}

pub fn get_default_download_dir() -> Result<String, String> {
    crate::api_phase2_files::get_default_download_dir_impl()
}

pub fn set_default_download_dir(path: String) -> Result<String, String> {
    crate::api_phase2_files::set_default_download_dir_impl(path)
}

pub fn list_mesh_sessions(limit: u32) -> Result<Vec<MeshSessionDto>, String> {
    crate::api_phase2_history::list_mesh_sessions_impl(limit)
}

pub fn search_transfer_history(
    query: Option<String>,
    direction: Option<String>,
    status: Option<String>,
    peer_id_hex: Option<String>,
    limit: u32,
) -> Result<Vec<TransferHistoryItemDto>, String> {
    crate::api_phase2_history::search_transfer_history_impl(
        query,
        direction,
        status,
        peer_id_hex,
        limit,
    )
}

pub fn delete_history_event(event_id: String, all_own_devices: bool) -> Result<(), String> {
    crate::api_phase2_history::delete_history_event_impl(event_id, all_own_devices)
}

pub fn clear_history(all_own_devices: bool) -> Result<(), String> {
    crate::api_phase2_history::clear_history_impl(all_own_devices)
}

pub fn get_clipboard_status() -> Result<ClipboardStatusDto, String> {
    crate::api_phase2_clip_kvm::get_clipboard_status_impl()
}

pub fn set_clipboard_paused(paused: bool) -> Result<(), String> {
    crate::api_phase2_clip_kvm::set_clipboard_paused_impl(paused)
}

pub fn send_clipboard_now() -> Result<bool, String> {
    crate::api_phase2_clip_kvm::send_clipboard_now_impl()
}

pub fn get_kvm_status() -> Result<KvmStatusDto, String> {
    crate::api_phase2_clip_kvm::get_kvm_status_impl()
}

pub fn save_kvm_layout(layout: KvmLayoutDto) -> Result<KvmLayoutDto, String> {
    crate::api_phase2_clip_kvm::save_kvm_layout_impl(layout)
}

pub async fn set_kvm_focus(target_peer_hex: Option<String>) -> Result<(), String> {
    crate::api_phase2_clip_kvm::set_kvm_focus_impl(target_peer_hex).await
}

// ---------- Phase 3 Control-Plane Wrappers ----------

pub fn get_audio_hub_status() -> Result<AudioHubStatusDto, String> {
    crate::api_phase3::get_audio_hub_status_impl()
}

pub fn set_audio_outputs(
    local_enabled: bool,
    target_peer_hexes: Vec<String>,
) -> Result<AudioHubStatusDto, String> {
    crate::api_phase3::set_audio_outputs_impl(local_enabled, target_peer_hexes)
}

pub fn set_audio_peer_trim(peer_id_hex: String, trim_ms: i32) -> Result<AudioHubStatusDto, String> {
    crate::api_phase3::set_audio_peer_trim_impl(peer_id_hex, trim_ms)
}

pub fn set_audio_sync_delay(delay_ms: u32) -> Result<AudioHubStatusDto, String> {
    crate::api_phase3::set_audio_sync_delay_impl(delay_ms)
}

pub fn set_audio_source_pin(
    peer_id_hex: Option<String>,
    pinned: bool,
) -> Result<AudioHubStatusDto, String> {
    crate::api_phase3::set_audio_source_pin_impl(peer_id_hex, pinned)
}

pub async fn send_media_command(key: String) -> Result<(), String> {
    crate::api_phase3::send_media_command_impl(key).await
}

pub fn get_gamepad_hub_status() -> Result<GamepadHubStatusDto, String> {
    crate::api_phase3::get_gamepad_hub_status_impl()
}

pub fn set_gamepad_profile(profile: String) -> Result<GamepadHubStatusDto, String> {
    crate::api_phase3::set_gamepad_profile_impl(profile)
}

pub fn set_gamepad_kbm_preset(preset: String) -> Result<GamepadHubStatusDto, String> {
    crate::api_phase3::set_gamepad_kbm_preset_impl(preset)
}

pub async fn test_gamepad_rumble(peer_id_hex: String, pad_id: u8) -> Result<(), String> {
    crate::api_phase3::test_gamepad_rumble_impl(peer_id_hex, pad_id).await
}
