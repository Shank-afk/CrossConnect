//! Unannotated implementation functions backing `api.rs` thin FRB v2 wrappers.
//!
//! Keeping logic out of `#[frb(...)]`-annotated items ensures Clippy lints
//! (`unwrap_used`/`expect_used`) check every line accurately on FRB `2.13.0`.

use std::sync::Arc;

use crate::api::HealthStatus;
use crate::api_types::{
    LocalDeviceDto, PeerPermissionsDto, PeerRoleDto, PeerSummaryDto, PendingPairDto,
    PermissionSnapshotDto, PinOfferDto, QrOfferDto, RuntimeSnapshotDto, SharedRootDto,
};
use crate::runtime::{
    CoreRuntime, global_runtime, init_global_runtime, permission_snapshot_dto,
    shutdown_global_runtime,
};
use crate::runtime_addr::parse_manual_socket_addr;

pub(crate) fn core_version_impl() -> String {
    env!("CARGO_PKG_VERSION").to_owned()
}

pub(crate) fn health_check_impl() -> HealthStatus {
    HealthStatus {
        core_version: core_version_impl(),
        protocol_version: cc_protocol::PROTOCOL_VERSION,
        platform_os: cc_platform::target_os_name().to_owned(),
        crypto_provider: cc_net::crypto_provider_name().to_owned(),
        sqlite_version: rusqlite::version().to_owned(),
        status: "ok".to_owned(),
    }
}

fn require_runtime() -> Result<Arc<CoreRuntime>, String> {
    global_runtime().ok_or_else(|| "runtime is not initialized".to_owned())
}

/// Starts or attaches to the global runtime and returns its initial control-plane snapshot.
pub async fn init_runtime_impl(
    data_dir: String,
    default_name: String,
) -> Result<RuntimeSnapshotDto, String> {
    let rt = init_global_runtime(&data_dir, &default_name)?;
    rt.snapshot().await
}

/// Returns the latest control-plane snapshot from the global runtime.
pub async fn get_snapshot_impl() -> Result<RuntimeSnapshotDto, String> {
    require_runtime()?.snapshot().await
}

/// Updates the local device display name.
pub fn set_display_name_impl(name: String) -> Result<LocalDeviceDto, String> {
    require_runtime()?.set_display_name(&name)
}

/// Persists onboarding completion and initial device name.
pub fn complete_onboarding_impl(name: String) -> Result<LocalDeviceDto, String> {
    require_runtime()?.complete_onboarding(&name)
}

/// Rotates the stored Ed25519 identity seed and revokes existing pins.
pub fn regenerate_identity_impl() -> Result<LocalDeviceDto, String> {
    require_runtime()?.regenerate_identity_seed()
}

/// Broadcasts an immediate discovery refresh snapshot.
pub fn refresh_discovery_impl() -> Result<(), String> {
    require_runtime()?.refresh_discovery();
    Ok(())
}

/// Opens a 120 s QR pairing offer on the isolated pairing endpoint.
pub async fn start_qr_pairing_impl() -> Result<QrOfferDto, String> {
    require_runtime()?.start_qr_pairing().await
}

/// Opens a 90 s 6-digit PIN pairing offer on the isolated pairing endpoint.
pub async fn start_pin_pairing_impl() -> Result<PinOfferDto, String> {
    require_runtime()?.start_pin_pairing().await
}

/// Initiates QR pairing from a scanned or pasted `cc://pair/v1?` URI.
pub async fn join_qr_pairing_impl(uri: String) -> Result<PendingPairDto, String> {
    require_runtime()?.join_qr_pairing(&uri).await
}

/// Initiates SPAKE2 6-digit PIN pairing against `addr`.
pub async fn join_pin_pairing_impl(addr: String, pin: String) -> Result<PendingPairDto, String> {
    require_runtime()?.join_pin_pairing(&addr, &pin).await
}

/// Resolves a pending mutual pairing using strictly the local role choice.
pub async fn confirm_pairing_impl(
    request_id: String,
    accepted: bool,
    local_role: PeerRoleDto,
) -> Result<(), String> {
    require_runtime()?
        .confirm_pairing(&request_id, accepted, local_role)
        .await
}

/// Cancels any active pairing session (local UI action only).
pub async fn cancel_pairing_impl() -> Result<(), String> {
    require_runtime()?.cancel_pairing().await;
    Ok(())
}

/// Updates local role and canonical permissions for a paired peer.
pub fn update_peer_permissions_impl(
    peer_id_hex: String,
    role: PeerRoleDto,
    perms: PeerPermissionsDto,
) -> Result<PeerSummaryDto, String> {
    require_runtime()?.update_peer_permissions(&peer_id_hex, role, perms)
}

/// Replaces scoped shared-folder roots for a paired peer.
pub fn set_peer_shared_roots_impl(
    peer_id_hex: String,
    roots: Vec<SharedRootDto>,
) -> Result<PeerSummaryDto, String> {
    require_runtime()?.set_peer_shared_roots(&peer_id_hex, roots)
}

/// Connects manually to an already-paired peer at `addr`.
pub async fn connect_peer_manual_impl(addr: String) -> Result<String, String> {
    let sock = parse_manual_socket_addr(&addr)?;
    let peer_id = require_runtime()?.connect_peer(sock).await?;
    Ok(peer_id.to_hex())
}

/// Reconnects an already-paired peer using its persisted last-known LAN address.
pub async fn reconnect_peer_impl(peer_id_hex: String) -> Result<String, String> {
    require_runtime()?.reconnect_peer(&peer_id_hex).await
}

/// Pings `peer_id_hex` over `CONTROL` and returns measured RTT in ms.
pub async fn ping_peer_impl(peer_id_hex: String) -> Result<u32, String> {
    require_runtime()?.ping_peer(&peer_id_hex).await
}

/// Atomically revokes `peer_id_hex` from pin cache, active QUIC, and SQLite.
pub fn revoke_peer_impl(peer_id_hex: String) -> Result<(), String> {
    require_runtime()?.revoke_peer(&peer_id_hex)
}

/// Returns the non-prompting OS permission readiness snapshot.
pub fn get_permissions_impl() -> Result<PermissionSnapshotDto, String> {
    Ok(permission_snapshot_dto())
}

/// Opens the OS Settings pane for `target_id`.
pub fn open_permission_settings_impl(target_id: String) -> Result<(), String> {
    CoreRuntime::open_permission_settings(&target_id)
}

/// Streams control-plane snapshots through `emit` until it returns `false` or shuts down.
pub async fn watch_events_impl<F>(mut emit: F) -> Result<(), String>
where
    F: FnMut(RuntimeSnapshotDto) -> bool,
{
    let rt = require_runtime()?;
    let mut rx = rt.subscribe();
    let mut shutdown_rx = rt.subscribe_shutdown();
    if *shutdown_rx.borrow() {
        return Ok(());
    }
    let initial = rt.snapshot().await?;
    if *shutdown_rx.borrow() || !emit(initial) {
        return Ok(());
    }
    loop {
        if *shutdown_rx.borrow() {
            break;
        }
        tokio::select! {
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    break;
                }
            }
            recv = rx.recv() => match recv {
                Ok(()) | Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                    if let Ok(snap) = rt.snapshot().await
                        && !*shutdown_rx.borrow()
                        && !emit(snap)
                    {
                        break;
                    }
                }
                Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
            }
        }
    }
    Ok(())
}

/// Gracefully shuts down the global runtime.
pub fn shutdown_runtime_impl() -> Result<(), String> {
    shutdown_global_runtime();
    Ok(())
}
