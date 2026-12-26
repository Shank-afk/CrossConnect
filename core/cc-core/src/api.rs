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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn health_check_reports_expected_metadata() {
        let status = health_check();
        assert_eq!(status.core_version, env!("CARGO_PKG_VERSION"));
        assert_eq!(status.protocol_version, cc_protocol::PROTOCOL_VERSION);
        assert_eq!(status.crypto_provider, "ring");
        assert!(!status.platform_os.is_empty());
        assert!(!status.sqlite_version.is_empty());
        assert_eq!(status.status, "ok");
    }
}
