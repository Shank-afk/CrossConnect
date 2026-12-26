//! Flat control-plane DTOs shared between `cc-core` and `flutter_rust_bridge` v2.
//!
//! Boundary invariant: zero raw sockets, DER cert bytes, private keys, QR nonces,
//! clipboard payloads, or file transfer bytes ever cross this control-plane layer.
//! (`PinOfferDto.pin_grouped` intentionally crosses strictly for responder UI display.)

/// Operating system kind reported to the Flutter UI.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OsKindDto {
    Macos,
    Android,
    Windows,
    Linux,
    Unknown,
}

/// Locally selected trust role (`ADR-014`: `Guest` is always the default).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerRoleDto {
    Guest,
    Own,
}

/// Ordered per-peer storage permission mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StorageModeDto {
    Off,
    ReadOnly,
    ReadWrite,
}

/// Probable underlying transport kind for diagnostics (`ADR-009`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportKindDto {
    Lan,
    Hotspot,
    UsbTether,
    Loopback,
}

/// Live connection state of a paired peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerConnectionStateDto {
    Offline,
    Reconnecting,
    Online,
}

/// Scoped shared-folder root for a paired peer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SharedRootDto {
    pub root_id: String,
    pub label: String,
    pub abs_path: String,
    pub mode_override: Option<StorageModeDto>,
}

/// Canonical per-device permission toggles (`ADR-007`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerPermissionsDto {
    pub allow_kvm: bool,
    pub allow_mirror_extend: bool,
    pub storage_mode: StorageModeDto,
    pub allow_clipboard: bool,
    pub allow_audio_gamepad: bool,
    pub allow_sync_history: bool,
    pub remap_cmd_ctrl: bool,
    pub shared_roots: Vec<SharedRootDto>,
}

/// Summary card state for a paired peer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerSummaryDto {
    pub peer_id_hex: String,
    pub peer_id_short: String,
    pub display_name: String,
    pub os_kind: OsKindDto,
    pub role: PeerRoleDto,
    pub state: PeerConnectionStateDto,
    pub rtt_ms: Option<u32>,
    pub transport: Option<TransportKindDto>,
    pub cert_fingerprint_short: String,
    pub permissions: PeerPermissionsDto,
    pub last_seen_ms: Option<i64>,
}

/// Unauthenticated mDNS LAN peer hint (never trusted as identity).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NearbyPeerDto {
    pub peer_id_hint: String,
    pub display_name: String,
    pub os_kind: OsKindDto,
    pub addrs: Vec<String>,
    pub quic_port: u16,
    pub pairing_open: bool,
    /// Ephemeral `crossconnect-pair/1` UDP port (`pport` TXT key), present only when `pairing_open` is true.
    pub pair_port: Option<u16>,
}

/// Local device identity summary for onboarding & settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalDeviceDto {
    pub peer_id_hex: String,
    pub peer_id_short: String,
    pub display_name: String,
    pub os_kind: OsKindDto,
    pub quic_port: u16,
    pub onboarding_completed: bool,
    pub listen_addrs: Vec<String>,
    pub using_ephemeral_identity: bool,
}

/// Active QR pairing offer displayed by the responder UI (`120 s` TTL).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QrOfferDto {
    pub uri: String,
    pub expires_in_secs: u32,
    pub quic_port: u16,
    pub addrs: Vec<String>,
}

/// Active 6-digit PIN pairing offer displayed by the responder UI (`90 s` TTL).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PinOfferDto {
    pub pin_grouped: String,
    pub expires_in_secs: u32,
    pub attempts_remaining: u32,
    pub lockout_seconds: u32,
    /// Active `crossconnect-pair/1` UDP port for this PIN pairing window.
    pub quic_port: u16,
    /// Candidate local IP literals to display for manual `IP:port` entry.
    pub addrs: Vec<String>,
}

/// Pending mutual pairing confirmation awaiting explicit local user decision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingPairDto {
    pub request_id: String,
    pub peer_name: String,
    pub peer_os: OsKindDto,
    pub peer_id_short: String,
    pub cert_fingerprint_short: String,
    pub is_duplicate: bool,
    pub existing_name: Option<String>,
    pub default_role: PeerRoleDto,
}

/// Live responder pairing mode, countdown, and error state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PairingStatusDto {
    pub mode: String,
    pub expires_in_secs: u32,
    pub attempts_remaining: u32,
    pub lockout_seconds: u32,
    pub error_code: Option<String>,
    pub error_message: Option<String>,
}

/// Single OS permission item shown in the Permissions Wizard.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PermissionItemDto {
    pub id: String,
    pub label: String,
    pub status: String,
    pub required_phase: u8,
    pub explanation: String,
}

/// Complete host permission readiness snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PermissionSnapshotDto {
    pub platform: String,
    pub distribution_channel: String,
    pub items: Vec<PermissionItemDto>,
    pub notes: Vec<String>,
}

/// Full control-plane snapshot pushed to Flutter on state changes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuntimeSnapshotDto {
    pub local: LocalDeviceDto,
    pub nearby: Vec<NearbyPeerDto>,
    pub paired: Vec<PeerSummaryDto>,
    pub active_session_id: Option<String>,
    pub pairing: PairingStatusDto,
    pub pending_pair: Option<PendingPairDto>,
    pub permissions: PermissionSnapshotDto,
    pub discovery_warning: Option<String>,
}
