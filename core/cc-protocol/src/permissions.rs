//! Canonical peer roles, permission flags, and pure authorization checks.

use crate::wire::{DatagramKind, MAX_CLIPBOARD_TOTAL_BYTES, StreamKind, proto};

/// Trust classification selected locally for each paired peer.
///
/// Security invariant: `PairConfirm.assigned_role` is strictly informational and
/// must NEVER be passed here to elevate a peer's local trust role.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PeerRole {
    /// Least-privilege default for guests (all capabilities off; `Sync History` forced false).
    Guest,
    /// Personal trusted device owned by the user.
    Own,
}

impl PeerRole {
    /// Converts a wire `proto::PeerRole` when explicitly non-unspecified.
    #[must_use]
    pub const fn from_proto(value: proto::PeerRole) -> Option<Self> {
        match value {
            proto::PeerRole::Guest => Some(Self::Guest),
            proto::PeerRole::Own => Some(Self::Own),
            proto::PeerRole::Unspecified => None,
        }
    }

    /// Converts to the canonical wire `proto::PeerRole`.
    #[must_use]
    pub const fn to_proto(self) -> proto::PeerRole {
        match self {
            Self::Guest => proto::PeerRole::Guest,
            Self::Own => proto::PeerRole::Own,
        }
    }
}

/// Ordered per-peer storage access level (`Off < ReadOnly < ReadWrite`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum StorageMode {
    /// No storage browsing or transfer access.
    Off = 0,
    /// Browsing, stat, range preview, and downloads allowed.
    ReadOnly = 1,
    /// Full access including upload, mkdir, move, copy, and delete.
    ReadWrite = 2,
}

impl StorageMode {
    /// Converts from wire `proto::StorageMode`.
    #[must_use]
    pub const fn from_proto(value: proto::StorageMode) -> Self {
        match value {
            proto::StorageMode::Off => Self::Off,
            proto::StorageMode::ReadOnly => Self::ReadOnly,
            proto::StorageMode::ReadWrite => Self::ReadWrite,
        }
    }

    /// Converts to wire `proto::StorageMode`.
    #[must_use]
    pub const fn to_proto(self) -> proto::StorageMode {
        match self {
            Self::Off => proto::StorageMode::Off,
            Self::ReadOnly => proto::StorageMode::ReadOnly,
            Self::ReadWrite => proto::StorageMode::ReadWrite,
        }
    }
}

/// Per-root scope rule restricting a peer's storage access.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SharedRootRule {
    /// Stable root identifier advertised in `SharedRootInfo.root_id`.
    pub root_id: String,
    /// Optional cap narrower than the peer's top-level `storage_mode`.
    pub mode_override: Option<StorageMode>,
}

/// Storage operation classification for authorization checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StorageOp {
    /// Read-only operations (`ListDir`, `Stat`, `ReadRange`, `Download`).
    Read,
    /// Mutating operations (`Upload`, `Mkdir`, `Move`, `Copy`, `Delete`).
    Write,
}

/// Canonical per-peer permissions enforced on the receiving peer inside Rust core.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerPermissions {
    pub allow_kvm: bool,
    pub allow_mirror_extend: bool,
    pub storage_mode: StorageMode,
    pub allow_clipboard: bool,
    pub allow_audio_gamepad: bool,
    pub allow_sync_history: bool,
    pub remap_cmd_ctrl: bool,
    pub shared_roots: Vec<SharedRootRule>,
}

impl PeerPermissions {
    /// Returns the default least-privilege or own-device permissions for a local `role`.
    #[must_use]
    pub const fn default_for_local_role(role: PeerRole) -> Self {
        match role {
            PeerRole::Guest => Self {
                allow_kvm: false,
                allow_mirror_extend: false,
                storage_mode: StorageMode::Off,
                allow_clipboard: false,
                allow_audio_gamepad: false,
                allow_sync_history: false,
                remap_cmd_ctrl: false,
                shared_roots: Vec::new(),
            },
            PeerRole::Own => Self {
                allow_kvm: true,
                allow_mirror_extend: true,
                storage_mode: StorageMode::ReadWrite,
                allow_clipboard: true,
                allow_audio_gamepad: true,
                allow_sync_history: true,
                remap_cmd_ctrl: false,
                shared_roots: Vec::new(),
            },
        }
    }

    /// Forces role invariants: `Guest` peers can never have `allow_sync_history == true`.
    #[must_use]
    pub fn normalized_for_role(mut self, role: PeerRole) -> Self {
        if role == PeerRole::Guest {
            self.allow_sync_history = false;
        }
        self
    }

    /// Constructs permissions from wire `proto::PeerPermissions`, enforcing role invariants.
    #[must_use]
    pub fn from_proto(
        role: PeerRole,
        wire: &proto::PeerPermissions,
        shared_roots: Vec<SharedRootRule>,
    ) -> Self {
        Self {
            allow_kvm: wire.allow_kvm,
            allow_mirror_extend: wire.allow_mirror_extend,
            storage_mode: StorageMode::from_proto(wire.storage_mode()),
            allow_clipboard: wire.allow_clipboard,
            allow_audio_gamepad: wire.allow_audio_gamepad,
            allow_sync_history: wire.allow_sync_history,
            remap_cmd_ctrl: wire.remap_cmd_ctrl,
            shared_roots,
        }
        .normalized_for_role(role)
    }

    /// Converts to wire `proto::PeerPermissions`, enforcing `Guest` history restriction.
    #[must_use]
    pub fn to_proto(&self, role: PeerRole) -> proto::PeerPermissions {
        proto::PeerPermissions {
            allow_kvm: self.allow_kvm,
            allow_mirror_extend: self.allow_mirror_extend,
            storage_mode: self.storage_mode.to_proto() as i32,
            allow_clipboard: self.allow_clipboard,
            allow_audio_gamepad: self.allow_audio_gamepad,
            allow_sync_history: role == PeerRole::Own && self.allow_sync_history,
            remap_cmd_ctrl: self.remap_cmd_ctrl,
        }
    }

    /// Computes effective access for `root_id` as `min(self.storage_mode, root.mode_override)`.
    ///
    /// Returns [`StorageMode::Off`] if `root_id` is not explicitly granted in `shared_roots`.
    #[must_use]
    pub fn effective_storage_mode(&self, root_id: &str) -> StorageMode {
        if self.storage_mode == StorageMode::Off {
            return StorageMode::Off;
        }
        let Some(rule) = self.shared_roots.iter().find(|r| r.root_id == root_id) else {
            return StorageMode::Off;
        };
        match rule.mode_override {
            Some(override_mode) => self.storage_mode.min(override_mode),
            None => self.storage_mode,
        }
    }
}

/// Errors produced when a peer lacks permission for an incoming request or packet.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PermissionError {
    /// Requested capability toggle is disabled for this peer.
    #[error("permission denied for capability: {0}")]
    Denied(&'static str),

    /// Storage root is not shared with this peer or access mode is insufficient.
    #[error("storage access denied for root '{root_id}' ({op:?})")]
    StorageDenied {
        /// Requested root identifier.
        root_id: String,
        /// Operation kind attempted.
        op: StorageOp,
    },

    /// `HISTORY_SYNC` attempted with a `Guest` peer or with `allow_sync_history == false`.
    #[error("history sync forbidden for peer role {0:?}")]
    HistorySyncForbidden(PeerRole),

    /// Clipboard item was marked concealed/transient (never transmitted or stored).
    #[error("concealed clipboard item must never be synced")]
    ConcealedClipboardBlocked,

    /// Clipboard item exceeded the 16 MiB cap.
    #[error("clipboard item size {0} exceeds 16 MiB limit")]
    ClipboardTooLarge(u64),

    /// `StreamKind::Pairing` is rejected on authenticated `crossconnect/1` sessions.
    #[error("pairing stream is only allowed on ALPN crossconnect-pair/1")]
    PairingStreamNotAllowed,
}

impl PermissionError {
    /// Returns a static non-sensitive error code safe for structured logs.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::Denied(_) => "PERMISSION_DENIED",
            Self::StorageDenied { .. } => "STORAGE_DENIED",
            Self::HistorySyncForbidden(_) => "HISTORY_SYNC_FORBIDDEN",
            Self::ConcealedClipboardBlocked => "CONCEALED_CLIPBOARD_BLOCKED",
            Self::ClipboardTooLarge(_) => "CLIPBOARD_TOO_LARGE",
            Self::PairingStreamNotAllowed => "PAIRING_STREAM_NOT_ALLOWED",
        }
    }
}

/// Authorizes admission of an incoming QUIC stream on `crossconnect/1`.
pub fn check_stream(
    role: PeerRole,
    perms: &PeerPermissions,
    kind: StreamKind,
) -> Result<(), PermissionError> {
    match kind {
        StreamKind::Pairing => Err(PermissionError::PairingStreamNotAllowed),
        StreamKind::Control => Ok(()),
        StreamKind::KvmReliable => require(perms.allow_kvm, "kvm"),
        StreamKind::DisplayCtrl => require(perms.allow_mirror_extend, "mirror_extend"),
        StreamKind::PeripheralCtrl => require(perms.allow_audio_gamepad, "audio_gamepad"),
        StreamKind::Clipboard => require(perms.allow_clipboard, "clipboard"),
        StreamKind::StorageRpc | StreamKind::StorageRange | StreamKind::FileBulk => {
            if perms.storage_mode >= StorageMode::ReadOnly {
                Ok(())
            } else {
                Err(PermissionError::Denied("storage"))
            }
        }
        StreamKind::HistorySync => check_history_sync(role, perms),
    }
}

/// Authorizes an incoming compact binary datagram on `crossconnect/1`.
pub fn check_datagram(perms: &PeerPermissions, kind: DatagramKind) -> Result<(), PermissionError> {
    match kind {
        DatagramKind::MouseDelta | DatagramKind::MouseAbs => require(perms.allow_kvm, "kvm"),
        DatagramKind::H264Slice => require(perms.allow_mirror_extend, "mirror_extend"),
        DatagramKind::OpusAudio | DatagramKind::GamepadState | DatagramKind::MicOpus => {
            require(perms.allow_audio_gamepad, "audio_gamepad")
        }
    }
}

/// Authorizes `ListRoots` on `STORAGE_RPC`.
pub fn check_list_roots(perms: &PeerPermissions) -> Result<(), PermissionError> {
    if perms.storage_mode >= StorageMode::ReadOnly {
        Ok(())
    } else {
        Err(PermissionError::Denied("storage"))
    }
}

/// Authorizes a specific storage operation against `root_id` using `min(peer, root_override)`.
pub fn check_storage_op(
    perms: &PeerPermissions,
    root_id: &str,
    op: StorageOp,
) -> Result<(), PermissionError> {
    let effective = perms.effective_storage_mode(root_id);
    let required = match op {
        StorageOp::Read => StorageMode::ReadOnly,
        StorageOp::Write => StorageMode::ReadWrite,
    };
    if effective >= required {
        Ok(())
    } else {
        Err(PermissionError::StorageDenied {
            root_id: root_id.to_owned(),
            op,
        })
    }
}

/// Authorizes an incoming clipboard transfer, blocking concealed items unconditionally.
pub fn check_clipboard(
    perms: &PeerPermissions,
    concealed: bool,
    total_bytes: u64,
) -> Result<(), PermissionError> {
    if concealed {
        return Err(PermissionError::ConcealedClipboardBlocked);
    }
    require(perms.allow_clipboard, "clipboard")?;
    if total_bytes > MAX_CLIPBOARD_TOTAL_BYTES {
        return Err(PermissionError::ClipboardTooLarge(total_bytes));
    }
    Ok(())
}

/// Authorizes `HISTORY_SYNC`: strictly requires `Own` role AND `allow_sync_history == true`.
pub fn check_history_sync(role: PeerRole, perms: &PeerPermissions) -> Result<(), PermissionError> {
    if role != PeerRole::Own || !perms.allow_sync_history {
        return Err(PermissionError::HistorySyncForbidden(role));
    }
    Ok(())
}

/// Authorizes capability-gated variants of `ControlMessage`.
pub fn check_control_message(
    perms: &PeerPermissions,
    msg: &proto::ControlMessage,
) -> Result<(), PermissionError> {
    match &msg.body {
        Some(proto::control_message::Body::KeyframeRequest(_)) => {
            require(perms.allow_mirror_extend, "mirror_extend")
        }
        Some(proto::control_message::Body::AudioRoute(_)) => {
            require(perms.allow_audio_gamepad, "audio_gamepad")
        }
        _ => Ok(()),
    }
}

const fn require(allowed: bool, capability: &'static str) -> Result<(), PermissionError> {
    if allowed {
        Ok(())
    } else {
        Err(PermissionError::Denied(capability))
    }
}
