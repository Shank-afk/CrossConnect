//! Receiving-peer authorization enforcement backed strictly by local SQLite permissions.

use cc_protocol::identity::PeerId;
use cc_protocol::permissions::{
    PeerRole, PermissionError, StorageOp, check_clipboard, check_control_message, check_datagram,
    check_history_sync, check_list_roots, check_storage_op, check_stream,
};
use cc_protocol::wire::{DatagramKind, StreamKind, proto};
use tracing::warn;

use crate::store::{Store, StoreError, StoredPeer};

/// Errors produced when authorizing an incoming peer action inside `cc-core`.
#[derive(Debug, thiserror::Error)]
pub enum AuthzError {
    /// Sender is not currently paired locally.
    #[error("unknown or revoked peer")]
    UnknownPeer,

    /// Sender lacks the required local capability permission.
    #[error(transparent)]
    Denied(#[from] PermissionError),

    /// SQLite lookup error.
    #[error(transparent)]
    Store(#[from] StoreError),
}

fn load_local_peer(store: &Store, peer_id: PeerId) -> Result<StoredPeer, AuthzError> {
    store.get_peer(peer_id)?.ok_or_else(|| {
        warn!(
            subsystem = "authz",
            event = "unknown_peer_denied",
            peer_id = %peer_id.short_hex(),
            "denied action from unpaired or revoked peer"
        );
        AuthzError::UnknownPeer
    })
}

fn log_denied(peer_id: PeerId, event: &'static str, err: &PermissionError) {
    warn!(
        subsystem = "authz",
        event,
        peer_id = %peer_id.short_hex(),
        code = err.code(),
        "receiving-peer authorization denied"
    );
}

/// Authorizes an incoming `crossconnect/1` stream kind against local DB permissions.
pub fn authorize_stream(
    store: &Store,
    peer_id: PeerId,
    kind: StreamKind,
) -> Result<(), AuthzError> {
    let peer = load_local_peer(store, peer_id)?;
    check_stream(peer.role, &peer.permissions, kind).map_err(|err| {
        log_denied(peer_id, "stream_denied", &err);
        AuthzError::Denied(err)
    })
}

/// Authorizes an incoming binary datagram against local DB permissions.
pub fn authorize_datagram(
    store: &Store,
    peer_id: PeerId,
    kind: DatagramKind,
) -> Result<(), AuthzError> {
    let peer = load_local_peer(store, peer_id)?;
    check_datagram(&peer.permissions, kind).map_err(|err| {
        log_denied(peer_id, "datagram_denied", &err);
        AuthzError::Denied(err)
    })
}

/// Authorizes `ListRoots` on `STORAGE_RPC`.
pub fn authorize_list_roots(store: &Store, peer_id: PeerId) -> Result<(), AuthzError> {
    let peer = load_local_peer(store, peer_id)?;
    check_list_roots(&peer.permissions).map_err(|err| {
        log_denied(peer_id, "list_roots_denied", &err);
        AuthzError::Denied(err)
    })
}

/// Authorizes a storage operation on `root_id` using `min(peer.storage_mode, root_override)`.
pub fn authorize_storage_op(
    store: &Store,
    peer_id: PeerId,
    root_id: &str,
    op: StorageOp,
) -> Result<(), AuthzError> {
    let peer = load_local_peer(store, peer_id)?;
    check_storage_op(&peer.permissions, root_id, op).map_err(|err| {
        log_denied(peer_id, "storage_denied", &err);
        AuthzError::Denied(err)
    })
}

/// Authorizes an incoming clipboard transfer (blocks concealed items unconditionally).
pub fn authorize_clipboard(
    store: &Store,
    peer_id: PeerId,
    concealed: bool,
    total_bytes: u64,
) -> Result<(), AuthzError> {
    let peer = load_local_peer(store, peer_id)?;
    check_clipboard(&peer.permissions, concealed, total_bytes).map_err(|err| {
        log_denied(peer_id, "clipboard_denied", &err);
        AuthzError::Denied(err)
    })
}

/// Authorizes `HISTORY_SYNC`: strictly requires `role == Own && allow_sync_history == true`.
pub fn authorize_history_sync(store: &Store, peer_id: PeerId) -> Result<(), AuthzError> {
    let peer = load_local_peer(store, peer_id)?;
    check_history_sync(peer.role, &peer.permissions).map_err(|err| {
        log_denied(peer_id, "history_sync_denied", &err);
        AuthzError::Denied(err)
    })
}

/// Authorizes capability-gated variants of `ControlMessage`.
pub fn authorize_control_message(
    store: &Store,
    peer_id: PeerId,
    msg: &proto::ControlMessage,
) -> Result<(), AuthzError> {
    let peer = load_local_peer(store, peer_id)?;
    check_control_message(&peer.permissions, msg).map_err(|err| {
        log_denied(peer_id, "control_denied", &err);
        AuthzError::Denied(err)
    })
}

/// Returns `true` iff `peer_id` is paired locally as `Own` with `allow_sync_history == true`.
#[must_use]
pub fn peer_can_sync_history(store: &Store, peer_id: PeerId) -> bool {
    store
        .get_peer(peer_id)
        .ok()
        .flatten()
        .is_some_and(|p| p.role == PeerRole::Own && p.permissions.allow_sync_history)
}
