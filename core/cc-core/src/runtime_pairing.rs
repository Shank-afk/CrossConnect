//! Bounded pairing endpoint management and responder confirmation coordination.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use cc_net::identity::{CertHash, DeviceIdentity, csprng_bytes};
use cc_net::pairing_pin::handle_pin_pair_responder;
use cc_net::pairing_qr::handle_qr_pair_responder;
use cc_net::transport::PairingEndpoint;
use cc_net::{PairedPeerRecord, PairingCoordinator};
use cc_protocol::identity::PeerId;
use cc_protocol::permissions::PeerRole;
use cc_protocol::state::{PIN_MAX_ATTEMPTS, PIN_TTL_MS, QR_TTL_MS};
use cc_protocol::wire::proto;
use quinn::VarInt;
use tokio::sync::{Mutex, Semaphore, oneshot};
use tokio::task::JoinHandle;
use tracing::{info, warn};

use crate::api_types::{PeerRoleDto, PendingPairDto, PinOfferDto, QrOfferDto};
use crate::runtime_identity::sanitize_remote_name;
use crate::runtime_pairing_init::{
    candidate_addrs_for_bind, format_pin_grouped, map_pair_net_error, os_proto_to_dto,
};
use crate::store::{Store, now_unix_ms};

/// Max concurrent `crossconnect-pair/1` tasks (mitigates DoS flush saturation).
pub const MAX_CONCURRENT_PAIR_TASKS: usize = 4;

/// Maximum time the responder/initiator waits for the local user to tap Confirm.
pub(crate) const CONFIRM_WAIT_TIMEOUT: Duration = Duration::from_secs(60);

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum ActivePairKind {
    Qr,
    Pin,
}

pub(crate) struct PendingConfirmation {
    pub(crate) dto: PendingPairDto,
    pub(crate) responder: oneshot::Sender<Option<PeerRole>>,
}

pub(crate) struct PairingState {
    pub(crate) coordinator: Arc<PairingCoordinator>,
    pub(crate) endpoint: Option<Arc<PairingEndpoint>>,
    pub(crate) accept_task: Option<JoinHandle<()>>,
    pub(crate) active_kind: Option<ActivePairKind>,
    pub(crate) pending: HashMap<String, PendingConfirmation>,
    pub(crate) next_initiator_id: u64,
    pub(crate) initiator_tasks: HashMap<u64, JoinHandle<()>>,
    pub(crate) last_error: Option<(String, String)>,
    pub(crate) semaphore: Arc<Semaphore>,
}

impl PairingState {
    pub(crate) fn new() -> Self {
        Self {
            coordinator: Arc::new(PairingCoordinator::new()),
            endpoint: None,
            accept_task: None,
            active_kind: None,
            pending: HashMap::new(),
            next_initiator_id: 1,
            initiator_tasks: HashMap::new(),
            last_error: None,
            semaphore: Arc::new(Semaphore::new(MAX_CONCURRENT_PAIR_TASKS)),
        }
    }

    pub(crate) fn clear_pending(&mut self) {
        let entries: Vec<_> = self.pending.drain().collect();
        for (_, item) in entries {
            let _ = item.responder.send(None);
        }
    }

    pub(crate) fn abort_initiators(&mut self) {
        for (_, h) in self.initiator_tasks.drain() {
            h.abort();
        }
    }

    pub(crate) fn stop_endpoint(&mut self) {
        if let Some(handle) = self.accept_task.take() {
            handle.abort();
        }
        if let Some(ep) = self.endpoint.take() {
            ep.close();
        }
        self.active_kind = None;
    }

    pub(crate) fn current_pending_dto(&self) -> Option<PendingPairDto> {
        self.pending.values().next().map(|p| p.dto.clone())
    }
}

pub(crate) fn new_request_id() -> String {
    csprng_bytes::<8>().map_or_else(
        |_| format!("req-{}", now_unix_ms()),
        |bytes| bytes.iter().map(|b| format!("{b:02x}")).collect(),
    )
}

pub(crate) type OnPairedCallback =
    Arc<dyn Fn(PairedPeerRecord, Option<SocketAddr>, bool) -> Result<(), String> + Send + Sync>;

pub(crate) struct PairingHostContext {
    pub(crate) identity: DeviceIdentity,
    pub(crate) local_info: proto::DeviceInfo,
    pub(crate) store: Arc<Store>,
    pub(crate) pairing: Arc<Mutex<PairingState>>,
    pub(crate) on_paired: OnPairedCallback,
    pub(crate) on_pair_window: Arc<dyn Fn(bool, u16) + Send + Sync>,
    pub(crate) on_changed: Arc<dyn Fn() + Send + Sync>,
}

fn activate_pair_endpoint(
    guard: &mut PairingState,
    ep: Arc<PairingEndpoint>,
    kind: ActivePairKind,
    quic_port: u16,
    ctx: PairingHostContext,
) {
    guard.endpoint = Some(ep.clone());
    guard.active_kind = Some(kind);
    (ctx.on_pair_window)(true, quic_port);
    let sem = guard.semaphore.clone();
    guard.accept_task = Some(tokio::spawn(run_pair_accept_loop(ep, kind, sem, ctx)));
}

pub(crate) async fn open_qr_session(
    ctx: PairingHostContext,
    bind_ip: IpAddr,
) -> Result<QrOfferDto, String> {
    let pairing = ctx.pairing.clone();
    let mut guard = pairing.lock().await;
    guard.last_error = None;
    guard.clear_pending();
    guard.stop_endpoint();
    (ctx.on_pair_window)(false, 0);

    let ep = Arc::new(
        PairingEndpoint::bind(bind_ip, 0, ctx.identity.clone(), guard.coordinator.clone())
            .map_err(|err| err.to_string())?,
    );
    let quic_port = ep.local_addr().map_err(|err| err.to_string())?.port();
    let addrs = candidate_addrs_for_bind(bind_ip);
    let offer = guard
        .coordinator
        .open_qr(&ctx.local_info, ctx.identity.cert_hash(), &addrs, quic_port)
        .await
        .map_err(|err| {
            ep.close();
            let (code, msg) = map_pair_net_error(&err);
            guard.last_error = Some((code, msg.clone()));
            msg
        })?;
    activate_pair_endpoint(&mut guard, ep, ActivePairKind::Qr, quic_port, ctx);
    Ok(QrOfferDto {
        uri: offer.uri,
        expires_in_secs: u32::try_from(QR_TTL_MS / 1_000).unwrap_or(120),
        quic_port,
        addrs: addrs.into_iter().map(|ip| ip.to_string()).collect(),
    })
}

pub(crate) async fn open_pin_session(
    ctx: PairingHostContext,
    bind_ip: IpAddr,
) -> Result<PinOfferDto, String> {
    let pairing = ctx.pairing.clone();
    let mut guard = pairing.lock().await;
    guard.last_error = None;
    guard.clear_pending();
    guard.stop_endpoint();
    (ctx.on_pair_window)(false, 0);

    let pin = guard.coordinator.open_pin().await.map_err(|err| {
        let (code, msg) = map_pair_net_error(&err);
        guard.last_error = Some((code, msg.clone()));
        msg
    })?;
    let ep =
        match PairingEndpoint::bind(bind_ip, 0, ctx.identity.clone(), guard.coordinator.clone()) {
            Ok(ep) => Arc::new(ep),
            Err(err) => {
                // Await cancellation synchronously so no detached task races a retry.
                guard.coordinator.cancel().await;
                return Err(err.to_string());
            }
        };
    let quic_port = match ep.local_addr() {
        Ok(addr) => addr.port(),
        Err(err) => {
            ep.close();
            guard.coordinator.cancel().await;
            return Err(err.to_string());
        }
    };
    let addrs = candidate_addrs_for_bind(bind_ip);
    activate_pair_endpoint(&mut guard, ep, ActivePairKind::Pin, quic_port, ctx);
    Ok(PinOfferDto {
        pin_grouped: format_pin_grouped(pin.as_str()),
        expires_in_secs: u32::try_from(PIN_TTL_MS / 1_000).unwrap_or(90),
        attempts_remaining: PIN_MAX_ATTEMPTS,
        lockout_seconds: 0,
        quic_port,
        addrs: addrs.into_iter().map(|ip| ip.to_string()).collect(),
    })
}

async fn run_pair_accept_loop(
    ep: Arc<PairingEndpoint>,
    kind: ActivePairKind,
    semaphore: Arc<Semaphore>,
    ctx: PairingHostContext,
) {
    loop {
        let conn = match ep.accept_incoming().await {
            Ok(conn) => conn,
            Err(cc_net::NetError::Closed) => break,
            Err(err) => {
                warn!(
                    subsystem = "pair",
                    event = "pair_handshake_failed",
                    "pairing TLS handshake failed: {err}"
                );
                continue;
            }
        };
        let Ok(permit) = semaphore.clone().try_acquire_owned() else {
            warn!(
                subsystem = "pair",
                event = "pair_accept_shed",
                "pairing accept concurrency limit reached; closing excess connection"
            );
            conn.close(VarInt::from_u32(0), b"busy");
            continue;
        };
        let ep_task = ep.clone();
        let store = ctx.store.clone();
        let local_info = ctx.local_info.clone();
        let pairing = ctx.pairing.clone();
        let on_paired = ctx.on_paired.clone();
        let on_pair_window = ctx.on_pair_window.clone();
        let on_changed = ctx.on_changed.clone();

        tokio::spawn(async move {
            let _permit = permit;
            let approve_store = store.clone();
            let approve_pairing = pairing.clone();
            let approve_changed = on_changed.clone();
            let approve_cb = move |remote_info: proto::DeviceInfo,
                                   peer_id: PeerId,
                                   cert_hash: CertHash| async move {
                request_local_confirmation(
                    approve_store,
                    approve_pairing,
                    approve_changed,
                    remote_info,
                    peer_id,
                    cert_hash,
                    None,
                )
                .await
            };

            let res = match kind {
                ActivePairKind::Qr => {
                    handle_qr_pair_responder(&conn, ep_task.coordinator(), &local_info, approve_cb)
                        .await
                }
                ActivePairKind::Pin => {
                    handle_pin_pair_responder(
                        &conn,
                        ep_task.coordinator(),
                        ep_task.cert_hash(),
                        &local_info,
                        approve_cb,
                    )
                    .await
                }
            };
            let peer_addr = conn.remote_address();
            conn.close(VarInt::from_u32(0), b"done");

            match res {
                Ok(record) => {
                    let persist_res = on_paired(record, Some(peer_addr), false);
                    let mut guard = pairing.lock().await;
                    match persist_res {
                        Ok(()) => {
                            info!(
                                subsystem = "pair",
                                event = "pairing_succeeded",
                                "mutual pairing completed and persisted"
                            );
                            guard.last_error = None;
                        }
                        Err(err) => {
                            warn!(
                                subsystem = "pair",
                                event = "pairing_persist_failed",
                                "failed to persist newly paired peer"
                            );
                            guard.last_error = Some(("PERSIST_ERROR".to_owned(), err));
                        }
                    }
                    guard.stop_endpoint();
                    drop(guard);
                    on_pair_window(false, 0);
                    on_changed();
                }
                Err(err) => {
                    // NEVER call coordinator.cancel() here — only local UI/shutdown cancels!
                    let (code, msg) = map_pair_net_error(&err);
                    warn!(
                        subsystem = "pair",
                        event = "pairing_attempt_failed",
                        code = %code,
                        "incoming pairing attempt ended with error"
                    );
                    let mut guard = pairing.lock().await;
                    guard.last_error = Some((code, msg));
                    drop(guard);
                    on_changed();
                }
            }
        });
    }
}

pub(crate) type ConfirmReadySender =
    Arc<Mutex<Option<oneshot::Sender<Result<PendingPairDto, String>>>>>;

pub(crate) async fn request_local_confirmation(
    store: Arc<Store>,
    pairing: Arc<Mutex<PairingState>>,
    on_changed: Arc<dyn Fn() + Send + Sync>,
    remote_info: proto::DeviceInfo,
    peer_id: PeerId,
    cert_hash: CertHash,
    ready_cell: Option<ConfirmReadySender>,
) -> Option<PeerRole> {
    let existing_name = store
        .get_peer(peer_id)
        .ok()
        .flatten()
        .map(|p| p.display_name);
    let request_id = new_request_id();
    let dto = PendingPairDto {
        request_id: request_id.clone(),
        peer_name: sanitize_remote_name(&remote_info.display_name, peer_id),
        peer_os: os_proto_to_dto(remote_info.os_kind()),
        peer_id_short: peer_id.display_short(),
        cert_fingerprint_short: cert_hash.short_hex(),
        is_duplicate: existing_name.is_some(),
        existing_name,
        // ADR-014: always default to Guest (least privilege).
        default_role: PeerRoleDto::Guest,
    };
    let (tx, rx) = oneshot::channel();
    {
        let mut guard = pairing.lock().await;
        if ready_cell.is_some() {
            guard.last_error = None;
        }
        guard.pending.insert(
            request_id.clone(),
            PendingConfirmation {
                dto: dto.clone(),
                responder: tx,
            },
        );
    }
    if let Some(cell) = ready_cell
        && let Some(sender) = cell.lock().await.take()
    {
        let _ = sender.send(Ok(dto));
    }
    on_changed();
    let decision = tokio::time::timeout(CONFIRM_WAIT_TIMEOUT, rx)
        .await
        .ok()
        .and_then(Result::ok)
        .flatten();
    pairing.lock().await.pending.remove(&request_id);
    on_changed();
    decision
}
