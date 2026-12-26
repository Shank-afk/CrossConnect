//! Initiator pairing flows, error formatting, and pairing status DTO projection.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use cc_net::NetError;
use cc_net::identity::CertHash;
use cc_net::pairing_pin::PairingPin;
use cc_net::pairing_qr::{ValidatedQrOffer, decode_qr_uri};
use cc_net::transport::{connect_pair_pin, connect_pair_qr_any};
use cc_protocol::identity::PeerId;
use cc_protocol::state::{PIN_MAX_ATTEMPTS, PairingMode};
use cc_protocol::wire::proto;
use tokio::sync::{Mutex, oneshot};

use crate::api_types::{OsKindDto, PairingStatusDto, PeerRoleDto, PendingPairDto};
use crate::runtime_identity::sanitize_remote_name;
use crate::runtime_pairing::{
    CONFIRM_WAIT_TIMEOUT, PairingHostContext, PairingState, PendingConfirmation, new_request_id,
};

const QR_PER_ADDR_TIMEOUT: Duration = Duration::from_secs(3);

pub(crate) fn format_pin_grouped(pin: &str) -> String {
    if pin.len() == 6 {
        format!("{} {}", &pin[..3], &pin[3..])
    } else {
        pin.to_owned()
    }
}

pub(crate) async fn pairing_status_dto(state: &PairingState) -> PairingStatusDto {
    let now_ms = state.coordinator.now_ms();
    let mode = state.coordinator.mode().await;
    let (error_code, error_message) = state
        .last_error
        .as_ref()
        .map_or((None, None), |(c, m)| (Some(c.clone()), Some(m.clone())));
    match mode {
        PairingMode::Idle => PairingStatusDto {
            mode: "idle".to_owned(),
            expires_in_secs: 0,
            attempts_remaining: PIN_MAX_ATTEMPTS,
            lockout_seconds: 0,
            error_code,
            error_message,
        },
        PairingMode::Qr { expires_at_ms, .. } => PairingStatusDto {
            mode: "qr".to_owned(),
            expires_in_secs: remaining_secs(expires_at_ms, now_ms),
            attempts_remaining: 0,
            lockout_seconds: 0,
            error_code,
            error_message,
        },
        PairingMode::Pin {
            expires_at_ms,
            attempts_remaining,
            ..
        } => PairingStatusDto {
            mode: "pin".to_owned(),
            expires_in_secs: remaining_secs(expires_at_ms, now_ms),
            attempts_remaining,
            lockout_seconds: 0,
            error_code,
            error_message,
        },
        PairingMode::LockedOut { until_ms } => PairingStatusDto {
            mode: "locked_out".to_owned(),
            expires_in_secs: 0,
            attempts_remaining: 0,
            lockout_seconds: remaining_secs(until_ms, now_ms),
            error_code,
            error_message,
        },
    }
}

fn remaining_secs(deadline_ms: u64, now_ms: u64) -> u32 {
    u32::try_from(deadline_ms.saturating_sub(now_ms).div_ceil(1_000)).unwrap_or(u32::MAX)
}

pub(crate) fn map_pair_net_error(err: &NetError) -> (String, String) {
    match err {
        NetError::PairRejected {
            code,
            attempts_remaining,
            lockout_seconds,
        } => {
            let msg = match code {
                cc_protocol::state::PairErrorCode::PinMismatch => {
                    format!("Wrong PIN. {attempts_remaining} attempts remaining.")
                }
                cc_protocol::state::PairErrorCode::LockedOut => {
                    format!("Pairing locked out. Try again in {lockout_seconds} seconds.")
                }
                cc_protocol::state::PairErrorCode::Busy => {
                    "Another pairing attempt is in progress. Please wait a moment.".to_owned()
                }
                cc_protocol::state::PairErrorCode::Expired => {
                    "Pairing code expired. Refresh to generate a new code.".to_owned()
                }
                cc_protocol::state::PairErrorCode::InvalidNonce => {
                    "QR code is invalid or already used.".to_owned()
                }
                cc_protocol::state::PairErrorCode::ModeMismatch => {
                    "Pairing mode mismatch between devices.".to_owned()
                }
                cc_protocol::state::PairErrorCode::Rejected => {
                    "Pairing request was rejected.".to_owned()
                }
            };
            (code.as_str().to_owned(), msg)
        }
        NetError::Timeout => (
            "TIMEOUT".to_owned(),
            "Connection timed out. Check Wi-Fi / AP isolation or try Hotspot / USB tethering."
                .to_owned(),
        ),
        other => ("ERROR".to_owned(), other.to_string()),
    }
}

pub(crate) async fn join_qr_session(
    ctx: PairingHostContext,
    uri: &str,
) -> Result<PendingPairDto, String> {
    let offer = decode_qr_uri(uri).map_err(|err| err.to_string())?;
    if offer.socket_addrs.is_empty() {
        return Err("QR payload contains no valid peer address".to_owned());
    }
    let addrs = offer.socket_addrs.clone();
    start_initiator_pair(ctx, addrs, Some(offer), None).await
}

pub(crate) async fn join_pin_session(
    ctx: PairingHostContext,
    target: SocketAddr,
    pin_str: &str,
) -> Result<PendingPairDto, String> {
    let pin = PairingPin::parse(pin_str.trim()).map_err(|err| err.to_string())?;
    start_initiator_pair(ctx, vec![target], None, Some(pin)).await
}

async fn start_initiator_pair(
    ctx: PairingHostContext,
    targets: Vec<SocketAddr>,
    qr_offer: Option<ValidatedQrOffer>,
    pin: Option<PairingPin>,
) -> Result<PendingPairDto, String> {
    let (ready_tx, ready_rx) = oneshot::channel::<Result<PendingPairDto, String>>();
    let ready_cell = Arc::new(Mutex::new(Some(ready_tx)));
    let task_id = {
        let mut guard = ctx.pairing.lock().await;
        let id = guard.next_initiator_id;
        guard.next_initiator_id = id.saturating_add(1);
        id
    };
    let ready_timeout_secs = u64::try_from(targets.len())
        .unwrap_or(1)
        .saturating_mul(QR_PER_ADDR_TIMEOUT.as_secs())
        .saturating_add(6)
        .clamp(12, 30);

    let pairing_reg = ctx.pairing.clone();
    let task_ctx = ctx;
    let handle = tokio::spawn(async move {
        let ready_for_cb = ready_cell.clone();
        let store_cb = task_ctx.store.clone();
        let pairing_cb = task_ctx.pairing.clone();
        let changed_cb = task_ctx.on_changed.clone();

        let approve_cb = move |remote_info: proto::DeviceInfo,
                               peer_id: PeerId,
                               cert_hash: CertHash| async move {
            let existing_name = store_cb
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
                default_role: PeerRoleDto::Guest,
            };
            let (tx, rx) = oneshot::channel();
            {
                let mut guard = pairing_cb.lock().await;
                guard.last_error = None;
                guard.pending.insert(
                    request_id.clone(),
                    PendingConfirmation {
                        dto: dto.clone(),
                        responder: tx,
                    },
                );
            }
            if let Some(sender) = ready_for_cb.lock().await.take() {
                let _ = sender.send(Ok(dto));
            }
            changed_cb();
            let decision = tokio::time::timeout(CONFIRM_WAIT_TIMEOUT, rx)
                .await
                .ok()
                .and_then(Result::ok)
                .flatten();
            pairing_cb.lock().await.pending.remove(&request_id);
            changed_cb();
            decision
        };

        let result = if let Some(offer) = qr_offer {
            connect_pair_qr_any(
                &task_ctx.identity,
                &targets,
                &offer,
                &task_ctx.local_info,
                QR_PER_ADDR_TIMEOUT,
                approve_cb,
            )
            .await
        } else if let Some(pin_val) = pin {
            if let Some(&target) = targets.first() {
                connect_pair_pin(
                    &task_ctx.identity,
                    target,
                    &pin_val,
                    &task_ctx.local_info,
                    approve_cb,
                )
                .await
            } else {
                Err(NetError::Pairing("missing PIN target address".to_owned()))
            }
        } else {
            Err(NetError::Pairing("missing QR offer or PIN".to_owned()))
        };

        match result {
            Ok(record) => {
                if let Err(err) = (task_ctx.on_paired)(record) {
                    let mut guard = task_ctx.pairing.lock().await;
                    guard.last_error = Some(("PERSIST_ERROR".to_owned(), err));
                }
                (task_ctx.on_changed)();
            }
            Err(err) => {
                let (code, msg) = map_pair_net_error(&err);
                {
                    let mut guard = task_ctx.pairing.lock().await;
                    guard.last_error = Some((code, msg.clone()));
                }
                if let Some(sender) = ready_cell.lock().await.take() {
                    let _ = sender.send(Err(msg));
                }
                (task_ctx.on_changed)();
            }
        }
        task_ctx
            .pairing
            .lock()
            .await
            .initiator_tasks
            .remove(&task_id);
    });

    let abort_handle = handle.abort_handle();
    pairing_reg
        .lock()
        .await
        .initiator_tasks
        .insert(task_id, handle);

    match tokio::time::timeout(Duration::from_secs(ready_timeout_secs), ready_rx).await {
        Ok(Ok(res)) => res,
        Ok(Err(_)) => Err("Pairing task ended unexpectedly.".to_owned()),
        Err(_) => {
            abort_handle.abort();
            pairing_reg.lock().await.initiator_tasks.remove(&task_id);
            Err(
                "Connection timed out. Check Wi-Fi / AP isolation or try Hotspot / USB tethering."
                    .to_owned(),
            )
        }
    }
}

pub(crate) const fn os_proto_to_dto(os: proto::OsKind) -> OsKindDto {
    match os {
        proto::OsKind::Macos => OsKindDto::Macos,
        proto::OsKind::Android => OsKindDto::Android,
        proto::OsKind::Windows => OsKindDto::Windows,
        proto::OsKind::Linux => OsKindDto::Linux,
        proto::OsKind::Unspecified => OsKindDto::Unknown,
    }
}

pub(crate) const fn default_bind_ip() -> IpAddr {
    IpAddr::V4(Ipv4Addr::UNSPECIFIED)
}
