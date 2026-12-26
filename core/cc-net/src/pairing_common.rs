//! Shared pairing coordinator, monotonic clock abstraction, and `PairError` wire helpers.

use core::fmt;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use cc_protocol::identity::PeerId;
use cc_protocol::permissions::{PeerPermissions, PeerRole};
use cc_protocol::state::{PairingMode, PairingStateMachine, QR_TTL_MS, StateError};
use cc_protocol::wire::proto;
use subtle::ConstantTimeEq;
use tokio::sync::Mutex;
use zeroize::Zeroizing;

use crate::discovery::sanitize_display_name;
use crate::error::NetError;
use crate::identity::{CertHash, csprng_bytes};
use crate::pairing_pin_crypto::PairingPin;
use crate::pairing_qr::{QR_NONCE_LEN, QrPairingOffer, encode_qr_uri};
use crate::reconnect::{PAIRING_CONFIRM_TIMEOUT, PAIRING_IDLE_TIMEOUT};

pub(crate) use crate::pairing_wire::{
    close_on_protocol_violation, parse_pair_error, send_pair_error, send_pair_error_code,
    state_err_to_net,
};

/// Least-privilege default role presented during pairing confirmation (`ADR-014`).
pub const DEFAULT_PAIR_ROLE: PeerRole = PeerRole::Guest;

/// Monotonic millisecond clock used by [`PairingCoordinator`] for TTL and lockout enforcement.
pub trait MonotonicClock: Send + Sync {
    /// Returns monotonically non-decreasing milliseconds.
    fn now_ms(&self) -> u64;
}

/// Default production monotonic clock backed by [`std::time::Instant`].
#[derive(Debug)]
pub struct InstantClock {
    origin: Instant,
}

impl Default for InstantClock {
    fn default() -> Self {
        Self::new()
    }
}

impl InstantClock {
    /// Anchors a new monotonic clock at the current instant.
    #[must_use]
    pub fn new() -> Self {
        Self {
            origin: Instant::now(),
        }
    }
}

impl MonotonicClock for InstantClock {
    fn now_ms(&self) -> u64 {
        u64::try_from(self.origin.elapsed().as_millis()).unwrap_or(u64::MAX)
    }
}

/// Outcome returned to callers on successful mutual pairing.
///
/// `local_role` and `local_permissions` are derived **strictly** from local user
/// selection; `remote_assigned_role_hint` is strictly informational.
#[derive(Clone, PartialEq, Eq)]
pub struct PairedPeerRecord {
    /// Authenticated peer `PeerId` (`SHA-256(SPKI DER)`).
    pub peer_id: PeerId,
    /// Authenticated peer certificate DER bytes (for Ticket `05` DB storage).
    pub cert_der: Vec<u8>,
    /// Authenticated peer certificate pin hash (`SHA-256(cert_der)`).
    pub cert_hash: CertHash,
    /// Remote peer `DeviceInfo` received strictly after nonce/PIN proof.
    pub remote_device_info: proto::DeviceInfo,
    /// Locally chosen trust role for this peer (never sourced from remote `assigned_role`).
    pub local_role: PeerRole,
    /// Local default permissions derived from `local_role`.
    pub local_permissions: PeerPermissions,
    /// Informational hint showing how the remote peer classified us.
    pub remote_assigned_role_hint: Option<PeerRole>,
}

impl fmt::Debug for PairedPeerRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PairedPeerRecord")
            .field("peer_id", &self.peer_id)
            .field("cert_hash", &self.cert_hash)
            .field("local_role", &self.local_role)
            .field("remote_assigned_role_hint", &self.remote_assigned_role_hint)
            .finish()
    }
}

struct CoordinatorInner {
    sm: PairingStateMachine,
    active_qr_nonce: Option<Zeroizing<[u8; QR_NONCE_LEN]>>,
    active_pin: Option<PairingPin>,
}

/// Thread-safe responder pairing coordinator backed by a [`MonotonicClock`].
///
/// Only explicit local UI / shutdown actions may call [`Self::open_qr`],
/// [`Self::open_pin`], or [`Self::cancel`]. Remote wire handlers never invoke them.
pub struct PairingCoordinator {
    clock: Arc<dyn MonotonicClock>,
    inner: Mutex<CoordinatorInner>,
}

impl Default for PairingCoordinator {
    fn default() -> Self {
        Self::new()
    }
}

impl PairingCoordinator {
    /// Creates an idle coordinator anchored to [`InstantClock`].
    #[must_use]
    pub fn new() -> Self {
        Self::with_clock(Arc::new(InstantClock::new()))
    }

    /// Creates an idle coordinator driven by a custom [`MonotonicClock`] (e.g., deterministic tests).
    #[must_use]
    pub fn with_clock(clock: Arc<dyn MonotonicClock>) -> Self {
        Self {
            clock,
            inner: Mutex::new(CoordinatorInner {
                sm: PairingStateMachine::new(),
                active_qr_nonce: None,
                active_pin: None,
            }),
        }
    }

    /// Current monotonic timestamp in milliseconds (immune to wall-clock skew).
    #[must_use]
    pub fn now_ms(&self) -> u64 {
        self.clock.now_ms()
    }

    /// Opens a fresh 120 s QR pairing window (local UI action only).
    pub async fn open_qr(
        &self,
        local_info: &proto::DeviceInfo,
        cert_hash: CertHash,
        addrs: &[IpAddr],
        quic_port: u16,
    ) -> Result<QrPairingOffer, NetError> {
        let nonce = Zeroizing::new(csprng_bytes::<QR_NONCE_LEN>()?);
        let expires_at_unix_s = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs())
            .saturating_add(QR_TTL_MS / 1_000);
        let payload = proto::QrPairingPayload {
            version: cc_protocol::PROTOCOL_VERSION,
            peer_id: local_info.peer_id.clone(),
            cert_sha256: cert_hash.as_bytes().to_vec(),
            pairing_nonce: nonce.to_vec(),
            display_name: sanitize_display_name(&local_info.display_name),
            os_kind: local_info.os_kind,
            addrs: addrs.iter().map(ToString::to_string).collect(),
            quic_port: u32::from(quic_port),
            expires_at_unix_s,
        };
        // Validate and encode BEFORE mutating pairing state so invalid input stays atomic.
        let uri = encode_qr_uri(&payload)?;

        let now_ms = self.now_ms();
        let mut guard = self.inner.lock().await;
        guard.sm.open_qr(now_ms).map_err(state_err_to_net)?;
        guard.active_pin = None;
        guard.active_qr_nonce = Some(nonce);
        Ok(QrPairingOffer { payload, uri })
    }

    /// Opens a fresh 90 s 6-digit PIN pairing window (local UI action only).
    pub async fn open_pin(&self) -> Result<PairingPin, NetError> {
        let pin = PairingPin::generate()?;
        let now_ms = self.now_ms();
        let mut guard = self.inner.lock().await;
        guard.sm.open_pin(now_ms).map_err(state_err_to_net)?;
        guard.active_qr_nonce = None;
        guard.active_pin = Some(pin.clone());
        Ok(pin)
    }

    /// Closes any active QR or PIN window while preserving active lockouts (local UI/shutdown only).
    pub async fn cancel(&self) {
        let now_ms = self.now_ms();
        let mut guard = self.inner.lock().await;
        guard.sm.cancel(now_ms);
        guard.active_qr_nonce = None;
        guard.active_pin = None;
    }

    /// Advances TTL/lockout timers and returns the current [`PairingMode`].
    pub async fn mode(&self) -> PairingMode {
        let now_ms = self.now_ms();
        let mut guard = self.inner.lock().await;
        guard.sm.tick(now_ms);
        if matches!(
            guard.sm.mode(),
            PairingMode::Idle | PairingMode::LockedOut { .. }
        ) {
            guard.active_qr_nonce = None;
            guard.active_pin = None;
        }
        guard.sm.mode()
    }

    pub(crate) async fn begin_qr_and_verify_nonce(
        &self,
        incoming_nonce: &[u8],
    ) -> Result<(), StateError> {
        let now_ms = self.now_ms();
        let mut guard = self.inner.lock().await;
        guard.sm.begin_qr_request(now_ms)?;
        let matched = guard.active_qr_nonce.as_ref().is_some_and(|expected| {
            incoming_nonce.len() == QR_NONCE_LEN
                && bool::from(expected.as_slice().ct_eq(incoming_nonce))
        });
        let result = guard.sm.consume_qr_nonce(now_ms, matched);
        if result.is_ok() {
            // Single-use nonce cleared immediately after verification.
            guard.active_qr_nonce = None;
        }
        result
    }

    pub(crate) async fn finish_qr(&self) -> Result<(), StateError> {
        let now_ms = self.now_ms();
        let mut guard = self.inner.lock().await;
        guard.active_qr_nonce = None;
        guard.sm.finish_qr_pairing(now_ms)
    }

    pub(crate) async fn begin_pin_attempt(&self) -> Result<(u32, PairingPin), StateError> {
        let now_ms = self.now_ms();
        let mut guard = self.inner.lock().await;
        let attempts_remaining = guard.sm.begin_pin_attempt(now_ms)?;
        let Some(pin) = guard.active_pin.clone() else {
            guard.sm.abort_in_flight(now_ms);
            return Err(StateError::Expired);
        };
        Ok((attempts_remaining, pin))
    }

    pub(crate) async fn finish_pin_attempt(&self, mac_valid: bool) -> Result<(), StateError> {
        let now_ms = self.now_ms();
        let mut guard = self.inner.lock().await;
        let res = guard.sm.finish_pin_attempt(now_ms, mac_valid);
        if mac_valid || matches!(res, Err(StateError::LockedOut { .. } | StateError::Expired)) {
            guard.active_pin = None;
        }
        res
    }

    pub(crate) async fn abort_in_flight(&self) {
        let now_ms = self.now_ms();
        let mut guard = self.inner.lock().await;
        guard.sm.abort_in_flight(now_ms);
        if matches!(
            guard.sm.mode(),
            PairingMode::Idle | PairingMode::LockedOut { .. }
        ) {
            guard.active_qr_nonce = None;
            guard.active_pin = None;
        }
    }

    pub(crate) async fn reject_wrong_mode(&self) -> StateError {
        let now_ms = self.now_ms();
        let mut guard = self.inner.lock().await;
        guard.sm.tick(now_ms);
        match guard.sm.mode() {
            PairingMode::LockedOut { until_ms } => {
                let remaining_ms = until_ms.saturating_sub(now_ms);
                let remaining_seconds =
                    u32::try_from(remaining_ms.div_ceil(1_000)).unwrap_or(u32::MAX);
                StateError::LockedOut { remaining_seconds }
            }
            PairingMode::Idle => StateError::Expired,
            PairingMode::Qr { .. } | PairingMode::Pin { .. } => StateError::ModeMismatch,
        }
    }
}

pub(crate) const fn pairing_timeout() -> Duration {
    PAIRING_IDLE_TIMEOUT
}

pub(crate) const fn pairing_confirm_timeout() -> Duration {
    PAIRING_CONFIRM_TIMEOUT
}
