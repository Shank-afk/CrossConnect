//! Persistent Ed25519 identity + X.509 certificate lifecycle and display-name helpers.

use std::time::{SystemTime, UNIX_EPOCH};

use cc_net::identity::{DeviceIdentity, csprng_bytes};
use cc_platform::{HostShimRegistry, InMemorySecretStore, SecretStore};
use cc_protocol::identity::PeerId;
use cc_protocol::paths::{MAX_MDNS_DISPLAY_NAME_BYTES, sanitize_display_name};
use tracing::{info, warn};

use crate::store::{Store, now_unix_ms};

/// SQLite `app_settings` key caching the public local X.509 DER certificate (not a secret).
pub(crate) const SETTING_LOCAL_CERT_DER_HEX: &str = "local_cert_der_hex";

/// Loads the persistent Ed25519 identity seed from the native OS `SecretStore` and
/// reuses the persisted public `cert_der` when valid, matching, and unexpired.
///
/// Security invariant (`AUDIT-M01-021`): when a native `SecretStore` is registered
/// and returns `Err(...)`, startup fails loudly rather than overwriting the stored seed.
pub(crate) fn load_or_create_identity(store: &Store) -> Result<(DeviceIdentity, bool), String> {
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(1_767_225_600, |d| d.as_secs());
    let native_store = HostShimRegistry::global().secret_store();
    load_or_create_identity_with(store, native_store.as_deref(), now_secs)
}

/// Deterministic core of [`load_or_create_identity`] used by restart-across-day tests.
pub(crate) fn load_or_create_identity_with(
    store: &Store,
    native_store: Option<&dyn SecretStore>,
    now_secs: u64,
) -> Result<(DeviceIdentity, bool), String> {
    let Some(secret_store) = native_store else {
        warn!(
            subsystem = "runtime",
            event = "ephemeral_identity",
            "no native SecretStore attached; using ephemeral in-memory Ed25519 identity"
        );
        let fallback = InMemorySecretStore::new();
        let id = DeviceIdentity::generate().map_err(|e| e.to_string())?;
        let _ = fallback.save_identity_seed(id.seed());
        return Ok((id, true));
    };

    match secret_store.load_identity_seed() {
        Ok(Some(seed)) => {
            if let Ok(Some(hex)) = store.get_setting(SETTING_LOCAL_CERT_DER_HEX)
                && let Some(cert_bytes) = decode_hex(&hex)
            {
                match DeviceIdentity::from_seed_and_cert_der_at_unix_secs(
                    *seed,
                    &cert_bytes,
                    now_secs,
                ) {
                    Ok(id) => return Ok((id, false)),
                    Err(_) => {
                        warn!(
                            subsystem = "runtime",
                            event = "local_cert_regenerated",
                            "persisted local certificate invalid, mismatched, or expired; regenerating"
                        );
                    }
                }
            }
            let id = DeviceIdentity::from_seed_at_unix_secs(*seed, now_secs)
                .map_err(|e| e.to_string())?;
            persist_local_cert_der(store, id.cert_der())?;
            Ok((id, false))
        }
        Ok(None) => {
            let id = DeviceIdentity::generate().map_err(|e| e.to_string())?;
            let id = DeviceIdentity::from_seed_at_unix_secs(*id.seed(), now_secs)
                .map_err(|e| e.to_string())?;
            secret_store
                .save_identity_seed(id.seed())
                .map_err(|e| e.to_string())?;
            persist_local_cert_der(store, id.cert_der())?;
            info!(
                subsystem = "runtime",
                event = "identity_created",
                peer_id = %id.peer_id().short_hex(),
                "generated and persisted initial Ed25519 identity and certificate"
            );
            Ok((id, false))
        }
        Err(err) => {
            // Never regenerate or overwrite stored identity material on SecretStore errors.
            Err(format!(
                "failed to load identity seed from OS secure store: {err}"
            ))
        }
    }
}

pub(crate) fn persist_local_cert_der(store: &Store, cert_der: &[u8]) -> Result<(), String> {
    store
        .set_setting(SETTING_LOCAL_CERT_DER_HEX, &encode_hex_lower(cert_der))
        .map_err(|e| format!("failed to persist local certificate DER: {e}"))
}

pub(crate) fn sanitize_name(raw: &str) -> String {
    let cleaned = sanitize_display_name(raw, MAX_MDNS_DISPLAY_NAME_BYTES);
    if cleaned.is_empty() {
        "CrossConnect Device".to_owned()
    } else {
        cleaned
    }
}

pub(crate) fn sanitize_remote_name(raw: &str, peer_id: PeerId) -> String {
    let cleaned = sanitize_display_name(raw, MAX_MDNS_DISPLAY_NAME_BYTES);
    if cleaned.is_empty() {
        peer_id.display_short()
    } else {
        cleaned
    }
}

pub(crate) fn new_session_id() -> String {
    match csprng_bytes::<12>() {
        Ok(b) => encode_hex_lower(&b),
        Err(_) => format!("sess-{}", now_unix_ms()),
    }
}

pub(crate) fn encode_hex_lower(bytes: &[u8]) -> String {
    const LUT: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(char::from(LUT[usize::from(b >> 4)]));
        out.push(char::from(LUT[usize::from(b & 0x0F)]));
    }
    out
}

pub(crate) fn decode_hex(raw: &str) -> Option<Vec<u8>> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || !trimmed.len().is_multiple_of(2) {
        return None;
    }
    let bytes = trimmed.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    let mut i = 0;
    while i < bytes.len() {
        let hi = hex_nibble(bytes[i])?;
        let lo = hex_nibble(bytes[i + 1])?;
        out.push((hi << 4) | lo);
        i += 2;
    }
    Some(out)
}

const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Reconciles stale open mesh sessions and runs 21-day retention pruning on startup.
pub(crate) fn reconcile_and_prune_on_start(
    store: &Store,
    startup_now: i64,
) -> cc_protocol::state::MeshSessionTracker {
    use cc_protocol::state::MeshSessionTracker;
    let tracker = match store.reconcile_open_mesh_sessions(startup_now) {
        Ok(Some(resumed)) => {
            let started_ms = u64::try_from(resumed.started_at_ms).unwrap_or(0);
            let left_ms = u64::try_from(
                resumed
                    .last_peer_left_at_ms
                    .unwrap_or(resumed.updated_at_ms),
            )
            .unwrap_or(0);
            MeshSessionTracker::restore_open_grace(resumed.session_id, started_ms, left_ms)
        }
        Ok(None) => MeshSessionTracker::new(),
        Err(_) => {
            warn!(
                subsystem = "history",
                event = "reconcile_sessions_failed",
                "failed to reconcile open mesh sessions at startup"
            );
            MeshSessionTracker::new()
        }
    };
    if let Ok(report) = store.prune_expired(startup_now) {
        tracing::info!(
            subsystem = "history",
            event = "startup_prune",
            pruned_events = report.pruned_events as u64,
            pruned_sessions = report.pruned_sessions as u64,
            pruned_tombstones = report.pruned_tombstones as u64,
            "pruned expired history records"
        );
    }
    tracker
}
