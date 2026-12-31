//! Persisted last-known peer addresses, startup auto-reconnect, and manual reconnect.
//!
//! Uses SQLite `app_settings` (`peer_last_addr:<peer_id_hex>`) so `store/migrations.rs`
//! stays unchanged while enabling instant reconnect on multicast-filtered Wi-Fi routers.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use cc_net::reconnect::{BACKOFF_MAX_MS, ReconnectBackoff};
use cc_protocol::identity::PeerId;
use tokio::sync::watch;
use tokio::task::JoinSet;
use tracing::{info, warn};

use crate::runtime::CoreRuntime;
use crate::runtime_addr::parse_manual_socket_addr;

const KEY_PREFIX: &str = "peer_last_addr:";
const IDLE_CHECK_INTERVAL: Duration = Duration::from_secs(8);
const RECONNECT_DIAL_TIMEOUT: Duration = Duration::from_secs(4);
const RECONNECT_DEBOUNCE: Duration = Duration::from_secs(3);

fn setting_key(peer_id: PeerId) -> String {
    format!("{KEY_PREFIX}{}", peer_id.to_hex())
}

async fn wait_or_wake(
    shutdown_rx: &mut watch::Receiver<bool>,
    wake: &tokio::sync::Notify,
    delay: Duration,
) -> (bool, bool) {
    tokio::select! {
        changed = shutdown_rx.changed() => (!(changed.is_err() || *shutdown_rx.borrow()), false),
        () = wake.notified() => (true, true),
        () = tokio::time::sleep(delay) => (true, false),
    }
}

impl CoreRuntime {
    /// Persists the normalized `IP:port` hint for an authenticated or paired peer.
    pub(crate) fn save_last_peer_addr(
        &self,
        peer_id: PeerId,
        raw_addr: SocketAddr,
        port_override: Option<u16>,
    ) {
        let ip = match raw_addr.ip() {
            IpAddr::V4(v4) => IpAddr::V4(v4),
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
        };
        let port = port_override
            .or_else(|| {
                self.load_last_peer_addr(peer_id)
                    .and_then(|s| parse_manual_socket_addr(&s).ok())
                    .map(|sock| sock.port())
            })
            .filter(|&p| p != 0)
            .unwrap_or(cc_protocol::DEFAULT_QUIC_PORT);
        let formatted = match raw_addr {
            SocketAddr::V6(v6) if matches!(ip, IpAddr::V6(_)) && v6.scope_id() != 0 => {
                format!("[{ip}%{}]:{port}", v6.scope_id())
            }
            _ => SocketAddr::new(ip, port).to_string(),
        };
        let _ = self.store.set_setting(&setting_key(peer_id), &formatted);
    }

    /// Removes a peer's saved address hint when revoked.
    pub(crate) fn clear_last_peer_addr(&self, peer_id: PeerId) {
        let _ = self.store.delete_setting(&setting_key(peer_id));
    }

    /// Returns the saved `IP:port` hint for `peer_id`, if any.
    pub(crate) fn load_last_peer_addr(&self, peer_id: PeerId) -> Option<String> {
        self.store
            .get_setting(&setting_key(peer_id))
            .ok()
            .flatten()
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
    }

    /// Dials the saved address for `peer_id_hex` (explicit user Reconnect button).
    pub async fn reconnect_peer(self: &Arc<Self>, peer_id_hex: &str) -> Result<String, String> {
        let peer_id = PeerId::from_hex(peer_id_hex).map_err(|e| e.to_string())?;
        if self
            .store
            .get_peer(peer_id)
            .map_err(|e| e.to_string())?
            .is_none()
        {
            return Err("device is not paired".to_owned());
        }
        let saved = self
            .load_last_peer_addr(peer_id)
            .ok_or_else(|| "No saved address yet — use Add by IP once to connect.".to_owned())?;
        let sock = parse_manual_socket_addr(&saved)?;
        let connected = tokio::time::timeout(RECONNECT_DIAL_TIMEOUT, self.connect_peer(sock))
            .await
            .map_err(|_| "Peer unreachable yet — retrying automatically.".to_owned())??;
        Ok(connected.to_hex())
    }

    /// Claims a per-peer reconnect debounce slot if `min_interval` has elapsed since last dial.
    pub(crate) fn try_claim_reconnect_slot(&self, peer_id: PeerId, min_interval: Duration) -> bool {
        let Ok(mut map) = self.last_reconnect_attempt.lock() else {
            return false;
        };
        let now = std::time::Instant::now();
        let too_soon = map
            .get(&peer_id)
            .is_some_and(|prev| now.duration_since(*prev) < min_interval);
        if too_soon {
            return false;
        }
        map.insert(peer_id, now);
        true
    }

    /// Reconnects offline paired peers using `ReconnectBackoff` (`250 ms -> 15 s ±20%`).
    /// Emits zero traffic while all pinned peers are online.
    pub(crate) fn spawn_auto_reconnect_loop(
        self: &Arc<Self>,
        mut shutdown_rx: watch::Receiver<bool>,
    ) {
        let rt = self.clone();
        self.tokio_handle.spawn(async move {
            let mut backoff = ReconnectBackoff::new();
            loop {
                let any_offline = rt.attempt_saved_reconnects().await;
                let delay = if any_offline {
                    backoff
                        .next_delay()
                        .unwrap_or_else(|_| Duration::from_millis(BACKOFF_MAX_MS))
                } else {
                    backoff.reset();
                    IDLE_CHECK_INTERVAL
                };
                let (keep_going, woken) =
                    wait_or_wake(&mut shutdown_rx, &rt.reconnect_wake, delay).await;
                if !keep_going {
                    return;
                }
                if woken {
                    backoff.reset();
                }
            }
        });
    }

    /// Clears debounce state, resets backoff, and wakes the reconnect loop immediately.
    pub fn wake_auto_reconnect(&self) {
        if let Ok(mut map) = self.last_reconnect_attempt.lock() {
            map.clear();
        }
        self.reconnect_wake.notify_one();
    }

    async fn attempt_saved_reconnects(self: &Arc<Self>) -> bool {
        let Ok(peers) = self.store.list_peers() else {
            return false;
        };
        let mut any_offline = false;
        let mut dials = JoinSet::new();
        for peer in peers {
            if !self.transport.pins().contains_peer(peer.peer_id)
                || self.get_live_conn_public(peer.peer_id).is_some()
            {
                continue;
            }
            let Some(saved) = self.load_last_peer_addr(peer.peer_id) else {
                continue;
            };
            let Ok(sock) = parse_manual_socket_addr(&saved) else {
                continue;
            };
            any_offline = true;
            if !self.try_claim_reconnect_slot(peer.peer_id, RECONNECT_DEBOUNCE) {
                continue;
            }
            let rt = self.clone();
            let peer_id = peer.peer_id;
            dials.spawn(async move {
                match tokio::time::timeout(RECONNECT_DIAL_TIMEOUT, rt.connect_peer(sock)).await {
                    Ok(Ok(_)) => {
                        info!(
                            subsystem = "quic",
                            event = "auto_reconnect_succeeded",
                            peer_id = %peer_id.short_hex(),
                            "reconnected paired peer via saved address"
                        );
                        true
                    }
                    Ok(Err(err)) => {
                        warn!(
                            subsystem = "quic",
                            event = "auto_reconnect_failed",
                            peer_id = %peer_id.short_hex(),
                            "saved-address reconnect attempt failed: {err}"
                        );
                        false
                    }
                    Err(_) => {
                        warn!(
                            subsystem = "quic",
                            event = "auto_reconnect_timeout",
                            peer_id = %peer_id.short_hex(),
                            "saved-address reconnect attempt timed out"
                        );
                        false
                    }
                }
            });
        }
        let mut any_failed = false;
        while let Some(res) = dials.join_next().await {
            if !matches!(res, Ok(true)) {
                any_failed = true;
            }
        }
        any_failed || (any_offline && self.has_offline_pinned_peer_with_addr())
    }

    fn has_offline_pinned_peer_with_addr(&self) -> bool {
        let Ok(peers) = self.store.list_peers() else {
            return false;
        };
        peers.into_iter().any(|peer| {
            self.transport.pins().contains_peer(peer.peer_id)
                && self.get_live_conn_public(peer.peer_id).is_none()
                && self
                    .load_last_peer_addr(peer.peer_id)
                    .is_some_and(|s| parse_manual_socket_addr(&s).is_ok())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reconnect_missing_peer_and_addr_fail_cleanly() {
        let dir = std::env::temp_dir().join(format!(
            "cc_reconnect_test_{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        let _ = std::fs::create_dir_all(&dir);
        let Ok(rt) = CoreRuntime::start(crate::runtime::RuntimeConfig {
            data_dir: dir.to_string_lossy().into_owned(),
            default_display_name: "MacTest".to_owned(),
            bind_ip: IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            preferred_port: Some(0),
            enable_mdns: false,
        }) else {
            panic!("runtime start");
        };
        let pid = PeerId::from_bytes([9u8; 32]);
        let sock = SocketAddr::new(IpAddr::V4(std::net::Ipv4Addr::new(192, 168, 1, 8)), 48900);
        rt.save_last_peer_addr(pid, sock, Some(48900));
        assert_eq!(
            rt.load_last_peer_addr(pid).as_deref(),
            Some("192.168.1.8:48900")
        );
        rt.clear_last_peer_addr(pid);
        assert!(rt.load_last_peer_addr(pid).is_none());
        let missing = rt.tokio_handle().block_on(rt.reconnect_peer(&pid.to_hex()));
        assert!(missing.is_err());
        rt.shutdown();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
