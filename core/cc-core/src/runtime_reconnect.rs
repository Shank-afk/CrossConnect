//! Persisted last-known peer addresses, startup auto-reconnect, and manual reconnect.
//!
//! Uses SQLite `app_settings` (`peer_last_addr:<peer_id_hex>`) so `store/migrations.rs`
//! stays unchanged while enabling instant reconnect on multicast-filtered Wi-Fi routers.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use cc_protocol::identity::PeerId;
use tokio::sync::watch;
use tracing::{info, warn};

use crate::runtime::CoreRuntime;
use crate::runtime_addr::parse_manual_socket_addr;

const KEY_PREFIX: &str = "peer_last_addr:";
const STARTUP_DELAYS_MS: [u64; 3] = [300, 3_000, 10_000];
const PERIODIC_RECONNECT_MS: u64 = 8_000;
const RECONNECT_DIAL_TIMEOUT: Duration = Duration::from_secs(6);
const RECONNECT_DEBOUNCE: Duration = Duration::from_secs(3);

fn setting_key(peer_id: PeerId) -> String {
    format!("{KEY_PREFIX}{}", peer_id.to_hex())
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

    /// Continuously reconnects offline paired peers using saved addresses (startup burst
    /// followed by gentle `8 s` checks while any pinned peer is offline; zero traffic when online).
    pub(crate) fn spawn_auto_reconnect_loop(
        self: &Arc<Self>,
        mut shutdown_rx: watch::Receiver<bool>,
    ) {
        let rt = self.clone();
        self.tokio_handle.spawn(async move {
            for delay_ms in STARTUP_DELAYS_MS {
                tokio::select! {
                    changed = shutdown_rx.changed() => {
                        if changed.is_err() || *shutdown_rx.borrow() {
                            return;
                        }
                    }
                    () = tokio::time::sleep(Duration::from_millis(delay_ms)) => {}
                }
                let _ = rt.attempt_saved_reconnects().await;
            }
            loop {
                tokio::select! {
                    changed = shutdown_rx.changed() => {
                        if changed.is_err() || *shutdown_rx.borrow() {
                            return;
                        }
                    }
                    () = tokio::time::sleep(Duration::from_millis(PERIODIC_RECONNECT_MS)) => {}
                }
                let _ = rt.attempt_saved_reconnects().await;
            }
        });
    }

    /// Triggers one background pass dialing offline paired peers with saved addresses.
    pub(crate) fn trigger_saved_reconnect_once(self: &Arc<Self>) {
        let rt = self.clone();
        self.tokio_handle.spawn(async move {
            let _ = rt.attempt_saved_reconnects().await;
        });
    }

    async fn attempt_saved_reconnects(self: &Arc<Self>) -> usize {
        let Ok(peers) = self.store.list_peers() else {
            return 0;
        };
        let mut offline_with_addr = 0usize;
        for peer in peers {
            if !self.transport.pins().contains_peer(peer.peer_id) {
                continue;
            }
            if self.get_live_conn_public(peer.peer_id).is_some() {
                continue;
            }
            let Some(saved) = self.load_last_peer_addr(peer.peer_id) else {
                continue;
            };
            let Ok(sock) = parse_manual_socket_addr(&saved) else {
                continue;
            };
            let should_dial = self
                .last_reconnect_attempt
                .lock()
                .ok()
                .is_some_and(|mut m| {
                    let now = std::time::Instant::now();
                    let too_soon = m
                        .get(&peer.peer_id)
                        .is_some_and(|prev| now.duration_since(*prev) < RECONNECT_DEBOUNCE);
                    if too_soon {
                        false
                    } else {
                        m.insert(peer.peer_id, now);
                        true
                    }
                });
            if !should_dial {
                offline_with_addr += 1;
                continue;
            }
            offline_with_addr += 1;
            match tokio::time::timeout(RECONNECT_DIAL_TIMEOUT, self.connect_peer(sock)).await {
                Ok(Ok(_)) => {
                    info!(
                        subsystem = "quic",
                        event = "auto_reconnect_succeeded",
                        peer_id = %peer.peer_id.short_hex(),
                        "reconnected paired peer via saved address"
                    );
                    offline_with_addr = offline_with_addr.saturating_sub(1);
                }
                Ok(Err(err)) => {
                    warn!(
                        subsystem = "quic",
                        event = "auto_reconnect_failed",
                        peer_id = %peer.peer_id.short_hex(),
                        "saved-address reconnect attempt failed: {err}"
                    );
                }
                Err(_) => {
                    warn!(
                        subsystem = "quic",
                        event = "auto_reconnect_timeout",
                        peer_id = %peer.peer_id.short_hex(),
                        "saved-address reconnect attempt timed out"
                    );
                }
            }
        }
        offline_with_addr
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
