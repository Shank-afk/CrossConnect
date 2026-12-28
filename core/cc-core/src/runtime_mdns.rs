//! LAN mDNS advertisement, browsing, thread lifecycle, and auto-reconnect scheduling.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use cc_net::discovery::{MdnsAdvertisement, MdnsDiscovery, parse_resolved_service};
use cc_protocol::identity::PeerId;
use mdns_sd::ServiceEvent;
use tokio::sync::watch;
use tracing::warn;

use crate::api_types::NearbyPeerDto;
use crate::runtime::CoreRuntime;
use crate::runtime_dto::current_os_proto;
use crate::runtime_pairing_init::os_proto_to_dto;

impl CoreRuntime {
    pub(crate) fn current_mdns_advertisement(&self) -> MdnsAdvertisement {
        let pairing_open = self.pairing_open.load(Ordering::Acquire);
        let pair_port = if pairing_open {
            let p = self.active_pair_port.load(Ordering::Acquire);
            (p != 0).then_some(p)
        } else {
            None
        };
        MdnsAdvertisement {
            peer_id: self.peer_id(),
            display_name: self.current_display_name(),
            os_kind: current_os_proto(),
            quic_port: self.quic_port,
            pairing_open,
            pair_port,
            capabilities_hint: String::new(),
        }
    }

    pub(crate) fn set_pairing_window_state(&self, open: bool, port: u16) {
        self.active_pair_port
            .store(if open { port } else { 0 }, Ordering::Release);
        self.pairing_open.store(open, Ordering::Release);
    }

    pub(crate) fn publish_mdns_advertisement(&self) {
        let tx_opt = self.mdns_adv_tx.lock().ok().and_then(|g| g.clone());
        let Some(tx) = tx_opt else {
            return;
        };
        let _ = tx.send(self.current_mdns_advertisement());
    }

    pub(crate) fn start_mdns(self: &Arc<Self>, shutdown_rx: watch::Receiver<bool>) {
        let discovery = match MdnsDiscovery::new() {
            Ok(d) => d,
            Err(err) => {
                self.set_discovery_warning(format!(
                    "LAN discovery unavailable ({err}). Use manual IP:port or Hotspot/USB tethering."
                ));
                return;
            }
        };
        let adv = self.current_mdns_advertisement();
        if let Err(err) = discovery.advertise(&adv, &[]) {
            warn!(
                subsystem = "mdns",
                event = "advertise_failed",
                "mDNS initial advertise failed"
            );
            self.set_discovery_warning(format!(
                "LAN discovery advertise failed ({err}). Peers can still connect via manual IP:port."
            ));
        }
        let rx = match discovery.browse() {
            Ok(rx) => rx,
            Err(err) => {
                warn!(
                    subsystem = "mdns",
                    event = "browse_failed",
                    "mDNS browse failed; shutting down daemon"
                );
                let _ = discovery.shutdown();
                self.set_discovery_warning(format!(
                    "LAN discovery browse unavailable ({err}). Use manual IP:port or Hotspot/USB tethering."
                ));
                return;
            }
        };
        let (adv_tx, adv_rx) = std::sync::mpsc::channel::<MdnsAdvertisement>();
        if let Ok(mut slot) = self.mdns_adv_tx.lock() {
            *slot = Some(adv_tx);
        }
        let self_short = self.peer_id().short_hex();
        let rt = self.clone();
        let handle = std::thread::Builder::new()
            .name("cc-mdns".to_owned())
            .spawn(move || {
                let mut last_adv = adv;
                while !*shutdown_rx.borrow() {
                    while let Ok(next_adv) = adv_rx.try_recv() {
                        if next_adv != last_adv {
                            if discovery.advertise(&next_adv, &[]).is_err() {
                                warn!(
                                    subsystem = "mdns",
                                    event = "re_advertise_failed",
                                    "mDNS advertisement update failed"
                                );
                            }
                            last_adv = next_adv;
                        }
                    }
                    match rx.recv_timeout(Duration::from_millis(400)) {
                        Ok(ServiceEvent::ServiceResolved(info)) => {
                            if let Some(peer) = parse_resolved_service(&info)
                                && peer.peer_id_hint != self_short
                            {
                                rt.handle_resolved_mdns_peer(peer);
                            }
                        }
                        Ok(ServiceEvent::ServiceRemoved(_, fullname)) => {
                            let clean = cc_net::discovery::sanitize_display_name(&fullname);
                            if let Ok(mut map) = rt.nearby_peers.lock() {
                                map.remove(&clean);
                            }
                            rt.notify_changed();
                        }
                        Ok(_) | Err(_) => {}
                    }
                }
                let _ = discovery.shutdown();
            });
        match handle {
            Ok(join) => {
                if let Ok(mut slot) = self.mdns_thread.lock() {
                    *slot = Some(join);
                }
            }
            Err(err) => {
                if let Ok(mut slot) = self.mdns_adv_tx.lock() {
                    *slot = None;
                }
                self.set_discovery_warning(format!(
                    "LAN discovery thread failed to start ({err}). Use manual IP:port."
                ));
            }
        }
    }

    fn handle_resolved_mdns_peer(self: &Arc<Self>, peer: cc_net::discovery::DiscoveredPeer) {
        let matching_paired: Vec<PeerId> = self
            .store
            .list_peers()
            .ok()
            .map(|peers| {
                peers
                    .into_iter()
                    .filter(|p| p.peer_id.short_hex() == peer.peer_id_hint)
                    .map(|p| p.peer_id)
                    .collect()
            })
            .unwrap_or_default();

        // Try auto-reconnect for every paired peer sharing this 32-bit hint
        // (mTLS certificate pinning enforces true cryptographic identity).
        if !matching_paired.is_empty()
            && let Some(&addr) = peer.addrs.first()
        {
            for pid in &matching_paired {
                self.maybe_auto_reconnect(*pid, addr);
            }
            // Do not hide a colliding unpaired device advertising an active pairing window.
            if !peer.pairing_open && matching_paired.len() == 1 {
                if let Ok(mut map) = self.nearby_peers.lock() {
                    map.remove(&peer.instance_fullname);
                }
                return;
            }
        }

        let dto = NearbyPeerDto {
            peer_id_hint: peer.peer_id_hint,
            display_name: peer.display_name,
            os_kind: os_proto_to_dto(peer.os_kind),
            addrs: peer.addrs.iter().map(ToString::to_string).collect(),
            quic_port: peer.quic_port,
            pairing_open: peer.pairing_open,
            pair_port: peer.pair_port,
        };
        if let Ok(mut map) = self.nearby_peers.lock() {
            map.insert(peer.instance_fullname, dto);
        }
        self.notify_changed();
    }

    fn set_discovery_warning(&self, msg: String) {
        if let Ok(mut w) = self.discovery_warning.write() {
            *w = Some(msg);
        }
    }

    pub(crate) fn maybe_auto_reconnect(self: &Arc<Self>, peer_id: PeerId, addr: SocketAddr) {
        let already_online = self.active_peers.lock().ok().is_some_and(|m| {
            m.get(&peer_id).is_some_and(|s| {
                s.conns
                    .iter()
                    .any(|c| c.connection().close_reason().is_none())
            })
        });
        if already_online {
            return;
        }
        let should_try = {
            let Ok(mut attempts) = self.last_reconnect_attempt.lock() else {
                return;
            };
            let now = Instant::now();
            let too_soon = attempts
                .get(&peer_id)
                .is_some_and(|prev| now.duration_since(*prev) < Duration::from_secs(5));
            if too_soon {
                false
            } else {
                attempts.insert(peer_id, now);
                true
            }
        };
        if !should_try {
            return;
        }
        let rt = self.clone();
        self.tokio_handle.spawn(async move {
            if let Err(err) = rt.connect_peer(addr).await {
                warn!(
                    subsystem = "mdns",
                    event = "mdns_dial_failed",
                    peer_id = %peer_id.short_hex(),
                    quic_port = addr.port(),
                    "mDNS auto-reconnect dial failed: {err}"
                );
            }
        });
    }
}
