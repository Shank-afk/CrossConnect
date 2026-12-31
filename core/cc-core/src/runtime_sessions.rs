//! Active QUIC peer session lifecycle, control loop, ping RTT, and Mesh Session persistence.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use cc_net::PeerConnection as NetPeerConn;
use cc_net::transport::PeerConnection;
use cc_protocol::identity::PeerId;
use cc_protocol::state::MeshSessionEvent;
use cc_protocol::wire::StreamKind;
use tokio::sync::watch;
use tracing::info;

use crate::ffi_bridge::notify_host_status_changed;
use crate::runtime::CoreRuntime;
use crate::runtime_identity::new_session_id;
use crate::store::{StoredMeshSession, now_unix_ms};

const PRUNE_INTERVAL: Duration = Duration::from_secs(6 * 60 * 60);
const SESSION_TICK_INTERVAL: Duration = Duration::from_secs(30);

pub(crate) struct LivePeerState {
    pub(crate) conns: Vec<NetPeerConn>,
    pub(crate) rtt_ms: Option<u32>,
}

fn has_open_conn(st: &LivePeerState) -> bool {
    st.conns
        .iter()
        .any(|c| c.connection().close_reason().is_none())
}

impl CoreRuntime {
    /// Returns the concise status line displayed in the Android Foreground Service notification.
    #[must_use]
    pub fn status_summary(&self) -> String {
        let Ok(map) = self.active_peers.lock() else {
            return "Ready".to_owned();
        };
        let online_count = map.values().filter(|s| has_open_conn(s)).count();
        if online_count == 0 {
            return "Ready · Listening on LAN".to_owned();
        }
        if let Some((pid, st)) = map.iter().find(|(_, s)| has_open_conn(s)) {
            let name = self
                .store
                .get_peer(*pid)
                .ok()
                .flatten()
                .map_or_else(|| pid.display_short(), |p| p.display_name);
            return match st.rtt_ms {
                Some(rtt) => format!("Connected to {name} · {rtt} ms"),
                None => format!("Connected to {name}"),
            };
        }
        format!("{online_count} devices connected")
    }

    /// Connects manually to an already-paired peer at `addr` (serialized safely against revoke).
    pub async fn connect_peer(self: &Arc<Self>, addr: SocketAddr) -> Result<PeerId, String> {
        let conn = self
            .transport
            .connect_peer(addr)
            .await
            .map_err(|e| e.to_string())?;
        let peer_id = conn.peer_id();
        {
            let _guard = self
                .trust_lock
                .lock()
                .map_err(|_| "trust lock poisoned".to_owned())?;
            if self
                .store
                .get_peer(peer_id)
                .map_err(|e| e.to_string())?
                .is_none()
                || !self.transport.pins().contains_peer(peer_id)
            {
                conn.close_revoked();
                return Err("peer revoked".to_owned());
            }
            let _ = self.store.touch_peer_last_seen(peer_id, now_unix_ms());
            self.save_last_peer_addr(peer_id, addr, Some(addr.port()));
            self.register_live_conn(conn.clone());
        }
        self.notify_changed();
        notify_host_status_changed();
        let rt_conn = self.clone();
        self.tokio_handle.spawn(async move {
            rt_conn.serve_peer_connection(conn).await;
        });
        Ok(peer_id)
    }

    /// Sends a control-stream `Ping` to an active peer and records measured RTT in milliseconds.
    pub async fn ping_peer(&self, peer_id_hex: &str) -> Result<u32, String> {
        let peer_id = PeerId::from_hex(peer_id_hex).map_err(|e| e.to_string())?;
        let conn = self
            .get_live_conn(peer_id)
            .ok_or_else(|| "peer is offline".to_owned())?;
        let (mut send, mut recv) = conn
            .open_stream(StreamKind::Control)
            .await
            .map_err(|e| e.to_string())?;
        let rtt = conn
            .ping(
                &mut send,
                &mut recv,
                u64::try_from(now_unix_ms()).unwrap_or(1),
            )
            .await
            .map_err(|e| e.to_string())?;
        let rtt_ms = u32::try_from(rtt.as_millis()).unwrap_or(u32::MAX);
        if let Ok(mut map) = self.active_peers.lock()
            && let Some(st) = map.get_mut(&peer_id)
        {
            st.rtt_ms = Some(rtt_ms);
        }
        self.notify_changed();
        notify_host_status_changed();
        Ok(rtt_ms)
    }

    pub(crate) fn spawn_app_accept_loop(self: &Arc<Self>, mut shutdown_rx: watch::Receiver<bool>) {
        let rt = self.clone();
        self.tokio_handle.spawn(async move {
            loop {
                tokio::select! {
                    changed = shutdown_rx.changed() => {
                        if changed.is_err() || *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    accepted = rt.transport.accept_peer_once() => {
                        match accepted {
                            Ok(conn) => {
                                let peer_id = conn.peer_id();
                                let allowed = {
                                    let Ok(_guard) = rt.trust_lock.lock() else {
                                        conn.close_revoked();
                                        continue;
                                    };
                                    if rt.store.get_peer(peer_id).ok().flatten().is_none() {
                                        conn.close_revoked();
                                        false
                                    } else {
                                        let _ = rt.store.touch_peer_last_seen(peer_id, now_unix_ms());
                                        rt.save_last_peer_addr(
                                            peer_id,
                                            conn.connection().remote_address(),
                                            None,
                                        );
                                        rt.register_live_conn(conn.clone());
                                        info!(subsystem = "quic", event = "peer_accepted", peer_id = %peer_id.short_hex(), "accepted authenticated peer connection");
                                        true
                                    }
                                };
                                if allowed {
                                    rt.notify_changed();
                                    notify_host_status_changed();
                                    let rt_conn = rt.clone();
                                    tokio::spawn(async move {
                                        rt_conn.serve_peer_connection(conn).await;
                                    });
                                }
                            }
                            Err(cc_net::NetError::Closed) => break,
                            Err(_) => {}
                        }
                    }
                }
            }
        });
    }

    async fn serve_peer_connection(self: &Arc<Self>, conn: PeerConnection) {
        let peer_id = conn.peer_id();
        crate::runtime_dispatch::serve_authenticated_peer(self.clone(), conn.clone()).await;
        self.unregister_live_conn(peer_id, &conn);
        self.notify_changed();
        notify_host_status_changed();
    }

    pub(crate) fn spawn_housekeeping_loop(
        self: &Arc<Self>,
        mut shutdown_rx: watch::Receiver<bool>,
    ) {
        let rt = self.clone();
        self.tokio_handle.spawn(async move {
            let mut prune_tick = tokio::time::interval(PRUNE_INTERVAL);
            prune_tick.tick().await;
            let mut session_tick = tokio::time::interval(SESSION_TICK_INTERVAL);
            let mut watchdog_tick = tokio::time::interval(Duration::from_millis(250));
            loop {
                tokio::select! {
                    changed = shutdown_rx.changed() => {
                        if changed.is_err() || *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    _ = prune_tick.tick() => {
                        let _ = rt.store.prune_expired(now_unix_ms());
                    }
                    _ = session_tick.tick() => {
                        rt.tick_mesh_session();
                    }
                    _ = watchdog_tick.tick() => {
                        if rt.kvm_router.check_watchdog() {
                            rt.notify_changed();
                        }
                    }
                }
            }
        });
    }

    fn register_live_conn(&self, conn: NetPeerConn) {
        let peer_id = conn.peer_id();
        let transitioned_online = {
            let Ok(mut map) = self.active_peers.lock() else {
                return;
            };
            let entry = map.entry(peer_id).or_insert_with(|| LivePeerState {
                conns: Vec::new(),
                rtt_ms: None,
            });
            entry
                .conns
                .retain(|c| c.connection().close_reason().is_none());
            let was_empty = entry.conns.is_empty();
            entry.conns.push(conn);
            was_empty
        };
        if transitioned_online {
            self.on_unique_peer_connected(peer_id);
        }
    }

    fn unregister_live_conn(&self, peer_id: PeerId, conn: &NetPeerConn) {
        let transitioned_offline = {
            let Ok(mut map) = self.active_peers.lock() else {
                return;
            };
            let Some(entry) = map.get_mut(&peer_id) else {
                return;
            };
            let stable_id = conn.connection().stable_id();
            entry.conns.retain(|c| {
                c.connection().stable_id() != stable_id && c.connection().close_reason().is_none()
            });
            if entry.conns.is_empty() {
                map.remove(&peer_id);
                true
            } else {
                false
            }
        };
        if transitioned_offline {
            self.on_unique_peer_disconnected();
            self.wake_auto_reconnect();
        }
    }

    pub(crate) fn remove_all_live_conns(&self, peer_id: PeerId) {
        let removed = self
            .active_peers
            .lock()
            .ok()
            .and_then(|mut map| map.remove(&peer_id))
            .is_some();
        if removed {
            self.on_unique_peer_disconnected();
        }
    }

    pub(crate) fn get_live_conn_public(&self, peer_id: PeerId) -> Option<NetPeerConn> {
        self.get_live_conn(peer_id)
    }
    /// Returns `true` if `peer_id` still has another open connection besides `excluded_stable_id`.
    pub(crate) fn has_other_live_conn(&self, peer_id: PeerId, excluded_stable_id: usize) -> bool {
        let Ok(mut map) = self.active_peers.lock() else {
            return false;
        };
        let Some(entry) = map.get_mut(&peer_id) else {
            return false;
        };
        entry
            .conns
            .retain(|c| c.connection().close_reason().is_none());
        entry
            .conns
            .iter()
            .any(|c| c.connection().stable_id() != excluded_stable_id)
    }

    /// Returns the active Mesh Session ID, opening one immediately if none exists.
    pub(crate) fn ensure_active_session_id(&self, peer_id: PeerId) -> String {
        crate::runtime_dispatch::ensure_active_session_id(self, peer_id)
    }

    fn get_live_conn(&self, peer_id: PeerId) -> Option<NetPeerConn> {
        let mut map = self.active_peers.lock().ok()?;
        let entry = map.get_mut(&peer_id)?;
        entry
            .conns
            .retain(|c| c.connection().close_reason().is_none());
        // Always prefer the newest connection so a stale half-open socket after a
        // Wi-Fi toggle never shadows a freshly reconnected session.
        entry.conns.last().cloned()
    }

    pub(crate) fn on_unique_peer_connected(&self, peer_id: PeerId) {
        let now = u64::try_from(now_unix_ms()).unwrap_or(0);
        let now_i64 = i64::try_from(now).unwrap_or(0);
        let event = {
            let Ok(mut tracker) = self.session_tracker.lock() else {
                return;
            };
            tracker.on_peer_connected(now, new_session_id)
        };
        match event {
            MeshSessionEvent::Opened {
                session_id,
                started_at_ms,
            } => {
                self.save_open_mesh_session(session_id, peer_id, started_at_ms, now_i64);
            }
            MeshSessionEvent::Rotated {
                closed,
                opened_session_id,
                started_at_ms,
            } => {
                let _ = self.store.close_mesh_session(
                    &closed.session_id,
                    i64::try_from(closed.ended_at_ms).unwrap_or(0),
                    now_i64,
                );
                self.save_open_mesh_session(opened_session_id, peer_id, started_at_ms, now_i64);
            }
            MeshSessionEvent::Rejoined { session_id }
            | MeshSessionEvent::PeerAdded { session_id, .. } => {
                self.save_open_mesh_session(session_id, peer_id, now, now_i64);
            }
            _ => {}
        }
    }

    fn save_open_mesh_session(
        &self,
        session_id: String,
        peer_id: PeerId,
        started_at_ms: u64,
        updated_at_ms: i64,
    ) {
        let _ = self.store.upsert_mesh_session(&StoredMeshSession {
            session_id,
            started_at_ms: i64::try_from(started_at_ms).unwrap_or(0),
            ended_at_ms: None,
            last_peer_left_at_ms: None,
            origin_peer_id: self.peer_id(),
            participants: vec![self.peer_id(), peer_id],
            updated_at_ms,
        });
    }

    fn on_unique_peer_disconnected(&self) {
        let now = u64::try_from(now_unix_ms()).unwrap_or(0);
        let now_i64 = i64::try_from(now).unwrap_or(0);
        let event = {
            let Ok(mut tracker) = self.session_tracker.lock() else {
                return;
            };
            tracker.on_peer_disconnected(now)
        };
        if let MeshSessionEvent::GraceStarted { session_id, .. } = event {
            let _ = self
                .store
                .mark_mesh_session_grace(&session_id, now_i64, now_i64);
        }
    }

    fn tick_mesh_session(&self) {
        let now = u64::try_from(now_unix_ms()).unwrap_or(0);
        let closed = self
            .session_tracker
            .lock()
            .ok()
            .and_then(|mut t| t.tick(now));
        if let Some(c) = closed {
            let _ = self.store.close_mesh_session(
                &c.session_id,
                i64::try_from(c.ended_at_ms).unwrap_or(0),
                i64::try_from(now).unwrap_or(0),
            );
            self.notify_changed();
        }
    }
}
