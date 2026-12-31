//! Pairing, revocation, identity rotation, and permission/control operations on [`CoreRuntime`].

use std::net::{IpAddr, SocketAddr, SocketAddrV6};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use cc_net::PairedPeerRecord;
use cc_net::identity::DeviceIdentity;
use cc_platform::{HostShimRegistry, PermissionTarget};
use cc_protocol::identity::PeerId;
use tracing::warn;

use crate::api_types::{LocalDeviceDto, PeerRoleDto, PendingPairDto, PinOfferDto, QrOfferDto};
use crate::ffi_bridge::notify_host_status_changed;
use crate::runtime::{CoreRuntime, SETTING_DISPLAY_NAME, SETTING_ONBOARDING_DONE};
use crate::runtime_addr::parse_manual_socket_addr;
use crate::runtime_dto::dto_to_role;
use crate::runtime_identity::{persist_local_cert_der, sanitize_name, sanitize_remote_name};
use crate::runtime_pairing::{PairingHostContext, open_pin_session, open_qr_session};
use crate::runtime_pairing_init::{join_pin_session, join_qr_session};
use crate::store::now_unix_ms;

impl CoreRuntime {
    /// Updates the local device display name.
    pub fn set_display_name(&self, name: &str) -> Result<LocalDeviceDto, String> {
        let clean = sanitize_name(name);
        self.store
            .set_setting(SETTING_DISPLAY_NAME, &clean)
            .map_err(|e| e.to_string())?;
        if let Ok(mut guard) = self.display_name.write() {
            *guard = clean;
        }
        self.publish_mdns_advertisement();
        self.notify_changed();
        Ok(self.local_device_dto())
    }

    /// Persists onboarding completion and initial device name.
    pub fn complete_onboarding(&self, name: &str) -> Result<LocalDeviceDto, String> {
        self.store
            .set_setting(SETTING_ONBOARDING_DONE, "1")
            .map_err(|e| e.to_string())?;
        self.set_display_name(name)
    }

    /// Opens a QR pairing window on the dedicated `crossconnect-pair/1` endpoint.
    pub async fn start_qr_pairing(self: &Arc<Self>) -> Result<QrOfferDto, String> {
        self.ensure_identity_not_pending_restart()?;
        let offer = open_qr_session(self.pairing_context(), self.bind_ip).await?;
        self.publish_mdns_advertisement();
        self.notify_changed();
        Ok(offer)
    }

    /// Opens a 6-digit PIN pairing window on the dedicated `crossconnect-pair/1` endpoint.
    pub async fn start_pin_pairing(self: &Arc<Self>) -> Result<PinOfferDto, String> {
        self.ensure_identity_not_pending_restart()?;
        let offer = open_pin_session(self.pairing_context(), self.bind_ip).await?;
        self.publish_mdns_advertisement();
        self.notify_changed();
        Ok(offer)
    }

    /// Initiates QR pairing against a scanned or pasted `cc://pair/v1?` URI.
    pub async fn join_qr_pairing(self: &Arc<Self>, uri: &str) -> Result<PendingPairDto, String> {
        self.ensure_identity_not_pending_restart()?;
        join_qr_session(self.pairing_context(), uri).await
    }

    /// Initiates SPAKE2 6-digit PIN pairing against a manual `IP:port` address.
    pub async fn join_pin_pairing(
        self: &Arc<Self>,
        addr: &str,
        pin: &str,
    ) -> Result<PendingPairDto, String> {
        self.ensure_identity_not_pending_restart()?;
        let sock = parse_manual_socket_addr(addr)?;
        join_pin_session(self.pairing_context(), sock, pin).await
    }

    /// Resolves a pending local pairing confirmation using strictly the **local** role selection.
    pub async fn confirm_pairing(
        &self,
        request_id: &str,
        accepted: bool,
        local_role: PeerRoleDto,
    ) -> Result<(), String> {
        let role = if accepted {
            Some(dto_to_role(local_role))
        } else {
            None
        };
        let sender = self
            .pairing
            .lock()
            .await
            .pending
            .remove(request_id)
            .map(|p| p.responder)
            .ok_or_else(|| "pairing confirmation request no longer active".to_owned())?;
        let _ = sender.send(role);
        self.notify_changed();
        Ok(())
    }

    /// Cancels any active pairing window or pending confirmation (local UI action only).
    pub async fn cancel_pairing(&self) {
        let mut guard = self.pairing.lock().await;
        guard.clear_pending();
        guard.abort_initiators();
        guard.stop_endpoint();
        guard.coordinator.cancel().await;
        drop(guard);
        self.set_pairing_window_state(false, 0);
        self.publish_mdns_advertisement();
        self.notify_changed();
    }

    /// Atomically revokes a paired peer (`TlsPinCache` erase + `ERR_PEER_REVOKED` close + SQLite hard-delete).
    pub fn revoke_peer(&self, peer_id_hex: &str) -> Result<(), String> {
        let peer_id = PeerId::from_hex(peer_id_hex).map_err(|e| e.to_string())?;
        {
            let _guard = self
                .trust_lock
                .lock()
                .map_err(|_| "trust lock poisoned".to_owned())?;
            let _ = self
                .transport
                .revoke_peer(peer_id)
                .map_err(|e| e.to_string())?;
            let _ = self.store.delete_peer(peer_id).map_err(|e| e.to_string())?;
            self.clear_last_peer_addr(peer_id);
            self.remove_all_live_conns(peer_id);
            self.gamepad_router.set_peer_authorized(peer_id, false);
            self.clear_peer_peripheral_state(peer_id);
        }
        self.notify_changed();
        notify_host_status_changed();
        Ok(())
    }

    /// Clears audio targets/playback and gamepad state/fallback keys for one peer.
    pub(crate) fn clear_peer_peripheral_state(&self, peer_id: PeerId) {
        if self.audio_router.on_peer_disconnected(peer_id) {
            crate::audio_ctrl::stop_loopback_if_present();
        }
        self.gamepad_router.on_peer_disconnected(peer_id);
    }

    /// Rotates the stored Ed25519 seed and matching `cert_der` atomically, revoking old peers.
    ///
    /// Blocks new pairing sessions until restart so pre-restart peers never bind the old key.
    pub fn regenerate_identity_seed(&self) -> Result<LocalDeviceDto, String> {
        let secret_store = HostShimRegistry::global().secret_store().ok_or_else(|| {
            "cannot rotate persistent identity without native Keychain/Keystore attached".to_owned()
        })?;
        let new_id = DeviceIdentity::generate().map_err(|e| e.to_string())?;
        secret_store
            .save_identity_seed(new_id.seed())
            .map_err(|e| e.to_string())?;
        persist_local_cert_der(&self.store, new_id.cert_der())?;
        self.identity_restart_required
            .store(true, Ordering::Release);
        let peers = self.store.list_peers().map_err(|e| e.to_string())?;
        let mut revoke_errors = Vec::new();
        for peer in peers {
            if let Err(err) = self.revoke_peer(&peer.peer_id.to_hex()) {
                warn!(
                    subsystem = "runtime",
                    event = "rotate_revoke_failed",
                    peer_id = %peer.peer_id.short_hex(),
                    "failed to revoke peer during identity rotation"
                );
                revoke_errors.push(err);
            }
        }
        self.notify_changed();
        if !revoke_errors.is_empty() {
            return Err(format!(
                "Identity rotated; restart CrossConnect. Some peer revocations failed ({}).",
                revoke_errors.len()
            ));
        }
        Ok(self.local_device_dto())
    }

    /// Triggers an immediate snapshot broadcast and reconnect wakeup after discovery refresh.
    pub fn refresh_discovery(self: &Arc<Self>) {
        self.wake_auto_reconnect();
        self.notify_changed();
    }

    /// Opens the OS Settings pane for `target_id`.
    pub fn open_permission_settings(target_id: &str) -> Result<(), String> {
        let target = PermissionTarget::from_id(target_id)
            .ok_or_else(|| format!("unknown permission target '{target_id}'"))?;
        HostShimRegistry::global()
            .permission_probe()
            .open_os_settings(target)
            .map_err(|e| e.to_string())
    }

    fn ensure_identity_not_pending_restart(&self) -> Result<(), String> {
        if self.identity_restart_required.load(Ordering::Acquire) {
            return Err(
                "Identity key rotated. Restart CrossConnect before pairing new devices.".to_owned(),
            );
        }
        Ok(())
    }

    fn pairing_context(self: &Arc<Self>) -> PairingHostContext {
        let rt_paired = self.clone();
        let rt_window = self.clone();
        let rt_changed = self.clone();
        PairingHostContext {
            identity: self.transport.identity().clone(),
            local_info: self.local_device_info_proto(),
            store: self.store.clone(),
            pairing: self.pairing.clone(),
            on_paired: Arc::new(move |record, peer_addr, is_initiator| {
                rt_paired.persist_and_pin_peer(record, peer_addr, is_initiator)
            }),
            on_pair_window: Arc::new(move |open, port| {
                rt_window.set_pairing_window_state(open, port);
            }),
            on_changed: Arc::new(move || {
                rt_changed.publish_mdns_advertisement();
                rt_changed.notify_changed();
            }),
        }
    }

    fn persist_and_pin_peer(
        self: &Arc<Self>,
        mut record: PairedPeerRecord,
        peer_addr: Option<SocketAddr>,
        is_initiator: bool,
    ) -> Result<(), String> {
        let peer_id = record.peer_id;
        let app_port = u16::try_from(record.remote_device_info.app_quic_port)
            .ok()
            .filter(|&p| p != 0)
            .unwrap_or(cc_protocol::DEFAULT_QUIC_PORT);
        {
            let _guard = self
                .trust_lock
                .lock()
                .map_err(|_| "trust lock poisoned".to_owned())?;
            let display = sanitize_remote_name(&record.remote_device_info.display_name, peer_id);
            let os_kind = record.remote_device_info.os_kind();
            if cfg!(target_os = "macos")
                && matches!(
                    os_kind,
                    cc_protocol::wire::proto::OsKind::Android
                        | cc_protocol::wire::proto::OsKind::Linux
                        | cc_protocol::wire::proto::OsKind::Windows
                )
            {
                record.local_permissions.remap_cmd_ctrl = true;
            }
            self.store
                .upsert_paired_peer(&record, &display, os_kind, now_unix_ms())
                .map_err(|err| format!("failed to persist paired peer: {err}"))?;
            if record.local_role == cc_protocol::permissions::PeerRole::Own {
                let _ = self.seed_default_roots_for_peer(peer_id);
            }
            self.transport
                .pins()
                .upsert(peer_id, record.cert_hash)
                .map_err(|err| format!("failed to pin paired peer certificate: {err}"))?;
            if let Ok(mut map) = self.nearby_peers.lock() {
                map.retain(|_, v| v.pairing_open || v.peer_id_hint != peer_id.short_hex());
            }
        }
        // Immediately establish crossconnect/1 so freshly paired peers flip Online
        // without waiting for mDNS (essential on multicast-filtered Wi-Fi routers).
        if let Some(raw_addr) = peer_addr {
            let target = post_pair_target_addr(raw_addr, app_port);
            self.save_last_peer_addr(peer_id, target, Some(app_port));
            let rt = self.clone();
            self.tokio_handle.spawn(async move {
                if !is_initiator {
                    tokio::time::sleep(Duration::from_millis(350)).await;
                }
                let already_online = rt.active_peers.lock().ok().is_some_and(|m| {
                    m.get(&peer_id).is_some_and(|s| {
                        s.conns
                            .iter()
                            .any(|c| c.connection().close_reason().is_none())
                    })
                });
                if !already_online && let Err(err) = rt.connect_peer(target).await {
                    warn!(
                        subsystem = "pair",
                        event = "post_pair_dial_failed",
                        peer_id = %peer_id.short_hex(),
                        quic_port = target.port(),
                        "post-pair direct dial failed: {err}"
                    );
                }
            });
        }
        Ok(())
    }
}

fn post_pair_target_addr(raw_addr: SocketAddr, app_port: u16) -> SocketAddr {
    match raw_addr {
        SocketAddr::V4(v4) => SocketAddr::new(IpAddr::V4(*v4.ip()), app_port),
        SocketAddr::V6(v6) => v6.ip().to_ipv4_mapped().map_or_else(
            || SocketAddr::V6(SocketAddrV6::new(*v6.ip(), app_port, 0, v6.scope_id())),
            |v4| SocketAddr::new(IpAddr::V4(v4), app_port),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::post_pair_target_addr;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};

    #[test]
    fn post_pair_target_preserves_scope_id_and_unmaps_v4() {
        let v4 = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 8)), 51234);
        assert_eq!(
            post_pair_target_addr(v4, 48900),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 8)), 48900)
        );

        let mapped = SocketAddr::V6(SocketAddrV6::new(
            Ipv4Addr::new(192, 168, 1, 2).to_ipv6_mapped(),
            51234,
            7,
            3,
        ));
        assert_eq!(
            post_pair_target_addr(mapped, 48900),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 2)), 48900)
        );

        let ll = SocketAddr::V6(SocketAddrV6::new(
            Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1),
            51234,
            9,
            14,
        ));
        let expected_ll = SocketAddr::V6(SocketAddrV6::new(
            Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1),
            48900,
            0,
            14,
        ));
        assert_eq!(post_pair_target_addr(ll, 48900), expected_ll);
    }
}
