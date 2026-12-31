//! Control-plane DTO projections and peer permission/shared-root mutation logic.

use std::path::{Component, Path};

use cc_platform::HostShimRegistry;
use cc_protocol::identity::PeerId;
use cc_protocol::paths::verify_canonical_within_root;
use cc_protocol::permissions::{PeerPermissions, PeerRole, StorageMode};
use cc_protocol::wire::proto;

use crate::api_types::{
    LocalDeviceDto, PeerConnectionStateDto, PeerPermissionsDto, PeerRoleDto, PeerSummaryDto,
    PermissionItemDto, PermissionSnapshotDto, SharedRootDto, StorageModeDto,
};
use crate::runtime::{CoreRuntime, SETTING_ONBOARDING_DONE};
use crate::runtime_addr::{classify_transport, local_advertise_addrs};
use crate::runtime_identity::sanitize_name;
use crate::runtime_pairing_init::os_proto_to_dto;
use crate::store::{StoredPeer, StoredSharedRoot, now_unix_ms};

impl CoreRuntime {
    /// Updates local role and canonical permission toggles for a paired peer.
    pub fn update_peer_permissions(
        &self,
        peer_id_hex: &str,
        role: PeerRoleDto,
        perms: PeerPermissionsDto,
    ) -> Result<PeerSummaryDto, String> {
        let peer_id = PeerId::from_hex(peer_id_hex).map_err(|e| e.to_string())?;
        let local_role = dto_to_role(role);
        let mapped = PeerPermissions {
            allow_kvm: perms.allow_kvm,
            allow_mirror_extend: perms.allow_mirror_extend,
            storage_mode: dto_to_storage(perms.storage_mode),
            allow_clipboard: perms.allow_clipboard,
            allow_audio_gamepad: perms.allow_audio_gamepad,
            allow_sync_history: perms.allow_sync_history,
            remap_cmd_ctrl: perms.remap_cmd_ctrl,
            shared_roots: Vec::new(),
        };
        let prev_role = self.store.get_peer(peer_id).ok().flatten().map(|p| p.role);
        let stored = self
            .store
            .update_peer_role_and_permissions(peer_id, local_role, &mapped, now_unix_ms())
            .map_err(|e| e.to_string())?;
        // Promote Guest -> Own with empty roots: seed default root once (keep fail-closed).
        let stored = if prev_role == Some(PeerRole::Guest)
            && local_role == PeerRole::Own
            && mapped.storage_mode != StorageMode::Off
            && stored.shared_roots.is_empty()
        {
            self.seed_default_roots_for_peer(peer_id).unwrap_or(stored)
        } else {
            stored
        };
        self.kvm_router
            .set_remap_if_controlling(peer_id, stored.permissions.remap_cmd_ctrl);
        self.gamepad_router
            .set_peer_authorized(peer_id, stored.permissions.allow_audio_gamepad);
        if !stored.permissions.allow_audio_gamepad {
            if self.audio_router.on_peer_disconnected(peer_id) {
                crate::audio_ctrl::stop_loopback_if_present();
            }
            self.gamepad_router.on_peer_disconnected(peer_id);
        }
        self.notify_changed();
        Ok(self.peer_to_dto(stored))
    }

    pub(crate) fn seed_default_roots_for_peer(
        &self,
        peer_id: PeerId,
    ) -> Result<StoredPeer, String> {
        use cc_platform::StorageProvider;
        let defaults = self.storage.default_roots().map_err(|e| e.to_string())?;
        let mapped: Vec<StoredSharedRoot> = defaults
            .into_iter()
            .map(|r| StoredSharedRoot {
                root_id: r.root_id,
                label: r.label,
                abs_path: r.abs_path,
                mode_override: None,
            })
            .collect();
        self.store
            .set_peer_shared_roots(peer_id, &mapped)
            .map_err(|e| e.to_string())
    }

    /// Replaces the scoped shared-folder roots for a paired peer after strict path validation.
    pub fn set_peer_shared_roots(
        &self,
        peer_id_hex: &str,
        roots: Vec<SharedRootDto>,
    ) -> Result<PeerSummaryDto, String> {
        let peer_id = PeerId::from_hex(peer_id_hex).map_err(|e| e.to_string())?;
        let canonical_data_dir =
            std::fs::canonicalize(&self.data_dir).unwrap_or_else(|_| self.data_dir.clone());
        let mut mapped = Vec::with_capacity(roots.len());
        for r in roots {
            let trimmed_path = r.abs_path.trim();
            if trimmed_path.is_empty() || trimmed_path.contains('\0') {
                return Err("shared folder path must be non-empty".to_owned());
            }
            let raw_path = Path::new(trimmed_path);
            if !raw_path.is_absolute() {
                return Err("shared folder path must be an absolute directory path".to_owned());
            }
            if raw_path
                .components()
                .any(|c| matches!(c, Component::ParentDir))
            {
                return Err("shared folder path must not contain '..' segments".to_owned());
            }
            let canonical = std::fs::canonicalize(raw_path)
                .map_err(|err| format!("shared folder does not exist or is inaccessible: {err}"))?;
            let meta = std::fs::metadata(&canonical)
                .map_err(|err| format!("cannot inspect shared folder: {err}"))?;
            if !meta.is_dir() {
                return Err("shared folder path must point to a directory".to_owned());
            }
            verify_canonical_within_root(&canonical, &canonical, Some(&canonical_data_dir))
                .map_err(|err| format!("shared folder blocked by security policy: {err}"))?;
            let mode_override = r.mode_override.map(dto_to_storage);
            if mode_override == Some(StorageMode::Off) {
                return Err(
                    "shared root mode_override must be read_only, read_write, or unset".to_owned(),
                );
            }
            mapped.push(StoredSharedRoot {
                root_id: r.root_id.trim().to_owned(),
                label: sanitize_name(&r.label),
                abs_path: canonical.to_string_lossy().into_owned(),
                mode_override,
            });
        }
        let stored = self
            .store
            .set_peer_shared_roots(peer_id, &mapped)
            .map_err(|e| e.to_string())?;
        self.notify_changed();
        Ok(self.peer_to_dto(stored))
    }

    pub(crate) fn local_device_dto(&self) -> LocalDeviceDto {
        let onboarding_completed = self
            .store
            .get_setting(SETTING_ONBOARDING_DONE)
            .ok()
            .flatten()
            .is_some_and(|v| v == "1");
        LocalDeviceDto {
            peer_id_hex: self.peer_id().to_hex(),
            peer_id_short: self.peer_id().display_short(),
            display_name: self.current_display_name(),
            os_kind: os_proto_to_dto(current_os_proto()),
            quic_port: self.quic_port,
            onboarding_completed,
            listen_addrs: local_advertise_addrs()
                .into_iter()
                .map(|ip| ip.to_string())
                .collect(),
            using_ephemeral_identity: self.using_ephemeral_identity,
        }
    }

    pub(crate) fn local_device_info_proto(&self) -> proto::DeviceInfo {
        proto::DeviceInfo {
            peer_id: self.peer_id().as_bytes().to_vec(),
            display_name: self.current_display_name(),
            os_kind: current_os_proto() as i32,
            os_version: cc_platform::target_os_name().to_owned(),
            app_version: env!("CARGO_PKG_VERSION").to_owned(),
            protocol_version: cc_protocol::PROTOCOL_VERSION,
            capabilities: Some(proto::DeviceCapabilities {
                can_capture_input: HostShimRegistry::global().input_capture().is_some()
                    || crate::ffi_bridge_phase2::has_capture_mode_hook(),
                can_inject_input: HostShimRegistry::global().input_inject().is_some(),
                can_source_mirror: false,
                can_sink_mirror: false,
                can_source_extend: false,
                can_sink_extend: false,
                can_loopback_audio: HostShimRegistry::global().audio_loopback().is_some(),
                can_output_tws_audio: HostShimRegistry::global().audio_output().is_some(),
                can_output_mic: false,
                can_source_gamepad: HostShimRegistry::global().gamepad_input().is_some(),
                can_inject_gamepad: HostShimRegistry::global().gamepad_output().is_some(),
                can_sync_bg_clipboard_text: HostShimRegistry::global()
                    .clipboard_bridge()
                    .is_some_and(|b| b.supports_background_text_read()),
                android_control_mode: proto::AndroidControlMode::AndroidControlAppOnly as i32,
                h264_profiles: Vec::new(),
            }),
            app_quic_port: u32::from(self.quic_port),
        }
    }

    pub(crate) fn peer_to_dto(&self, p: StoredPeer) -> PeerSummaryDto {
        let (state, rtt_ms, transport) = self
            .active_peers
            .lock()
            .ok()
            .and_then(|map| {
                let st = map.get(&p.peer_id)?;
                let live = st
                    .conns
                    .iter()
                    .rev()
                    .find(|c| c.connection().close_reason().is_none())?;
                Some((
                    PeerConnectionStateDto::Online,
                    st.rtt_ms,
                    Some(classify_transport(live.remote_addr())),
                ))
            })
            .unwrap_or((PeerConnectionStateDto::Offline, None, None));
        PeerSummaryDto {
            peer_id_hex: p.peer_id.to_hex(),
            peer_id_short: p.peer_id.display_short(),
            display_name: p.display_name,
            os_kind: os_proto_to_dto(p.os_kind),
            role: role_to_dto(p.role),
            state,
            rtt_ms,
            transport,
            cert_fingerprint_short: p.cert_hash.short_hex(),
            permissions: PeerPermissionsDto {
                allow_kvm: p.permissions.allow_kvm,
                allow_mirror_extend: p.permissions.allow_mirror_extend,
                storage_mode: storage_to_dto(p.permissions.storage_mode),
                allow_clipboard: p.permissions.allow_clipboard,
                allow_audio_gamepad: p.permissions.allow_audio_gamepad,
                allow_sync_history: p.permissions.allow_sync_history,
                remap_cmd_ctrl: p.permissions.remap_cmd_ctrl,
                shared_roots: p
                    .shared_roots
                    .into_iter()
                    .map(|r| SharedRootDto {
                        root_id: r.root_id,
                        label: r.label,
                        abs_path: r.abs_path,
                        mode_override: r.mode_override.map(storage_to_dto),
                    })
                    .collect(),
            },
            last_seen_ms: p.last_seen_ms,
        }
    }
}

pub(crate) fn permission_snapshot_dto() -> PermissionSnapshotDto {
    let snap = HostShimRegistry::global().permission_probe().snapshot();
    PermissionSnapshotDto {
        platform: snap.platform,
        distribution_channel: snap.distribution_channel,
        items: snap
            .entries
            .into_iter()
            .map(|e| PermissionItemDto {
                id: e.target.as_id().to_owned(),
                label: e.label,
                status: e.state.as_str().to_owned(),
                required_phase: e.required_phase,
                explanation: e.explanation,
            })
            .collect(),
        notes: snap.notes,
    }
}

pub(crate) const fn role_to_dto(role: PeerRole) -> PeerRoleDto {
    match role {
        PeerRole::Guest => PeerRoleDto::Guest,
        PeerRole::Own => PeerRoleDto::Own,
    }
}

pub(crate) const fn dto_to_role(role: PeerRoleDto) -> PeerRole {
    match role {
        PeerRoleDto::Guest => PeerRole::Guest,
        PeerRoleDto::Own => PeerRole::Own,
    }
}

pub(crate) const fn storage_to_dto(mode: StorageMode) -> StorageModeDto {
    match mode {
        StorageMode::Off => StorageModeDto::Off,
        StorageMode::ReadOnly => StorageModeDto::ReadOnly,
        StorageMode::ReadWrite => StorageModeDto::ReadWrite,
    }
}

pub(crate) const fn dto_to_storage(mode: StorageModeDto) -> StorageMode {
    match mode {
        StorageModeDto::Off => StorageMode::Off,
        StorageModeDto::ReadOnly => StorageMode::ReadOnly,
        StorageModeDto::ReadWrite => StorageMode::ReadWrite,
    }
}

pub(crate) fn current_os_proto() -> proto::OsKind {
    match std::env::consts::OS {
        "macos" => proto::OsKind::Macos,
        "android" => proto::OsKind::Android,
        "windows" => proto::OsKind::Windows,
        "linux" => proto::OsKind::Linux,
        _ => proto::OsKind::Unspecified,
    }
}

/// Seeds default `$HOME` / `/sdcard` root ONCE for pre-Phase-2 `Own` peers with empty roots.
pub(crate) fn seed_default_own_roots_once(
    store: &crate::store::Store,
    storage: &cc_platform::FsStorageProvider,
) {
    use cc_platform::StorageProvider;
    const KEY: &str = "default_own_roots_v2_seeded";
    if store
        .get_setting(KEY)
        .ok()
        .flatten()
        .is_some_and(|v| v == "1")
    {
        return;
    }
    if let Ok(defaults) = storage.default_roots()
        && let Ok(peers) = store.list_peers()
    {
        let mapped: Vec<StoredSharedRoot> = defaults
            .into_iter()
            .map(|r| StoredSharedRoot {
                root_id: r.root_id,
                label: r.label,
                abs_path: r.abs_path,
                mode_override: None,
            })
            .collect();
        for peer in peers {
            if peer.role == PeerRole::Own
                && peer.permissions.storage_mode != StorageMode::Off
                && peer.shared_roots.is_empty()
                && !mapped.is_empty()
            {
                let _ = store.set_peer_shared_roots(peer.peer_id, &mapped);
            }
        }
    }
    let _ = store.set_setting(KEY, "1");
}
