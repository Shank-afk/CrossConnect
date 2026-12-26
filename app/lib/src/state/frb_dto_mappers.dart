import 'package:crossconnect_app/src/rust/api_types.dart' as frb_types;
import 'package:crossconnect_app/src/state/models.dart';

CcRuntimeSnapshot mapSnapshot(frb_types.RuntimeSnapshotDto dto) =>
    CcRuntimeSnapshot(
      local: mapLocal(dto.local),
      nearby: dto.nearby.map(mapNearby).toList(),
      paired: dto.paired.map(mapPeer).toList(),
      activeSessionId: dto.activeSessionId,
      pairing: mapPairingStatus(dto.pairing),
      pendingPair: dto.pendingPair != null
          ? mapPendingPair(dto.pendingPair!)
          : null,
      permissions: mapPermissionsSnapshot(dto.permissions),
      discoveryWarning: dto.discoveryWarning,
    );

CcLocalDevice mapLocal(frb_types.LocalDeviceDto dto) => CcLocalDevice(
  peerIdHex: dto.peerIdHex,
  peerIdShort: dto.peerIdShort,
  displayName: dto.displayName,
  osKind: mapOs(dto.osKind),
  quicPort: dto.quicPort,
  onboardingCompleted: dto.onboardingCompleted,
  listenAddrs: dto.listenAddrs,
  usingEphemeralIdentity: dto.usingEphemeralIdentity,
);

CcNearbyPeer mapNearby(frb_types.NearbyPeerDto dto) => CcNearbyPeer(
  peerIdHint: dto.peerIdHint,
  displayName: dto.displayName,
  osKind: mapOs(dto.osKind),
  addrs: dto.addrs,
  quicPort: dto.quicPort,
  pairingOpen: dto.pairingOpen,
  pairPort: dto.pairPort,
);

CcPinOffer mapPinOffer(frb_types.PinOfferDto dto) => CcPinOffer(
  pinGrouped: dto.pinGrouped,
  expiresInSecs: dto.expiresInSecs,
  attemptsRemaining: dto.attemptsRemaining,
  lockoutSeconds: dto.lockoutSeconds,
  quicPort: dto.quicPort,
  addrs: dto.addrs,
);

CcPeerSummary mapPeer(frb_types.PeerSummaryDto dto) => CcPeerSummary(
  peerIdHex: dto.peerIdHex,
  peerIdShort: dto.peerIdShort,
  displayName: dto.displayName,
  osKind: mapOs(dto.osKind),
  role: mapRole(dto.role),
  state: mapConnectionState(dto.state),
  rttMs: dto.rttMs,
  transport: dto.transport != null ? mapTransport(dto.transport!) : null,
  certFingerprintShort: dto.certFingerprintShort,
  permissions: mapPermissions(dto.permissions),
  lastSeenMs: dto.lastSeenMs?.toInt(),
);

CcPeerPermissions mapPermissions(frb_types.PeerPermissionsDto dto) =>
    CcPeerPermissions(
      allowKvm: dto.allowKvm,
      allowMirrorExtend: dto.allowMirrorExtend,
      storageMode: mapStorageMode(dto.storageMode),
      allowClipboard: dto.allowClipboard,
      allowAudioGamepad: dto.allowAudioGamepad,
      allowSyncHistory: dto.allowSyncHistory,
      remapCmdCtrl: dto.remapCmdCtrl,
      sharedRoots: dto.sharedRoots.map(mapSharedRoot).toList(),
    );

CcSharedRoot mapSharedRoot(frb_types.SharedRootDto dto) => CcSharedRoot(
  rootId: dto.rootId,
  label: dto.label,
  absPath: dto.absPath,
  modeOverride: dto.modeOverride != null
      ? mapStorageMode(dto.modeOverride!)
      : null,
);

CcPendingPair mapPendingPair(frb_types.PendingPairDto dto) => CcPendingPair(
  requestId: dto.requestId,
  peerName: dto.peerName,
  peerOs: mapOs(dto.peerOs),
  peerIdShort: dto.peerIdShort,
  certFingerprintShort: dto.certFingerprintShort,
  isDuplicate: dto.isDuplicate,
  existingName: dto.existingName,
  defaultRole: mapRole(dto.defaultRole),
);

CcPairingStatus mapPairingStatus(frb_types.PairingStatusDto dto) =>
    CcPairingStatus(
      mode: dto.mode,
      expiresInSecs: dto.expiresInSecs,
      attemptsRemaining: dto.attemptsRemaining,
      lockoutSeconds: dto.lockoutSeconds,
      errorCode: dto.errorCode,
      errorMessage: dto.errorMessage,
    );

CcPermissionSnapshot mapPermissionsSnapshot(
  frb_types.PermissionSnapshotDto dto,
) => CcPermissionSnapshot(
  platform: dto.platform,
  distributionChannel: dto.distributionChannel,
  items: dto.items
      .map(
        (item) => CcPermissionItem(
          id: item.id,
          label: item.label,
          status: item.status,
          requiredPhase: item.requiredPhase,
          explanation: item.explanation,
        ),
      )
      .toList(),
  notes: dto.notes,
);

CcOsKind mapOs(frb_types.OsKindDto os) => switch (os) {
  .macos => .macos,
  .android => .android,
  .windows => .windows,
  .linux => .linux,
  .unknown => .unknown,
};

CcPeerRole mapRole(frb_types.PeerRoleDto role) => switch (role) {
  .guest => .guest,
  .own => .own,
};

frb_types.PeerRoleDto toRoleDto(CcPeerRole role) => switch (role) {
  .guest => .guest,
  .own => .own,
};

CcStorageMode mapStorageMode(frb_types.StorageModeDto mode) => switch (mode) {
  .off => .off,
  .readOnly => .readOnly,
  .readWrite => .readWrite,
};

frb_types.StorageModeDto toStorageModeDto(CcStorageMode mode) => switch (mode) {
  .off => .off,
  .readOnly => .readOnly,
  .readWrite => .readWrite,
};

CcTransportKind mapTransport(frb_types.TransportKindDto kind) => switch (kind) {
  .lan => .lan,
  .hotspot => .hotspot,
  .usbTether => .usbTether,
  .loopback => .loopback,
};

CcConnectionState mapConnectionState(frb_types.PeerConnectionStateDto state) =>
    switch (state) {
      .offline => .offline,
      .reconnecting => .reconnecting,
      .online => .online,
    };

frb_types.PeerPermissionsDto toPermissionsDto(CcPeerPermissions perms) =>
    frb_types.PeerPermissionsDto(
      allowKvm: perms.allowKvm,
      allowMirrorExtend: perms.allowMirrorExtend,
      storageMode: toStorageModeDto(perms.storageMode),
      allowClipboard: perms.allowClipboard,
      allowAudioGamepad: perms.allowAudioGamepad,
      allowSyncHistory: perms.allowSyncHistory,
      remapCmdCtrl: perms.remapCmdCtrl,
      sharedRoots: perms.sharedRoots.map(toSharedRootDto).toList(),
    );

frb_types.SharedRootDto toSharedRootDto(CcSharedRoot root) =>
    frb_types.SharedRootDto(
      rootId: root.rootId,
      label: root.label,
      absPath: root.absPath,
      modeOverride: root.modeOverride != null
          ? toStorageModeDto(root.modeOverride!)
          : null,
    );
