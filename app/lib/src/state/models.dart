/// Flat Dart control-plane models matching `cc-core` FRB DTOs.
///
/// Contains zero raw sockets, certificate DER bytes, private keys, or payload data.
library;

enum CcOsKind { macos, android, windows, linux, unknown }

enum CcPeerRole { guest, own }

enum CcStorageMode { off, readOnly, readWrite }

enum CcTransportKind { lan, hotspot, usbTether, loopback }

enum CcConnectionState { offline, reconnecting, online }

class CcSharedRoot {
  const CcSharedRoot({
    required this.rootId,
    required this.label,
    required this.absPath,
    this.modeOverride,
  });

  final String rootId;
  final String label;
  final String absPath;
  final CcStorageMode? modeOverride;
}

class CcPeerPermissions {
  const CcPeerPermissions({
    required this.allowKvm,
    required this.allowMirrorExtend,
    required this.storageMode,
    required this.allowClipboard,
    required this.allowAudioGamepad,
    required this.allowSyncHistory,
    required this.remapCmdCtrl,
    this.sharedRoots = const [],
  });

  factory CcPeerPermissions.guestDefaults() => const CcPeerPermissions(
    allowKvm: false,
    allowMirrorExtend: false,
    storageMode: .off,
    allowClipboard: false,
    allowAudioGamepad: false,
    allowSyncHistory: false,
    remapCmdCtrl: false,
  );

  factory CcPeerPermissions.ownDefaults() => const CcPeerPermissions(
    allowKvm: true,
    allowMirrorExtend: true,
    storageMode: .readWrite,
    allowClipboard: true,
    allowAudioGamepad: true,
    allowSyncHistory: true,
    remapCmdCtrl: false,
  );

  final bool allowKvm;
  final bool allowMirrorExtend;
  final CcStorageMode storageMode;
  final bool allowClipboard;
  final bool allowAudioGamepad;
  final bool allowSyncHistory;
  final bool remapCmdCtrl;
  final List<CcSharedRoot> sharedRoots;

  CcPeerPermissions copyWith({
    bool? allowKvm,
    bool? allowMirrorExtend,
    CcStorageMode? storageMode,
    bool? allowClipboard,
    bool? allowAudioGamepad,
    bool? allowSyncHistory,
    bool? remapCmdCtrl,
    List<CcSharedRoot>? sharedRoots,
  }) => CcPeerPermissions(
    allowKvm: allowKvm ?? this.allowKvm,
    allowMirrorExtend: allowMirrorExtend ?? this.allowMirrorExtend,
    storageMode: storageMode ?? this.storageMode,
    allowClipboard: allowClipboard ?? this.allowClipboard,
    allowAudioGamepad: allowAudioGamepad ?? this.allowAudioGamepad,
    allowSyncHistory: allowSyncHistory ?? this.allowSyncHistory,
    remapCmdCtrl: remapCmdCtrl ?? this.remapCmdCtrl,
    sharedRoots: sharedRoots ?? this.sharedRoots,
  );
}

class CcPeerSummary {
  const CcPeerSummary({
    required this.peerIdHex,
    required this.peerIdShort,
    required this.displayName,
    required this.osKind,
    required this.role,
    required this.state,
    required this.certFingerprintShort,
    required this.permissions,
    this.rttMs,
    this.transport,
    this.lastSeenMs,
  });

  final String peerIdHex;
  final String peerIdShort;
  final String displayName;
  final CcOsKind osKind;
  final CcPeerRole role;
  final CcConnectionState state;
  final int? rttMs;
  final CcTransportKind? transport;
  final String certFingerprintShort;
  final CcPeerPermissions permissions;
  final int? lastSeenMs;
}

class CcNearbyPeer {
  const CcNearbyPeer({
    required this.peerIdHint,
    required this.displayName,
    required this.osKind,
    required this.addrs,
    required this.quicPort,
    required this.pairingOpen,
    this.pairPort,
  });

  final String peerIdHint;
  final String displayName;
  final CcOsKind osKind;
  final List<String> addrs;
  final int quicPort;
  final bool pairingOpen;
  final int? pairPort;
}

class CcLocalDevice {
  const CcLocalDevice({
    required this.peerIdHex,
    required this.peerIdShort,
    required this.displayName,
    required this.osKind,
    required this.quicPort,
    required this.onboardingCompleted,
    required this.listenAddrs,
    required this.usingEphemeralIdentity,
  });

  final String peerIdHex;
  final String peerIdShort;
  final String displayName;
  final CcOsKind osKind;
  final int quicPort;
  final bool onboardingCompleted;
  final List<String> listenAddrs;
  final bool usingEphemeralIdentity;
}

class CcQrOffer {
  const CcQrOffer({
    required this.uri,
    required this.expiresInSecs,
    required this.quicPort,
    required this.addrs,
  });

  final String uri;
  final int expiresInSecs;
  final int quicPort;
  final List<String> addrs;
}

class CcPinOffer {
  const CcPinOffer({
    required this.pinGrouped,
    required this.expiresInSecs,
    required this.attemptsRemaining,
    required this.lockoutSeconds,
    required this.quicPort,
    required this.addrs,
  });

  final String pinGrouped;
  final int expiresInSecs;
  final int attemptsRemaining;
  final int lockoutSeconds;
  final int quicPort;
  final List<String> addrs;
}

class CcPendingPair {
  const CcPendingPair({
    required this.requestId,
    required this.peerName,
    required this.peerOs,
    required this.peerIdShort,
    required this.certFingerprintShort,
    required this.isDuplicate,
    this.existingName,
    this.defaultRole = .guest,
  });

  final String requestId;
  final String peerName;
  final CcOsKind peerOs;
  final String peerIdShort;
  final String certFingerprintShort;
  final bool isDuplicate;
  final String? existingName;
  final CcPeerRole defaultRole;
}

class CcPairingStatus {
  const CcPairingStatus({
    required this.mode,
    required this.expiresInSecs,
    required this.attemptsRemaining,
    required this.lockoutSeconds,
    this.errorCode,
    this.errorMessage,
  });

  final String mode;
  final int expiresInSecs;
  final int attemptsRemaining;
  final int lockoutSeconds;
  final String? errorCode;
  final String? errorMessage;
}

class CcPermissionItem {
  const CcPermissionItem({
    required this.id,
    required this.label,
    required this.status,
    required this.requiredPhase,
    required this.explanation,
  });

  final String id;
  final String label;
  final String status;
  final int requiredPhase;
  final String explanation;
}

class CcPermissionSnapshot {
  const CcPermissionSnapshot({
    required this.platform,
    required this.distributionChannel,
    required this.items,
    required this.notes,
  });

  final String platform;
  final String distributionChannel;
  final List<CcPermissionItem> items;
  final List<String> notes;
}

class CcRuntimeSnapshot {
  const CcRuntimeSnapshot({
    required this.local,
    required this.nearby,
    required this.paired,
    required this.pairing,
    required this.permissions,
    this.activeSessionId,
    this.pendingPair,
    this.discoveryWarning,
  });

  final CcLocalDevice local;
  final List<CcNearbyPeer> nearby;
  final List<CcPeerSummary> paired;
  final String? activeSessionId;
  final CcPairingStatus pairing;
  final CcPendingPair? pendingPair;
  final CcPermissionSnapshot permissions;
  final String? discoveryWarning;
}
