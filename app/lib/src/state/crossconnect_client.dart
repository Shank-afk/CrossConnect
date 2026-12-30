import 'dart:async';

import 'package:crossconnect_app/src/rust/api.dart';
import 'package:crossconnect_app/src/state/models.dart';

/// Thin abstract control-plane interface consumed by Flutter widgets.
///
/// Widgets never talk to sockets, native OS channels, or cert/key bytes directly.
abstract class CrossConnectClient {
  Future<HealthStatus> loadHealth();
  Future<CcRuntimeSnapshot> init({
    required String dataDir,
    required String defaultName,
  });
  Future<CcRuntimeSnapshot> getSnapshot();
  Stream<CcRuntimeSnapshot> watchEvents();
  Future<CcLocalDevice> completeOnboarding(String displayName);
  Future<CcLocalDevice> setDisplayName(String displayName);
  Future<CcLocalDevice> regenerateIdentity();
  Future<void> refreshDiscovery();
  Future<CcQrOffer> startQrPairing();
  Future<CcPinOffer> startPinPairing();
  Future<CcPendingPair> joinQrPairing(String uri);
  Future<CcPendingPair> joinPinPairing({
    required String addr,
    required String pin,
  });
  Future<void> confirmPairing({
    required String requestId,
    required bool accepted,
    required CcPeerRole localRole,
  });
  Future<void> cancelPairing();
  Future<CcPeerSummary> updatePeerPermissions({
    required String peerIdHex,
    required CcPeerRole role,
    required CcPeerPermissions perms,
  });
  Future<CcPeerSummary> setPeerSharedRoots({
    required String peerIdHex,
    required List<CcSharedRoot> roots,
  });
  Future<String> connectPeerManual(String addr);
  Future<String> reconnectPeer(String peerIdHex);
  Future<int> pingPeer(String peerIdHex);
  Future<void> revokePeer(String peerIdHex);
  Future<CcPermissionSnapshot> getPermissions();
  Future<void> openPermissionSettings(String targetId);
}
