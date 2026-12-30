import 'dart:async';
import 'dart:io';

import 'package:crossconnect_app/src/rust/api.dart' as frb_api;
import 'package:crossconnect_app/src/rust/frb_generated.dart';
import 'package:crossconnect_app/src/state/crossconnect_client.dart';
import 'package:crossconnect_app/src/state/frb_dto_mappers.dart';
import 'package:crossconnect_app/src/state/models.dart';
import 'package:flutter_rust_bridge/flutter_rust_bridge_for_generated.dart';

/// FRB v2 client adapter delegating all control-plane calls to `libcc_core`.
class FrbBridgeClient implements CrossConnectClient {
  FrbBridgeClient({this.externalLibraryOverride});

  final ExternalLibrary? externalLibraryOverride;
  static Future<void>? _initFuture;

  static Future<void> ensureInitialized({
    required bool Function() isInitialized,
    required Future<void> Function() initFn,
  }) {
    if (isInitialized()) {
      return Future<void>.value();
    }
    return _initFuture ??= initFn().then(
      (_) {
        _initFuture = null;
      },
      onError: (Object error, StackTrace st) {
        _initFuture = null;
        Error.throwWithStackTrace(error, st);
      },
    );
  }

  static void resetInitGuardForTesting() {
    _initFuture = null;
  }

  ExternalLibrary? _defaultExternalLibrary() {
    if (externalLibraryOverride != null) {
      return externalLibraryOverride;
    }
    if (Platform.isMacOS) {
      // Open the exact embedded dylib linked by Runner so Dart shares the same
      // `HostShimRegistry::global()` / `GLOBAL_BOOTSTRAP` / `GLOBAL_RUNTIME` instance.
      final bundledPath = File(Platform.resolvedExecutable).parent.uri
          .resolve('../Frameworks/libcc_core.dylib')
          .toFilePath();
      if (File(bundledPath).existsSync()) {
        return ExternalLibrary.open(bundledPath);
      }
      return ExternalLibrary.open('libcc_core.dylib');
    }
    return null;
  }

  Future<void> _ensureReady() => ensureInitialized(
    isInitialized: () => RustLib.instance.initialized,
    initFn: () => RustLib.init(externalLibrary: _defaultExternalLibrary()),
  );

  @override
  Future<frb_api.HealthStatus> loadHealth() async {
    await _ensureReady();
    return frb_api.healthCheck();
  }

  @override
  Future<CcRuntimeSnapshot> init({
    required String dataDir,
    required String defaultName,
  }) async {
    await _ensureReady();
    final snap = await frb_api.initRuntime(
      dataDir: dataDir,
      defaultName: defaultName,
    );
    return mapSnapshot(snap);
  }

  @override
  Future<CcRuntimeSnapshot> getSnapshot() async {
    await _ensureReady();
    return mapSnapshot(await frb_api.getSnapshot());
  }

  @override
  Stream<CcRuntimeSnapshot> watchEvents() =>
      Stream.fromFuture(_ensureReady())
          .asyncExpand((_) => frb_api.watchEvents().map(mapSnapshot));

  @override
  Future<CcLocalDevice> completeOnboarding(String displayName) async {
    await _ensureReady();
    return mapLocal(await frb_api.completeOnboarding(name: displayName));
  }

  @override
  Future<CcLocalDevice> setDisplayName(String displayName) async {
    await _ensureReady();
    return mapLocal(await frb_api.setDisplayName(name: displayName));
  }

  @override
  Future<CcLocalDevice> regenerateIdentity() async {
    await _ensureReady();
    return mapLocal(await frb_api.regenerateIdentity());
  }

  @override
  Future<void> refreshDiscovery() async {
    await _ensureReady();
    await frb_api.refreshDiscovery();
  }

  @override
  Future<CcQrOffer> startQrPairing() async {
    await _ensureReady();
    final offer = await frb_api.startQrPairing();
    return CcQrOffer(
      uri: offer.uri,
      expiresInSecs: offer.expiresInSecs,
      quicPort: offer.quicPort,
      addrs: offer.addrs,
    );
  }

  @override
  Future<CcPinOffer> startPinPairing() async {
    await _ensureReady();
    return mapPinOffer(await frb_api.startPinPairing());
  }

  @override
  Future<CcPendingPair> joinQrPairing(String uri) async {
    await _ensureReady();
    return mapPendingPair(await frb_api.joinQrPairing(uri: uri));
  }

  @override
  Future<CcPendingPair> joinPinPairing({
    required String addr,
    required String pin,
  }) async {
    await _ensureReady();
    return mapPendingPair(await frb_api.joinPinPairing(addr: addr, pin: pin));
  }

  @override
  Future<void> confirmPairing({
    required String requestId,
    required bool accepted,
    required CcPeerRole localRole,
  }) async {
    await _ensureReady();
    await frb_api.confirmPairing(
      requestId: requestId,
      accepted: accepted,
      localRole: toRoleDto(localRole),
    );
  }

  @override
  Future<void> cancelPairing() async {
    await _ensureReady();
    await frb_api.cancelPairing();
  }

  @override
  Future<CcPeerSummary> updatePeerPermissions({
    required String peerIdHex,
    required CcPeerRole role,
    required CcPeerPermissions perms,
  }) async {
    await _ensureReady();
    final updated = await frb_api.updatePeerPermissions(
      peerIdHex: peerIdHex,
      role: toRoleDto(role),
      perms: toPermissionsDto(perms),
    );
    return mapPeer(updated);
  }

  @override
  Future<CcPeerSummary> setPeerSharedRoots({
    required String peerIdHex,
    required List<CcSharedRoot> roots,
  }) async {
    await _ensureReady();
    final updated = await frb_api.setPeerSharedRoots(
      peerIdHex: peerIdHex,
      roots: roots.map(toSharedRootDto).toList(),
    );
    return mapPeer(updated);
  }

  @override
  Future<String> connectPeerManual(String addr) async {
    await _ensureReady();
    return frb_api.connectPeerManual(addr: addr);
  }

  @override
  Future<String> reconnectPeer(String peerIdHex) async {
    await _ensureReady();
    return frb_api.reconnectPeer(peerIdHex: peerIdHex);
  }

  @override
  Future<int> pingPeer(String peerIdHex) async {
    await _ensureReady();
    return frb_api.pingPeer(peerIdHex: peerIdHex);
  }

  @override
  Future<void> revokePeer(String peerIdHex) async {
    await _ensureReady();
    await frb_api.revokePeer(peerIdHex: peerIdHex);
  }

  @override
  Future<CcPermissionSnapshot> getPermissions() async {
    await _ensureReady();
    return mapPermissionsSnapshot(await frb_api.getPermissions());
  }

  @override
  Future<void> openPermissionSettings(String targetId) async {
    await _ensureReady();
    await frb_api.openPermissionSettings(targetId: targetId);
  }
}
