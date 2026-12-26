import 'dart:async';
import 'dart:io';

import 'package:crossconnect_app/main.dart';
import 'package:crossconnect_app/src/rust/api.dart';
import 'package:crossconnect_app/src/rust/frb_generated.dart';
import 'package:crossconnect_app/src/state/frb_bridge_client.dart';
import 'package:crossconnect_app/src/state/models.dart';
import 'package:flutter_rust_bridge/flutter_rust_bridge_for_generated.dart';
import 'package:flutter_test/flutter_test.dart';

String? _resolveHostLibraryPath() {
  final fileName = switch (Platform.operatingSystem) {
    'macos' => 'libcc_core.dylib',
    'linux' => 'libcc_core.so',
    'windows' => 'cc_core.dll',
    _ => null,
  };
  if (fileName == null) {
    return null;
  }
  final releasePath = '../core/target/release/$fileName';
  if (File(releasePath).existsSync()) {
    return releasePath;
  }
  final debugPath = '../core/target/debug/$fileName';
  if (File(debugPath).existsSync()) {
    return debugPath;
  }
  return null;
}

void main() {
  final libPath = _resolveHostLibraryPath();

  test(
    'invokes real Rust cc-core control-plane lifecycle and watchEvents via FRB v2',
    () async {
      final path = libPath!;
      final tempDir = await Directory.systemTemp.createTemp('cc_frb_smoke_');
      CrossConnectApp.resetInitGuardForTesting();
      final client = FrbBridgeClient(
        externalLibraryOverride: ExternalLibrary.open(path),
      );
      StreamSubscription<CcRuntimeSnapshot>? sub;
      var streamDone = Completer<void>();

      try {
        // Verify healthCheck & idempotent ensureInitialized guard.
        final status = await client.loadHealth();
        await CrossConnectApp.ensureInitialized(
          isInitialized: () => RustLib.instance.initialized,
          initFn: () =>
              RustLib.init(externalLibrary: ExternalLibrary.open(path)),
        );
        expect(coreVersion(), '0.1.0');
        expect(status.coreVersion, '0.1.0');
        expect(status.protocolVersion, 1);
        expect(status.platformOs, Platform.operatingSystem);
        expect(status.cryptoProvider, 'ring');
        expect(status.sqliteVersion, startsWith('3.'));
        expect(status.status, 'ok');

        // Start runtime in an isolated temp dir (no native Keychain in test host).
        final initSnap = await client.init(
          dataDir: tempDir.path,
          defaultName: 'Smoke Test Device',
        );
        expect(initSnap.local.displayName, 'Smoke Test Device');
        expect(initSnap.local.quicPort, greaterThan(0));
        expect(initSnap.local.onboardingCompleted, isFalse);
        expect(initSnap.local.usingEphemeralIdentity, isTrue);
        expect(initSnap.paired, isEmpty);
        expect(initSnap.pairing.mode, 'idle');
        expect(
          File('${tempDir.path}/crossconnect.sqlite').existsSync(),
          isTrue,
        );

        final perms = await client.getPermissions();
        expect(perms.platform, Platform.operatingSystem);
        expect(perms.items, isNotEmpty);

        // Verify getSnapshot matches initialized runtime state.
        final snap = await client.getSnapshot();
        expect(snap.local.peerIdHex, initSnap.local.peerIdHex);

        // Subscribe to watchEvents stream and wait for initial, qr, and idle emissions.
        final initialEvent = Completer<CcRuntimeSnapshot>();
        final qrEvent = Completer<CcRuntimeSnapshot>();
        final idleEvent = Completer<CcRuntimeSnapshot>();
        streamDone = Completer<void>();

        sub = client.watchEvents().listen(
          (event) {
            if (!initialEvent.isCompleted) {
              initialEvent.complete(event);
            } else if (!qrEvent.isCompleted && event.pairing.mode == 'qr') {
              qrEvent.complete(event);
            } else if (qrEvent.isCompleted &&
                !idleEvent.isCompleted &&
                event.pairing.mode == 'idle') {
              idleEvent.complete(event);
            }
          },
          onDone: () {
            if (!streamDone.isCompleted) {
              streamDone.complete();
            }
          },
        );

        final first = await initialEvent.future.timeout(
          const Duration(seconds: 5),
        );
        expect(first.local.peerIdHex, initSnap.local.peerIdHex);

        // Open QR pairing offer and confirm stream emission.
        final offer = await client.startQrPairing();
        expect(offer.uri, startsWith('cc://pair/v1?'));
        expect(offer.quicPort, greaterThan(0));
        expect(offer.addrs, isNotEmpty);
        expect(offer.expiresInSecs, inInclusiveRange(1, 120));

        final afterQr = await qrEvent.future.timeout(
          const Duration(seconds: 5),
        );
        expect(afterQr.pairing.mode, 'qr');

        // Cancel pairing and confirm stream transitions back to idle.
        await client.cancelPairing();
        final afterCancel = await idleEvent.future.timeout(
          const Duration(seconds: 5),
        );
        expect(afterCancel.pairing.mode, 'idle');

        // Open PIN pairing offer and confirm Option B port/addrs metadata crosses FRB.
        final pinOffer = await client.startPinPairing();
        expect(pinOffer.pinGrouped, matches(RegExp(r'^\d{3} \d{3}$')));
        expect(pinOffer.quicPort, greaterThan(0));
        expect(pinOffer.addrs, isNotEmpty);
        expect(pinOffer.expiresInSecs, inInclusiveRange(1, 90));
        await client.cancelPairing();

        // Verify revokePeer rejects malformed hex and is safe/idempotent for unknown valid hex.
        await expectLater(
          client.revokePeer('not-valid-hex'),
          throwsA(isA<Object>()),
        );
        final unknownPeerHex = List.filled(64, '0').join();
        await client.revokePeer(unknownPeerHex);

        // Verify shutdownRuntime terminates the active watchEvents stream cleanly.
        await shutdownRuntime();
        await streamDone.future.timeout(const Duration(seconds: 5));
      } finally {
        await sub?.cancel();
        await shutdownRuntime().catchError((Object _) {});
        RustLib.dispose();
        CrossConnectApp.resetInitGuardForTesting();
        if (tempDir.existsSync()) {
          tempDir.deleteSync(recursive: true);
        }
      }
    },
    skip: libPath == null
        ? 'Host libcc_core not built in ../core/target/{release,debug}/'
        : false,
  );
}
