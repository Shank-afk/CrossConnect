import 'dart:async';

import 'package:crossconnect_app/main.dart';
import 'package:crossconnect_app/src/rust/api.dart';
import 'package:crossconnect_app/src/state/crossconnect_client.dart';
import 'package:crossconnect_app/src/state/host_channel.dart';
import 'package:crossconnect_app/src/state/models.dart';
import 'package:crossconnect_app/src/ui/pair_sheet.dart';
import 'package:crossconnect_app/src/ui/widgets/pair_tabs.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';

class _FakeClient implements CrossConnectClient {
  _FakeClient({required this.onboardingDone});

  bool onboardingDone;
  CcPeerRole? lastConfirmedRole;
  CcPeerRole? lastUpdatedRole;
  CcPeerPermissions? lastUpdatedPerms;
  String? revokedPeerId;
  bool cancelled = false;
  int cancelCalls = 0;
  bool failPermUpdate = false;
  bool failSetRoots = false;
  bool failRevoke = false;
  List<CcNearbyPeer>? nearbyOverride;
  final _events = StreamController<CcRuntimeSnapshot>.broadcast();

  CcPeerSummary _samplePeer = CcPeerSummary(
    peerIdHex: 'a'.padRight(64, '0'),
    peerIdShort: 'A000-0000',
    displayName: 'Pixel 9',
    osKind: .android,
    role: .guest,
    state: .online,
    rttMs: 4,
    transport: .usbTether,
    certFingerprintShort: 'DEADBEEF',
    permissions: CcPeerPermissions.guestDefaults(),
  );

  CcRuntimeSnapshot _snapshot({
    CcPairingStatus? pairing,
    CcPendingPair? pendingPair,
    List<CcPeerSummary>? paired,
    String cameraStatus = 'denied',
  }) => CcRuntimeSnapshot(
    local: CcLocalDevice(
      peerIdHex: 'b'.padRight(64, '1'),
      peerIdShort: 'B111-1111',
      displayName: 'Shanks MacBook',
      osKind: .macos,
      quicPort: 48900,
      onboardingCompleted: onboardingDone,
      listenAddrs: const ['192.168.1.10'],
      usingEphemeralIdentity: false,
    ),
    nearby:
        nearbyOverride ??
        const [
          CcNearbyPeer(
            peerIdHint: 'C222D333',
            displayName: 'Tablet Nearby',
            osKind: .android,
            addrs: ['192.168.1.22:48900'],
            quicPort: 48900,
            pairingOpen: true,
            pairPort: 54321,
          ),
        ],
    paired: paired ?? [_samplePeer],
    pairing:
        pairing ??
        const CcPairingStatus(
          mode: 'idle',
          expiresInSecs: 0,
          attemptsRemaining: 3,
          lockoutSeconds: 0,
        ),
    pendingPair: pendingPair,
    permissions: CcPermissionSnapshot(
      platform: 'macos',
      distributionChannel: 'Direct notarized DMG (ADR-014)',
      items: [
        const CcPermissionItem(
          id: 'local_network',
          label: 'Local Network',
          status: 'not_determined',
          requiredPhase: 1,
          explanation: 'Discover devices on LAN.',
        ),
        CcPermissionItem(
          id: 'camera',
          label: 'Camera',
          status: cameraStatus,
          requiredPhase: 1,
          explanation: 'Scan QR codes on demand.',
        ),
      ],
      notes: const ['Sequoia 15+ recurring Screen Recording note.'],
    ),
  );

  @override
  Future<HealthStatus> loadHealth() async => const HealthStatus(
    coreVersion: '0.1.0',
    protocolVersion: 1,
    platformOs: 'macos',
    cryptoProvider: 'ring',
    sqliteVersion: '3.50.0',
    status: 'ok',
  );

  @override
  Future<CcRuntimeSnapshot> init({
    required String dataDir,
    required String defaultName,
  }) async => _snapshot();

  @override
  Future<CcRuntimeSnapshot> getSnapshot() async => _snapshot();

  @override
  Stream<CcRuntimeSnapshot> watchEvents() => _events.stream;

  @override
  Future<CcLocalDevice> completeOnboarding(String displayName) async {
    onboardingDone = true;
    return _snapshot().local;
  }

  @override
  Future<CcLocalDevice> setDisplayName(String displayName) async =>
      _snapshot().local;

  @override
  Future<CcLocalDevice> regenerateIdentity() async => _snapshot().local;

  @override
  Future<void> refreshDiscovery() async {}

  @override
  Future<CcQrOffer> startQrPairing() async => const CcQrOffer(
    uri: 'cc://pair/v1?testpayload',
    expiresInSecs: 120,
    quicPort: 48900,
    addrs: ['192.168.1.10'],
  );

  @override
  Future<CcPinOffer> startPinPairing() async => const CcPinOffer(
    pinGrouped: '482 917',
    expiresInSecs: 90,
    attemptsRemaining: 3,
    lockoutSeconds: 0,
    quicPort: 51234,
    addrs: ['192.168.1.10', 'fd00::10'],
  );

  @override
  Future<CcPendingPair> joinQrPairing(String uri) async {
    const pending = CcPendingPair(
      requestId: 'req-1',
      peerName: 'Phone Peer',
      peerOs: .android,
      peerIdShort: 'F00D-1234',
      certFingerprintShort: 'F00D1234',
      isDuplicate: false,
    );
    _events.add(_snapshot(pendingPair: pending));
    return pending;
  }

  @override
  Future<CcPendingPair> joinPinPairing({
    required String addr,
    required String pin,
  }) async {
    throw StateError('Wrong PIN. 2 attempts remaining.');
  }

  @override
  Future<void> confirmPairing({
    required String requestId,
    required bool accepted,
    required CcPeerRole localRole,
  }) async {
    lastConfirmedRole = localRole;
    _events.add(_snapshot());
  }

  @override
  Future<void> cancelPairing() async {
    cancelled = true;
    cancelCalls += 1;
  }

  @override
  Future<CcPeerSummary> updatePeerPermissions({
    required String peerIdHex,
    required CcPeerRole role,
    required CcPeerPermissions perms,
  }) async {
    if (failPermUpdate) {
      throw StateError('permission update rejected');
    }
    lastUpdatedRole = role;
    lastUpdatedPerms = perms;
    _samplePeer = CcPeerSummary(
      peerIdHex: _samplePeer.peerIdHex,
      peerIdShort: _samplePeer.peerIdShort,
      displayName: _samplePeer.displayName,
      osKind: _samplePeer.osKind,
      role: role,
      state: _samplePeer.state,
      rttMs: _samplePeer.rttMs,
      transport: _samplePeer.transport,
      certFingerprintShort: _samplePeer.certFingerprintShort,
      permissions: perms,
    );
    return _samplePeer;
  }

  @override
  Future<CcPeerSummary> setPeerSharedRoots({
    required String peerIdHex,
    required List<CcSharedRoot> roots,
  }) async {
    if (failSetRoots) {
      throw StateError('shared folder blocked by security policy');
    }
    return _samplePeer;
  }

  @override
  Future<String> connectPeerManual(String addr) async => _samplePeer.peerIdHex;

  @override
  Future<String> reconnectPeer(String peerIdHex) async => _samplePeer.peerIdHex;

  @override
  Future<int> pingPeer(String peerIdHex) async => 3;

  @override
  Future<void> revokePeer(String peerIdHex) async {
    if (failRevoke) {
      throw StateError('revoke storage error');
    }
    revokedPeerId = peerIdHex;
    _events.add(_snapshot(paired: const []));
  }

  @override
  Future<CcPermissionSnapshot> getPermissions() async =>
      _snapshot().permissions;

  @override
  Future<void> openPermissionSettings(String targetId) async {}
}

void main() {
  testWidgets('onboarding completes and lands on Devices screen', (
    tester,
  ) async {
    final fake = _FakeClient(onboardingDone: false);
    await tester.pumpWidget(CrossConnectApp(client: fake));
    await tester.pumpAndSettle();

    expect(find.text('Welcome to CrossConnect'), findsOneWidget);
    expect(find.textContaining('100% local & private'), findsOneWidget);
    expect(find.textContaining('Local Network (Phase 1)'), findsOneWidget);

    await tester.ensureVisible(find.text('Continue to Devices'));
    await tester.tap(find.text('Continue to Devices'));
    await tester.pumpAndSettle();

    expect(find.text('Paired Devices'), findsOneWidget);
    expect(find.text('Pixel 9'), findsOneWidget);
    expect(find.text('Online · 4 ms'), findsOneWidget);
    expect(find.text('USB Tether'), findsOneWidget);
  });

  testWidgets(
    'pair flow defaults to Guest Device and supports 1-tap Own switch',
    (tester) async {
      final fake = _FakeClient(onboardingDone: true);
      await tester.pumpWidget(CrossConnectApp(client: fake));
      await tester.pumpAndSettle();

      await tester.tap(find.text('Pair Device').first);
      await tester.pumpAndSettle();

      expect(find.text('Guest Device (default)'), findsOneWidget);
      expect(find.text('Own Device'), findsOneWidget);

      // Show QR renders real QR code with countdown.
      await tester.ensureVisible(find.text('Generate QR Code'));
      await tester.tap(find.text('Generate QR Code'));
      await tester.pumpAndSettle();
      expect(find.textContaining('Expires in 120s'), findsOneWidget);

      // Scan / Paste tab surfaces camera-denied fallback cleanly.
      await tester.ensureVisible(find.text('Scan / Paste'));
      await tester.tap(find.text('Scan / Paste'));
      await tester.pumpAndSettle();
      expect(find.textContaining('Camera permission denied'), findsOneWidget);

      await tester.enterText(
        find.byType(TextField),
        'cc://pair/v1?testpayload',
      );
      await tester.ensureVisible(find.text('Connect with QR Code'));
      await tester.tap(find.text('Connect with QR Code'));
      await tester.pumpAndSettle();

      expect(
        find.textContaining('Confirm pairing with Phone Peer'),
        findsOneWidget,
      );
      await tester.ensureVisible(find.text('Confirm & Pair'));
      await tester.tap(find.text('Confirm & Pair'));
      await tester.pumpAndSettle();

      expect(fake.lastConfirmedRole, CcPeerRole.guest);
    },
  );

  testWidgets(
    'device detail enforces 6 canonical toggles and Guest locks Sync History',
    (tester) async {
      final fake = _FakeClient(onboardingDone: true);
      await tester.pumpWidget(CrossConnectApp(client: fake));
      await tester.pumpAndSettle();

      await tester.tap(find.text('Pixel 9'));
      await tester.pumpAndSettle();

      expect(find.text('KVM (Keyboard & Mouse)'), findsOneWidget);
      expect(find.text('Mirror / Extend Display'), findsOneWidget);
      expect(find.text('Storage access (Phase 2)'), findsOneWidget);
      expect(find.text('Clipboard Sync'), findsOneWidget);
      expect(find.text('Audio / Gamepad (Peripheral Hub)'), findsOneWidget);
      expect(find.text('Sync History (21-day Mesh Log)'), findsOneWidget);
      expect(
        find.textContaining('Locked OFF for Guest devices'),
        findsOneWidget,
      );

      // Switching to Own enables Sync History.
      await tester.tap(find.text('Own Device'));
      await tester.pumpAndSettle();
      expect(fake.lastUpdatedRole, CcPeerRole.own);
      expect(fake.lastUpdatedPerms?.allowSyncHistory, isTrue);
    },
  );

  testWidgets(
    'connection help guides Hotspot/USB tether and warns against bare adb reverse',
    (tester) async {
      final fake = _FakeClient(onboardingDone: true);
      await tester.pumpWidget(CrossConnectApp(client: fake));
      await tester.pumpAndSettle();

      await tester.ensureVisible(find.text('Connection Help'));
      await tester.tap(find.text('Connection Help'));
      await tester.pumpAndSettle();

      expect(find.textContaining('USB tethering'), findsWidgets);
      expect(find.textContaining('adb reverse'), findsOneWidget);
      expect(find.textContaining('cannot forward UDP'), findsOneWidget);
    },
  );

  testWidgets(
    'renders planned tabs and Settings cleanly at 200% text scale on narrow phone',
    (tester) async {
      tester.view.physicalSize = const Size(360, 720);
      tester.view.devicePixelRatio = 1;
      addTearDown(tester.view.resetPhysicalSize);
      addTearDown(tester.view.resetDevicePixelRatio);

      final fake = _FakeClient(onboardingDone: true);
      await tester.pumpWidget(
        MediaQuery(
          data: const MediaQueryData(textScaler: .linear(2.0)),
          child: CrossConnectApp(client: fake),
        ),
      );
      await tester.pumpAndSettle();
      expect(tester.takeException(), isNull);

      await tester.tap(find.text('Hub'));
      await tester.pumpAndSettle();
      expect(find.textContaining('Planned · Phase 3'), findsWidgets);
      expect(tester.takeException(), isNull);

      await tester.tap(find.text('Settings'));
      await tester.pumpAndSettle();
      expect(find.textContaining('Ctrl+Alt+Shift+Esc'), findsOneWidget);
      expect(tester.takeException(), isNull);
    },
  );

  testWidgets(
    'nearby Pair opens PIN tab prefilled, wrong PIN clears input, and scrim dismiss cancels',
    (tester) async {
      final fake = _FakeClient(onboardingDone: true);
      await tester.pumpWidget(CrossConnectApp(client: fake));
      await tester.pumpAndSettle();

      await tester.ensureVisible(find.text('Pair'));
      await tester.tap(find.text('Pair'));
      await tester.pumpAndSettle();

      // Opens straight on the 6-Digit PIN tab with nearby peer's pairing port prefilled (NOT 48900).
      expect(find.text('Join with a peer’s PIN'), findsOneWidget);
      expect(find.text('192.168.1.22:54321'), findsOneWidget);
      expect(find.text('192.168.1.22:48900'), findsNothing);

      await tester.enterText(
        find.widgetWithText(TextField, '6-digit PIN'),
        '123456',
      );
      await tester.ensureVisible(find.text('Verify & Pair'));
      await tester.tap(find.text('Verify & Pair'));
      await tester.pumpAndSettle();

      expect(
        find.textContaining('Wrong PIN. 2 attempts remaining.'),
        findsWidgets,
      );
      final pinField = tester.widget<TextField>(
        find.widgetWithText(TextField, '6-digit PIN'),
      );
      expect(pinField.controller?.text, isEmpty);

      // Dismissing via barrier/back calls cancelPairing automatically.
      await tester.tapAt(const Offset(10, 10));
      await tester.pumpAndSettle();
      expect(fake.cancelCalls, 1);
    },
  );

  testWidgets(
    'device detail reverts optimistic toggles and shared roots on backend errors',
    (tester) async {
      final fake = _FakeClient(onboardingDone: true)
        ..failPermUpdate = true
        ..failSetRoots = true;
      await tester.pumpWidget(CrossConnectApp(client: fake));
      await tester.pumpAndSettle();

      await tester.tap(find.text('Pixel 9'));
      await tester.pumpAndSettle();

      // Toggle KVM ON -> fails -> reverts back OFF.
      final kvmSwitch = find.widgetWithText(
        SwitchListTile,
        'KVM (Keyboard & Mouse)',
      );
      await tester.ensureVisible(kvmSwitch);
      await tester.tap(kvmSwitch);
      await tester.pumpAndSettle();
      expect(tester.widget<SwitchListTile>(kvmSwitch).value, isFalse);
      expect(
        find.textContaining('Could not update permissions'),
        findsOneWidget,
      );

      // Add blocked shared folder -> fails -> not retained in list.
      await tester.ensureVisible(find.text('Add folder scope'));
      await tester.tap(find.text('Add folder scope'));
      await tester.pumpAndSettle();
      await tester.enterText(
        find.widgetWithText(TextField, 'Folder label'),
        'Secrets',
      );
      await tester.enterText(
        find.widgetWithText(TextField, 'Local folder path'),
        '/Users/me/.ssh',
      );
      await tester.tap(find.text('Add'));
      await tester.pumpAndSettle();

      expect(find.textContaining('Failed to save folder'), findsOneWidget);
      expect(find.text('Shared folders (0)'), findsOneWidget);
    },
  );

  testWidgets(
    'responder PIN offer shows IP:quicPort endpoints and nearby peer without pairPort does not prefill 48900',
    (tester) async {
      final fake = _FakeClient(onboardingDone: true)
        ..nearbyOverride = const [
          CcNearbyPeer(
            peerIdHint: 'D444E555',
            displayName: 'Closed Peer',
            osKind: .android,
            addrs: ['192.168.1.55:48900'],
            quicPort: 48900,
            pairingOpen: false,
            pairPort: null,
          ),
        ];
      await tester.pumpWidget(CrossConnectApp(client: fake));
      await tester.pumpAndSettle();

      await tester.ensureVisible(find.text('Pair'));
      await tester.tap(find.text('Pair'));
      await tester.pumpAndSettle();

      // Switch to 6-Digit PIN tab: addr field must remain empty (never prefill 48900).
      await tester.tap(find.text('6-Digit PIN'));
      await tester.pumpAndSettle();
      final addrField = tester.widget<TextField>(
        find.widgetWithText(TextField, 'Peer IP:port'),
      );
      expect(addrField.controller?.text, isEmpty);

      // Start responder PIN offer and verify IP:quicPort endpoints render.
      await tester.ensureVisible(find.text('Show 6-Digit PIN'));
      await tester.tap(find.text('Show 6-Digit PIN'));
      await tester.pumpAndSettle();
      expect(find.text('482 917'), findsOneWidget);
      expect(find.textContaining('192.168.1.10:51234'), findsOneWidget);
      expect(find.textContaining('[fd00::10]:51234'), findsOneWidget);
      expect(find.textContaining('192.168.1.42:48900'), findsNothing);
    },
  );

  testWidgets(
    'tapping Reject then barrier-dismissing PairSheet calls cancelPairing',
    (tester) async {
      final fake = _FakeClient(onboardingDone: true);
      await tester.pumpWidget(CrossConnectApp(client: fake));
      await tester.pumpAndSettle();

      await tester.tap(find.text('Pair Device').first);
      await tester.pumpAndSettle();
      await tester.ensureVisible(find.text('Scan / Paste'));
      await tester.tap(find.text('Scan / Paste'));
      await tester.pumpAndSettle();
      await tester.enterText(
        find.byType(TextField),
        'cc://pair/v1?testpayload',
      );
      await tester.ensureVisible(find.text('Connect with QR Code'));
      await tester.tap(find.text('Connect with QR Code'));
      await tester.pumpAndSettle();

      await tester.ensureVisible(find.text('Reject'));
      await tester.tap(find.text('Reject'));
      await tester.pumpAndSettle();
      // Sheet stays open on Reject; barrier-dismiss must still cancel pairing.
      expect(find.text('Show QR'), findsOneWidget);
      await tester.tapAt(const Offset(10, 10));
      await tester.pumpAndSettle();
      expect(fake.cancelCalls, 1);
    },
  );

  testWidgets('switching role defaults in DeviceDetail preserves sharedRoots', (
    tester,
  ) async {
    const root = CcSharedRoot(
      rootId: 'r1',
      label: 'Drops',
      absPath: '/Users/me/Drops',
    );
    final fake = _FakeClient(onboardingDone: true);
    fake._samplePeer = CcPeerSummary(
      peerIdHex: fake._samplePeer.peerIdHex,
      peerIdShort: fake._samplePeer.peerIdShort,
      displayName: fake._samplePeer.displayName,
      osKind: fake._samplePeer.osKind,
      role: .guest,
      state: .online,
      rttMs: 4,
      transport: .usbTether,
      certFingerprintShort: 'DEADBEEF',
      permissions: CcPeerPermissions.guestDefaults().copyWith(
        sharedRoots: const [root],
      ),
    );
    await tester.pumpWidget(CrossConnectApp(client: fake));
    await tester.pumpAndSettle();

    await tester.tap(find.text('Pixel 9'));
    await tester.pumpAndSettle();
    expect(find.text('Shared folders (1)'), findsOneWidget);

    await tester.tap(find.text('Own Device'));
    await tester.pumpAndSettle();
    expect(fake.lastUpdatedRole, CcPeerRole.own);
    expect(fake.lastUpdatedPerms?.sharedRoots, hasLength(1));
    expect(find.text('Shared folders (1)'), findsOneWidget);
    expect(find.text('Drops'), findsOneWidget);
  });

  testWidgets(
    'revokePeer failure surfaces error banner in Devices and DeviceDetail',
    (tester) async {
      final fake = _FakeClient(onboardingDone: true)..failRevoke = true;
      await tester.pumpWidget(CrossConnectApp(client: fake));
      await tester.pumpAndSettle();

      // Quick Unpair from Devices list.
      await tester.tap(find.byTooltip('Unpair Pixel 9'));
      await tester.pumpAndSettle();
      await tester.tap(find.widgetWithText(FilledButton, 'Unpair'));
      await tester.pumpAndSettle();
      expect(find.textContaining('Unpair failed:'), findsOneWidget);
      // Let the SnackBar expire before tapping the bottom button in DeviceDetail.
      await tester.pump(const Duration(seconds: 5));
      await tester.pumpAndSettle();

      // Unpair from DeviceDetail stays on screen and surfaces error.
      await tester.tap(find.text('Pixel 9'));
      await tester.pumpAndSettle();
      await tester.ensureVisible(find.text('Unpair / Revoke Device'));
      await tester.tap(find.text('Unpair / Revoke Device'));
      await tester.pumpAndSettle();
      await tester.tap(find.widgetWithText(FilledButton, 'Unpair / Revoke'));
      await tester.pumpAndSettle();
      expect(find.textContaining('Could not unpair device:'), findsWidgets);
    },
  );

  test('formatPairingEndpoint brackets IPv6 and IPv4-mapped IPv6 literals', () {
    expect(formatPairingEndpoint('192.168.1.42', 49123), '192.168.1.42:49123');
    expect(
      formatPairingEndpoint('192.168.1.42:48900', 49123),
      '192.168.1.42:49123',
    );
    expect(formatPairingEndpoint('fe80::1', 49123), '[fe80::1]:49123');
    expect(
      formatPairingEndpoint('::ffff:192.0.2.1', 49123),
      '[::ffff:192.0.2.1]:49123',
    );
    expect(formatPairingEndpoint('[fd00::5]:48900', 49123), '[fd00::5]:49123');
  });

  testWidgets('watchEvents completion surfaces stopped-service banner', (
    tester,
  ) async {
    final fake = _FakeClient(onboardingDone: true);
    await tester.pumpWidget(CrossConnectApp(client: fake));
    await tester.pumpAndSettle();

    await fake._events.close();
    await tester.pumpAndSettle();

    expect(find.textContaining('Background service stopped'), findsOneWidget);
  });

  test(
    'CrossConnectHostChannel.isValidPairUri validates cc://pair/v1 only',
    () {
      expect(
        CrossConnectHostChannel.isValidPairUri('cc://pair/v1?abc'),
        isTrue,
      );
      expect(CrossConnectHostChannel.isValidPairUri('cc://pair/v1?'), isFalse);
      expect(
        CrossConnectHostChannel.isValidPairUri('https://evil.test'),
        isFalse,
      );
      expect(
        CrossConnectHostChannel.isValidPairUri('cc://pair/v1?${'a' * 2048}'),
        isFalse,
      );
    },
  );

  testWidgets('external initialUri pre-fills PairSheet without auto-dialing', (
    tester,
  ) async {
    final fake = _FakeClient(onboardingDone: true);
    var joinCalls = 0;
    await tester.pumpWidget(
      MaterialApp(
        home: Scaffold(
          body: PairSheet(
            pairing: const CcPairingStatus(
              mode: 'idle',
              expiresInSecs: 0,
              attemptsRemaining: 3,
              lockoutSeconds: 0,
            ),
            pendingPair: null,
            cameraPermissionStatus: 'not_determined',
            initialUri: 'cc://pair/v1?EXTERNAL_PAYLOAD',
            onStartQr: fake.startQrPairing,
            onStartPin: fake.startPinPairing,
            onJoinQr: (uri) async {
              joinCalls += 1;
              return fake.joinQrPairing(uri);
            },
            onJoinPin: (addr, pin) => fake.joinPinPairing(addr: addr, pin: pin),
            onConfirm: (id, accepted, role) => fake.confirmPairing(
              requestId: id,
              accepted: accepted,
              localRole: role,
            ),
            onCancel: fake.cancelPairing,
            onOpenCameraSettings: () async {},
          ),
        ),
      ),
    );
    await tester.pumpAndSettle();

    expect(joinCalls, 0);
    expect(find.text('cc://pair/v1?EXTERNAL_PAYLOAD'), findsOneWidget);
  });
}
