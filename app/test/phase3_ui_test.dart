import 'package:crossconnect_app/src/rust/api_types_phase3.dart';
import 'package:crossconnect_app/src/state/models.dart';
import 'package:crossconnect_app/src/state/phase3_client.dart';
import 'package:crossconnect_app/src/ui/hub_screen.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';

class _FakePhase3Client implements Phase3Client {
  AudioHubStatusDto audio = const AudioHubStatusDto(
    streaming: false,
    localOutputEnabled: true,
    activeSourcePeerHex: 'aa11',
    pinned: false,
    syncDelayMs: 100,
    ducked: false,
    duckingPercent: 100,
    targets: [
      AudioOutputTargetDto(
        id: 'local',
        label: 'This device (Mac)',
        osKind: 'macos',
        isLocal: true,
        online: true,
        selected: true,
        trimMs: 0,
      ),
      AudioOutputTargetDto(
        id: 'aa11',
        label: 'OPD2608',
        osKind: 'android',
        isLocal: false,
        online: true,
        selected: false,
        trimMs: 0,
        estimatedRttMs: 4,
        clockOffsetMs: 2,
      ),
    ],
  );

  GamepadHubStatusDto gamepad = const GamepadHubStatusDto(
    backendMode: 'kbm_fallback',
    ojdStatus: 'missing',
    profile: 'xbox',
    kbmPreset: 'wasd_mouse',
    activePads: [],
  );

  List<String> lastTargetPeers = const [];
  int? lastTrim;
  String? lastProfile;

  @override
  Future<AudioHubStatusDto> getAudioHubStatus() async => audio;

  @override
  Future<AudioHubStatusDto> setAudioOutputs({
    required bool localEnabled,
    required List<String> targetPeerHexes,
  }) async {
    lastTargetPeers = targetPeerHexes;
    audio = AudioHubStatusDto(
      streaming: targetPeerHexes.isNotEmpty,
      localOutputEnabled: localEnabled,
      activeSourcePeerHex: audio.activeSourcePeerHex,
      pinned: audio.pinned,
      syncDelayMs: audio.syncDelayMs,
      ducked: audio.ducked,
      duckingPercent: audio.duckingPercent,
      targets: [
        for (final t in audio.targets)
          AudioOutputTargetDto(
            id: t.id,
            label: t.label,
            osKind: t.osKind,
            isLocal: t.isLocal,
            online: t.online,
            selected: t.isLocal ? localEnabled : targetPeerHexes.contains(t.id),
            trimMs: t.trimMs,
            estimatedRttMs: t.estimatedRttMs,
            clockOffsetMs: t.clockOffsetMs,
          ),
      ],
    );
    return audio;
  }

  @override
  Future<AudioHubStatusDto> setAudioPeerTrim({
    required String peerIdHex,
    required int trimMs,
  }) async {
    lastTrim = trimMs;
    return audio;
  }

  @override
  Future<AudioHubStatusDto> setAudioSyncDelay(int delayMs) async => audio;

  @override
  Future<AudioHubStatusDto> setAudioSourcePin({
    String? peerIdHex,
    required bool pinned,
  }) async => audio;

  @override
  Future<void> sendMediaCommand(String key) async {}

  @override
  Future<GamepadHubStatusDto> getGamepadHubStatus() async => gamepad;

  @override
  Future<GamepadHubStatusDto> setGamepadProfile(String profile) async {
    lastProfile = profile;
    gamepad = GamepadHubStatusDto(
      backendMode: gamepad.backendMode,
      ojdStatus: gamepad.ojdStatus,
      profile: profile,
      kbmPreset: gamepad.kbmPreset,
      activePads: gamepad.activePads,
    );
    return gamepad;
  }

  @override
  Future<GamepadHubStatusDto> setGamepadKbmPreset(String preset) async =>
      gamepad;

  @override
  Future<void> testGamepadRumble({
    required String peerIdHex,
    required int padId,
  }) async {}
}

CcRuntimeSnapshot _sampleSnapshot() => const CcRuntimeSnapshot(
  local: CcLocalDevice(
    peerIdHex: '1122',
    peerIdShort: '1122',
    displayName: 'Mac',
    osKind: .macos,
    quicPort: 48900,
    onboardingCompleted: true,
    listenAddrs: ['192.168.1.5'],
    usingEphemeralIdentity: false,
  ),
  nearby: [],
  paired: [],
  pairing: CcPairingStatus(
    mode: 'idle',
    expiresInSecs: 0,
    attemptsRemaining: 5,
    lockoutSeconds: 0,
  ),
  permissions: CcPermissionSnapshot(
    platform: 'macos',
    distributionChannel: 'dmg',
    items: [],
    notes: [],
  ),
);

void main() {
  testWidgets('multi-device toggle and OJD setup render cleanly', (
    tester,
  ) async {
    final semHandle = tester.ensureSemantics();
    final fake = _FakePhase3Client();
    await tester.pumpWidget(
      MaterialApp(
        home: Scaffold(
          body: HubScreen(client: fake, snapshot: _sampleSnapshot()),
        ),
      ),
    );
    await tester.pumpAndSettle();

    expect(find.text('Audio Output & Sync'), findsOneWidget);
    expect(find.text('Local Only'), findsOneWidget);
    expect(find.text('KB/M Fallback Active'), findsOneWidget);
    expect(find.textContaining('ojd access enable'), findsOneWidget);

    await tester.tap(find.text('OPD2608'));
    await tester.pumpAndSettle();
    expect(fake.lastTargetPeers, ['aa11']);
    expect(find.text('Synced Output Active'), findsOneWidget);

    await tester.ensureVisible(find.text('DualSense'));
    await tester.tap(find.text('DualSense'));
    await tester.pumpAndSettle();
    expect(fake.lastProfile, 'dualsense');

    await tester.ensureVisible(find.byType(Slider).first);
    await tester.drag(find.byType(Slider).first, const Offset(40, 0));
    await tester.pumpAndSettle();
    expect(fake.lastTrim, isNotNull);
    expect(fake.lastTrim!, greaterThanOrEqualTo(-100));
    expect(fake.lastTrim!, lessThanOrEqualTo(150));
    final audioSem = tester
        .getSemantics(find.text('Synced Output Active'))
        .label;
    expect('Synced Output Active'.allMatches(audioSem).length, 1);
    final gpSem = tester.getSemantics(find.text('KB/M Fallback Active')).label;
    expect('KB/M Fallback Active'.allMatches(gpSem).length, 1);
    semHandle.dispose();
  });

  testWidgets(
    'renders Android receiver/sender mode and Clear OJD Token action',
    (tester) async {
      final fake = _FakePhase3Client();
      const androidSnap = CcRuntimeSnapshot(
        local: CcLocalDevice(
          peerIdHex: '2233',
          peerIdShort: '2233',
          displayName: 'OPD2608',
          osKind: .android,
          quicPort: 48900,
          onboardingCompleted: true,
          listenAddrs: ['192.168.1.8'],
          usingEphemeralIdentity: false,
        ),
        nearby: [],
        paired: [],
        pairing: CcPairingStatus(
          mode: 'idle',
          expiresInSecs: 0,
          attemptsRemaining: 5,
          lockoutSeconds: 0,
        ),
        permissions: CcPermissionSnapshot(
          platform: 'android',
          distributionChannel: 'apk',
          items: [],
          notes: [],
        ),
      );
      await tester.pumpWidget(
        MaterialApp(
          home: Scaffold(
            body: HubScreen(client: fake, snapshot: androidSnap),
          ),
        ),
      );
      await tester.pumpAndSettle();
      expect(find.text('Sender mode'), findsOneWidget);
      final syncSlider = tester.widget<Slider>(find.byType(Slider).first);
      expect(syncSlider.onChanged, isNull);

      fake.gamepad = const GamepadHubStatusDto(
        backendMode: 'native_ojd',
        ojdStatus: 'ready',
        profile: 'ds4',
        kbmPreset: 'wasd_mouse',
        activePads: [],
      );
      await tester.pumpWidget(
        MaterialApp(
          home: Scaffold(
            body: HubScreen(client: fake, snapshot: _sampleSnapshot()),
          ),
        ),
      );
      await tester.pumpAndSettle();
      expect(find.text('Clear OJD Token'), findsOneWidget);
    },
  );

  testWidgets('renders ducking indicator and OJD permission badge cleanly', (
    tester,
  ) async {
    final fake = _FakePhase3Client();
    fake.audio = const AudioHubStatusDto(
      streaming: true,
      localOutputEnabled: true,
      activeSourcePeerHex: 'aa11',
      pinned: true,
      syncDelayMs: 120,
      ducked: true,
      duckingPercent: 20,
      targets: [],
    );
    fake.gamepad = const GamepadHubStatusDto(
      backendMode: 'kbm_fallback',
      ojdStatus: 'permission_required',
      profile: 'xbox',
      kbmPreset: 'wasd_mouse',
      activePads: [],
    );
    await tester.pumpWidget(
      MaterialApp(
        home: Scaffold(
          body: HubScreen(client: fake, snapshot: _sampleSnapshot()),
        ),
      ),
    );
    await tester.pumpAndSettle();
    expect(find.text('Call ducking active (20%)'), findsOneWidget);
    expect(find.text('OJD Access Needed · KB/M Active'), findsOneWidget);
  });

  testWidgets(
    'hub renders without overflow at 200% text scale on narrow phone',
    (tester) async {
      final fake = _FakePhase3Client();
      tester.view.physicalSize = const Size(360, 800);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(tester.view.resetPhysicalSize);
      addTearDown(tester.view.resetDevicePixelRatio);

      await tester.pumpWidget(
        MediaQuery(
          data: const MediaQueryData(
            size: Size(360, 800),
            textScaler: TextScaler.linear(2.0),
          ),
          child: MaterialApp(
            home: Scaffold(
              body: HubScreen(client: fake, snapshot: _sampleSnapshot()),
            ),
          ),
        ),
      );
      await tester.pumpAndSettle();
      expect(tester.takeException(), isNull);
    },
  );
}
