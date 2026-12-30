import 'dart:typed_data';

import 'package:crossconnect_app/src/rust/api_types_phase2.dart';
import 'package:crossconnect_app/src/state/models.dart';
import 'package:crossconnect_app/src/state/phase2_client.dart';
import 'package:crossconnect_app/src/ui/clipboard_panel.dart';
import 'package:crossconnect_app/src/ui/files_screen.dart';
import 'package:crossconnect_app/src/ui/history_screen.dart';
import 'package:crossconnect_app/src/ui/kvm_screen.dart';
import 'package:crossconnect_app/src/ui/widgets/status_badge.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';

class _FakePhase2Client implements Phase2Client {
  bool paused = false;
  bool? clearedAllOwn;
  KvmLayoutDto savedLayout = const KvmLayoutDto(
    targetPeerHex: 'aa',
    edge: 'right',
    dwellMs: 180,
    cornerDeadzonePx: 24,
    toggleHotkey: 'Ctrl+Alt+Tab',
  );

  @override
  Future<bool> cancelTransfer(String eventId) async => true;
  @override
  Future<void> clearHistory({bool allOwnDevices = false}) async {
    clearedAllOwn = allOwnDevices;
  }

  @override
  Future<void> deleteHistoryEvent(
    String eventId, {
    bool allOwnDevices = false,
  }) async {}
  @override
  Future<ClipboardStatusDto> getClipboardStatus() async => ClipboardStatusDto(
    paused: paused,
    bgTextSupported: false,
    lastDirection: 'received',
    lastMime: 'image/png',
    lastSizeBytes: BigInt.from(4096),
    lastIsScreenshot: true,
    skippedConcealedCount: BigInt.from(2),
  );
  @override
  Future<String> getDefaultDownloadDir() async => '/tmp';
  @override
  Future<KvmStatusDto> getKvmStatus() async => KvmStatusDto(
    layout: savedLayout,
    controllingPeerHex: null,
    controlledByPeerHex: null,
    lastNotice: 'Panic hotkey pressed — control returned locally.',
    captureAvailable: true,
    injectAvailable: true,
  );
  @override
  Future<List<ActiveTransferDto>> listActiveTransfers() async => const [];
  @override
  Future<List<MeshSessionDto>> listMeshSessions({int limit = 100}) async =>
      const [];
  @override
  Future<DirListingDto> listRemoteDir({
    required String peerIdHex,
    required String rootId,
    required String relPath,
    String cursor = '',
  }) async => DirListingDto(
    entries: [
      FileEntryDto(
        rootId: rootId,
        relativePath: 'notes.txt',
        name: 'notes.txt',
        isDir: false,
        sizeBytes: BigInt.from(128),
        mimeType: 'text/plain;charset=utf-8',
        modifiedAtMs: 0,
      ),
    ],
    nextCursor: '',
  );
  @override
  Future<List<RemoteRootDto>> listRemoteRoots(String peerIdHex) async => const [
    RemoteRootDto(rootId: 'home', label: 'Home', effectiveMode: .readWrite),
  ];
  @override
  Future<bool> pauseTransfer(String eventId) async => true;
  @override
  Future<FilePreviewRangeDto> readRemotePreview({
    required String peerIdHex,
    required String rootId,
    required String relPath,
    required BigInt offset,
    required int length,
  }) async => FilePreviewRangeDto(
    offset: BigInt.zero,
    totalBytes: BigInt.from(5),
    eof: true,
    data: Uint8List.fromList('hello'.codeUnits),
  );
  @override
  Future<void> remoteCopy({
    required String peerIdHex,
    required String rootId,
    required String srcRel,
    required String dstRel,
    String policy = 'auto_rename',
  }) async {}
  @override
  Future<void> remoteDelete({
    required String peerIdHex,
    required String rootId,
    required String relPath,
    bool recursive = false,
  }) async {}
  @override
  Future<void> remoteMkdir({
    required String peerIdHex,
    required String rootId,
    required String relPath,
  }) async {}
  @override
  Future<void> remoteMove({
    required String peerIdHex,
    required String rootId,
    required String srcRel,
    required String dstRel,
    String policy = 'auto_rename',
  }) async {}
  @override
  Future<void> resumeTransfer(String eventId) async {}
  @override
  Future<KvmLayoutDto> saveKvmLayout(KvmLayoutDto layout) async {
    savedLayout = layout;
    return layout;
  }

  @override
  Future<List<TransferHistoryItemDto>> searchTransferHistory({
    String? query,
    String? direction,
    String? status,
    String? peerIdHex,
    int limit = 200,
  }) async => [
    TransferHistoryItemDto(
      eventId: 'ev1',
      sessionId: 's1',
      fileName: 'demo.pdf',
      mimeType: 'application/pdf',
      sizeBytes: BigInt.from(2048),
      sourcePeerShort: 'AAAA-1111',
      destPeerShort: 'BBBB-2222',
      initiatedByShort: 'AAAA-1111',
      direction: 'upload',
      status: 'completed',
      startedAtMs: 0,
      endedAtMs: 1000,
      bytesTransferred: BigInt.from(2048),
    ),
  ];
  @override
  Future<bool> sendClipboardNow() async => true;
  @override
  Future<void> setClipboardPaused(bool value) async {
    paused = value;
  }

  @override
  Future<String> setDefaultDownloadDir(String path) async => path;
  @override
  Future<void> setKvmFocus(String? targetPeerHex) async {}
  @override
  Future<String> startDownload({
    required String peerIdHex,
    required String rootId,
    required String remotePath,
    String? localDestDir,
  }) async => 'ev-dl';
  @override
  Future<String> startUpload({
    required String peerIdHex,
    required String rootId,
    required String remoteDir,
    required String localFilePath,
    String conflictPolicy = 'auto_rename',
  }) async => 'ev-ul';
}

CcRuntimeSnapshot _sampleSnapshot() {
  return const CcRuntimeSnapshot(
    local: CcLocalDevice(
      peerIdHex: '00',
      peerIdShort: 'AAAA-0000',
      displayName: 'Mac',
      osKind: .macos,
      quicPort: 48900,
      onboardingCompleted: true,
      listenAddrs: ['192.168.1.5'],
      usingEphemeralIdentity: false,
    ),
    nearby: [],
    paired: [
      CcPeerSummary(
        peerIdHex: 'aa',
        peerIdShort: 'BBBB-1111',
        displayName: 'OPD2608',
        osKind: .android,
        role: .own,
        state: .online,
        rttMs: 12,
        transport: .lan,
        certFingerprintShort: 'ABCD',
        permissions: CcPeerPermissions(
          allowKvm: true,
          allowMirrorExtend: true,
          storageMode: .readWrite,
          allowClipboard: true,
          allowAudioGamepad: true,
          allowSyncHistory: true,
          remapCmdCtrl: false,
          sharedRoots: [],
        ),
        lastSeenMs: 1000,
      ),
    ],
    activeSessionId: 's1',
    pairing: CcPairingStatus(
      mode: 'idle',
      expiresInSecs: 0,
      attemptsRemaining: 3,
      lockoutSeconds: 0,
    ),
    permissions: CcPermissionSnapshot(
      platform: 'android',
      distributionChannel: 'Sideload',
      items: [
        CcPermissionItem(
          id: 'all_files_storage',
          label: 'All Files Access',
          status: 'denied',
          requiredPhase: 2,
          explanation: 'Needed for /sdcard.',
        ),
        CcPermissionItem(
          id: 'media_images',
          label: 'Photos & Screenshots',
          status: 'partial',
          requiredPhase: 2,
          explanation: 'Choose Allow All.',
        ),
      ],
      notes: [],
    ),
  );
}

void main() {
  testWidgets(
    'FilesScreen renders permission banner, entries, and upload button',
    (tester) async {
      final fake = _FakePhase2Client();
      await tester.pumpWidget(
        MaterialApp(
          home: Scaffold(
            body: FilesScreen(
              client: fake,
              snapshot: _sampleSnapshot(),
              onOpenPermissionSettings: (_) async {},
            ),
          ),
        ),
      );
      await tester.pumpAndSettle();
      expect(find.text('All Files Access needed on Android'), findsOneWidget);
      expect(find.text('notes.txt'), findsOneWidget);
      expect(find.text('Upload File…'), findsOneWidget);
    },
  );

  testWidgets('HistoryScreen searches and scopes Clear dialog', (tester) async {
    final fake = _FakePhase2Client();
    await tester.pumpWidget(
      MaterialApp(
        home: Scaffold(body: HistoryScreen(client: fake)),
      ),
    );
    await tester.pumpAndSettle();
    expect(find.text('demo.pdf'), findsOneWidget);
    await tester.tap(find.text('Clear…'));
    await tester.pumpAndSettle();
    await tester.tap(find.text('This device only'));
    await tester.pumpAndSettle();
    expect(fake.clearedAllOwn, isFalse);
  });

  testWidgets(
    'ClipboardPanel shows concealed skip count and Android 10+ note',
    (tester) async {
      final fake = _FakePhase2Client();
      await tester.pumpWidget(
        MaterialApp(
          home: Scaffold(
            body: ClipboardPanel(
              client: fake,
              snapshot: _sampleSnapshot(),
              onOpenPermissionSettings: (_) async {},
            ),
          ),
        ),
      );
      await tester.pumpAndSettle();
      expect(find.textContaining('skipped: 2'), findsOneWidget);
      expect(find.text('Android 10+ background text limit'), findsOneWidget);
      expect(find.text('Screenshot access is Partial'), findsOneWidget);
    },
  );

  testWidgets('KvmScreen displays panic notice and Phase 4 Display badge', (
    tester,
  ) async {
    final fake = _FakePhase2Client();
    await tester.pumpWidget(
      MaterialApp(
        home: Scaffold(
          body: KvmScreen(
            client: fake,
            snapshot: _sampleSnapshot(),
            onOpenPermissionSettings: (_) async {},
          ),
        ),
      ),
    );
    await tester.pumpAndSettle();
    expect(
      find.text('Panic hotkey pressed — control returned locally.'),
      findsOneWidget,
    );
    expect(find.text('Planned · Phase 4'), findsOneWidget);
  });

  testWidgets('StatusBadge excludes duplicate inner text semantics', (
    tester,
  ) async {
    final handle = tester.ensureSemantics();
    await tester.pumpWidget(
      const MaterialApp(
        home: Scaffold(
          body: StatusBadge(
            icon: Icons.check_circle,
            label: 'Online',
            tone: .success,
          ),
        ),
      ),
    );
    final node = tester.getSemantics(find.byType(StatusBadge));
    expect(node.label, 'Online');
    handle.dispose();
  });
}
