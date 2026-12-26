import 'dart:async';

import 'package:crossconnect_app/main.dart';
import 'package:crossconnect_app/src/rust/api.dart';
import 'package:crossconnect_app/src/rust/frb_generated.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';

class _FakeRustLibApi extends Fake implements RustLibApi {
  @override
  String crateApiCoreVersion() => '0.1.0';

  @override
  Future<HealthStatus> crateApiHealthCheck() async => const HealthStatus(
    coreVersion: '0.1.0',
    protocolVersion: 1,
    platformOs: 'macos',
    cryptoProvider: 'ring',
    sqliteVersion: '3.50.0',
    status: 'ok',
  );
}

void main() {
  setUpAll(() {
    RustLib.initMock(api: _FakeRustLibApi());
  });

  setUp(CrossConnectApp.resetInitGuardForTesting);

  testWidgets('shows loading indicator until health check completes', (
    tester,
  ) async {
    final completer = Completer<HealthStatus>();
    await tester.pumpWidget(
      CrossConnectApp(healthLoader: () => completer.future),
    );

    expect(find.byType(CircularProgressIndicator), findsOneWidget);
    expect(find.bySemanticsLabel('Checking Rust core health'), findsOneWidget);

    completer.complete(healthCheck());
    await tester.pumpAndSettle();

    expect(find.text('Core status: ok'), findsOneWidget);
  });

  testWidgets('renders FRB health check metadata', (tester) async {
    await tester.pumpWidget(const CrossConnectApp(healthLoader: healthCheck));
    await tester.pumpAndSettle();

    expect(coreVersion(), '0.1.0');
    expect(find.text('Core status: ok'), findsOneWidget);
    expect(find.text('Core version: 0.1.0'), findsOneWidget);
    expect(find.text('Protocol: v1'), findsOneWidget);
    expect(find.text('Platform: macos'), findsOneWidget);
    expect(find.text('Crypto: ring'), findsOneWidget);
    expect(find.text('SQLite: 3.50.0'), findsOneWidget);
    expect(find.byIcon(Icons.check_circle_outline), findsOneWidget);
  });

  testWidgets('renders retry state when health check fails', (tester) async {
    var attempts = 0;
    Future<HealthStatus> flakyLoader() async {
      attempts += 1;
      if (attempts == 1) {
        throw StateError('library missing');
      }
      return healthCheck();
    }

    await tester.pumpWidget(CrossConnectApp(healthLoader: flakyLoader));
    await tester.pumpAndSettle();

    expect(find.textContaining('Core unavailable:'), findsOneWidget);
    await tester.tap(find.text('Retry'));
    await tester.pumpAndSettle();

    expect(find.text('Core status: ok'), findsOneWidget);
    expect(attempts, 2);
  });

  testWidgets('scrolls long errors cleanly at 200% text scale', (tester) async {
    tester.view.physicalSize = const Size(360, 480);
    tester.view.devicePixelRatio = 1;
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);

    final longError = List<String>.filled(
      20,
      'dynamic library lookup failed on host path',
    ).join(' ');

    await tester.pumpWidget(
      MediaQuery(
        data: const MediaQueryData(textScaler: .linear(2.0)),
        child: CrossConnectApp(
          healthLoader: () async => throw StateError(longError),
        ),
      ),
    );
    await tester.pumpAndSettle();

    expect(tester.takeException(), isNull);
    expect(find.textContaining('Core unavailable:'), findsOneWidget);
    expect(find.text('Retry'), findsOneWidget);
  });

  test(
    'ensureInitialized deduplicates, skips after success, and retries',
    () async {
      var initialized = false;
      var initCalls = 0;
      var shouldFail = true;

      Future<void> initOnce() async {
        initCalls += 1;
        await Future<void>.delayed(Duration.zero);
        if (shouldFail) {
          throw StateError('transient load error');
        }
        initialized = true;
      }

      // First failed attempt clears the guard so a retry can re-attempt init.
      await expectLater(
        CrossConnectApp.ensureInitialized(
          isInitialized: () => initialized,
          initFn: initOnce,
        ),
        throwsA(isA<StateError>()),
      );
      expect(initCalls, 1);

      // Concurrent calls share a single in-flight initialization future.
      shouldFail = false;
      await Future.wait([
        CrossConnectApp.ensureInitialized(
          isInitialized: () => initialized,
          initFn: initOnce,
        ),
        CrossConnectApp.ensureInitialized(
          isInitialized: () => initialized,
          initFn: initOnce,
        ),
      ]);
      expect(initCalls, 2);
      expect(initialized, isTrue);

      // Subsequent calls after success do not call init again.
      await CrossConnectApp.ensureInitialized(
        isInitialized: () => initialized,
        initFn: initOnce,
      );
      expect(initCalls, 2);

      // If RustLib.dispose() later resets initialized to false, re-init runs cleanly.
      initialized = false;
      await CrossConnectApp.ensureInitialized(
        isInitialized: () => initialized,
        initFn: initOnce,
      );
      expect(initCalls, 3);
      expect(initialized, isTrue);
    },
  );
}
