import 'dart:async';
import 'dart:io';

import 'package:crossconnect_app/src/rust/api.dart';
import 'package:crossconnect_app/src/state/crossconnect_client.dart';
import 'package:crossconnect_app/src/state/frb_bridge_client.dart';
import 'package:crossconnect_app/src/ui/app_shell.dart';
import 'package:crossconnect_app/src/ui/theme.dart';
import 'package:material_ui/material_ui.dart';

Future<void> main() async {
  WidgetsFlutterBinding.ensureInitialized();
  runApp(const CrossConnectApp());
}

/// Thin Flutter UI root consuming typed control-plane facades only.
class CrossConnectApp extends StatelessWidget {
  const CrossConnectApp({super.key, this.client, this.healthLoader});

  /// Optional facade override for widget tests (defaults to [FrbBridgeClient]).
  final CrossConnectClient? client;

  /// Legacy health-check loader override kept for Ticket 02 smoke tests.
  final Future<HealthStatus> Function()? healthLoader;

  @visibleForTesting
  static Future<void> ensureInitialized({
    required bool Function() isInitialized,
    required Future<void> Function() initFn,
  }) => FrbBridgeClient.ensureInitialized(
    isInitialized: isInitialized,
    initFn: initFn,
  );

  @visibleForTesting
  static void resetInitGuardForTesting() =>
      FrbBridgeClient.resetInitGuardForTesting();

  @override
  Widget build(BuildContext context) {
    final home = healthLoader != null
        ? HealthCheckPage(healthLoader: healthLoader!)
        : CrossConnectShell(
            client: client ?? FrbBridgeClient(),
            defaultDataDir: '',
            defaultDeviceName: Platform.localHostname,
          );

    return MaterialApp(
      title: 'CrossConnect',
      theme: CrossConnectTheme.light(),
      darkTheme: CrossConnectTheme.dark(),
      home: home,
    );
  }
}

/// Compact core health diagnostic screen retained for smoke verification.
class HealthCheckPage extends StatefulWidget {
  const HealthCheckPage({super.key, required this.healthLoader});

  final Future<HealthStatus> Function() healthLoader;

  @override
  State<HealthCheckPage> createState() => _HealthCheckPageState();
}

class _HealthCheckPageState extends State<HealthCheckPage> {
  late Future<HealthStatus> _healthFuture;

  @override
  void initState() {
    super.initState();
    _healthFuture = widget.healthLoader();
  }

  void _reload() {
    setState(() {
      _healthFuture = widget.healthLoader();
    });
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(title: const Text('CrossConnect')),
      body: Center(
        child: SingleChildScrollView(
          padding: const EdgeInsets.all(24),
          child: FutureBuilder<HealthStatus>(
            future: _healthFuture,
            builder: (context, snapshot) {
              if (snapshot.connectionState != .done) {
                return Semantics(
                  label: 'Checking Rust core health',
                  child: const CircularProgressIndicator(),
                );
              }
              if (snapshot.hasError) {
                return Column(
                  mainAxisSize: .min,
                  children: [
                    const ExcludeSemantics(
                      child: Icon(Icons.error_outline, size: 40),
                    ),
                    const SizedBox(height: 12),
                    Semantics(
                      liveRegion: true,
                      child: Text(
                        'Core unavailable: ${snapshot.error}',
                        textAlign: .center,
                      ),
                    ),
                    const SizedBox(height: 16),
                    Semantics(
                      hint: 'Re-run Rust core health check',
                      child: FilledButton(
                        onPressed: _reload,
                        child: const Text('Retry'),
                      ),
                    ),
                  ],
                );
              }
              final status = snapshot.requireData;
              return Column(
                mainAxisSize: .min,
                children: [
                  const ExcludeSemantics(
                    child: Icon(Icons.check_circle_outline, size: 40),
                  ),
                  const SizedBox(height: 12),
                  Semantics(
                    header: true,
                    liveRegion: true,
                    child: Text('Core status: ${status.status}'),
                  ),
                  Text('Core version: ${status.coreVersion}'),
                  Text('Protocol: v${status.protocolVersion}'),
                  Text('Platform: ${status.platformOs}'),
                  Text('Crypto: ${status.cryptoProvider}'),
                  Text('SQLite: ${status.sqliteVersion}'),
                ],
              );
            },
          ),
        ),
      ),
    );
  }
}
