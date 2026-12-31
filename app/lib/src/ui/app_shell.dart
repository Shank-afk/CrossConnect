import 'dart:async';

import 'package:crossconnect_app/src/rust/api.dart';
import 'package:crossconnect_app/src/state/crossconnect_client.dart';
import 'package:crossconnect_app/src/state/host_channel.dart';
import 'package:crossconnect_app/src/state/models.dart';
import 'package:crossconnect_app/src/state/phase2_client.dart';
import 'package:crossconnect_app/src/state/phase3_client.dart';
import 'package:crossconnect_app/src/ui/device_detail_screen.dart';
import 'package:crossconnect_app/src/ui/devices_screen.dart';
import 'package:crossconnect_app/src/ui/files_hub_tab.dart';
import 'package:crossconnect_app/src/ui/hub_screen.dart';
import 'package:crossconnect_app/src/ui/kvm_screen.dart';
import 'package:crossconnect_app/src/ui/onboarding_screen.dart';
import 'package:crossconnect_app/src/ui/pair_sheet.dart';
import 'package:crossconnect_app/src/ui/settings_screen.dart';
import 'package:crossconnect_app/src/ui/widgets/shell_states.dart';
import 'package:material_ui/material_ui.dart';

/// Adaptive Phase 1 application shell (`NavigationRail` on desktop/tablet,
/// `NavigationBar` on Android phone) hosting active and clearly labeled planned tabs.
class CrossConnectShell extends StatefulWidget {
  const CrossConnectShell({
    super.key,
    required this.client,
    required this.defaultDataDir,
    required this.defaultDeviceName,
    this.phase2Client = const FrbPhase2Client(),
    this.phase3Client = const FrbPhase3Client(),
  });

  final CrossConnectClient client;
  final Phase2Client phase2Client;
  final Phase3Client phase3Client;
  final String defaultDataDir;
  final String defaultDeviceName;

  @override
  State<CrossConnectShell> createState() => _CrossConnectShellState();
}

class _CrossConnectShellState extends State<CrossConnectShell> {
  int _index = 0;
  CcRuntimeSnapshot? _snapshot;
  final ValueNotifier<CcRuntimeSnapshot?> _snapshotNotifier = ValueNotifier(
    null,
  );
  HealthStatus? _health;
  String? _loadError;
  bool _serviceStopped = false;
  bool _pairSheetOpen = false;
  String? _queuedPairUri;
  StreamSubscription<CcRuntimeSnapshot>? _sub;

  @override
  void initState() {
    super.initState();
    CrossConnectHostChannel.setPairUriHandler(_handleIncomingPairUri);
    _bootstrap();
  }

  @override
  void dispose() {
    CrossConnectHostChannel.clearHandler();
    _sub?.cancel();
    _snapshotNotifier.dispose();
    super.dispose();
  }

  void _handleIncomingPairUri(String uri) {
    if (!mounted) return;
    final snap = _snapshot;
    if (snap == null || !snap.local.onboardingCompleted) {
      _queuedPairUri = uri;
      return;
    }
    _openPair(initialUri: uri);
  }

  void _setSnapshot(CcRuntimeSnapshot next) {
    _snapshot = next;
    _snapshotNotifier.value = next;
  }

  void _showErrorSnackBar(String message) {
    if (!mounted) return;
    ScaffoldMessenger.of(context)
        .showSnackBar(SnackBar(content: Text(message)));
  }

  Future<void> _bootstrap() async {
    final restarting = _serviceStopped;
    setState(() {
      _loadError = null;
      _serviceStopped = false;
    });
    try {
      if (restarting) {
        await CrossConnectHostChannel.restartServiceIfSupported();
      }
      final health = await widget.client.loadHealth();
      final snap = await widget.client.init(
        dataDir: widget.defaultDataDir,
        defaultName: widget.defaultDeviceName,
      );
      if (!mounted) return;
      setState(() {
        _health = health;
        _setSnapshot(snap);
      });
      await _sub?.cancel();
      _sub = widget.client.watchEvents().listen(
        (next) {
          if (mounted) setState(() => _setSnapshot(next));
        },
        onError: (Object err) {
          if (mounted) setState(() => _loadError = '$err');
        },
        onDone: () {
          if (mounted) {
            setState(() {
              _serviceStopped = true;
              _loadError =
                  'Background service stopped. Tap Retry to reconnect.';
            });
          }
        },
      );
      final pendingUri =
          _queuedPairUri ??
          await CrossConnectHostChannel.markHostReadyAndTakePendingPairUri();
      if (pendingUri != null && mounted) {
        if (snap.local.onboardingCompleted) {
          _queuedPairUri = null;
          WidgetsBinding.instance.addPostFrameCallback(
            (_) => mounted ? _openPair(initialUri: pendingUri) : null,
          );
        } else {
          _queuedPairUri = pendingUri;
        }
      }
    } catch (err) {
      if (mounted) setState(() => _loadError = '$err');
    }
  }

  Future<void> _reloadSnapshot() async {
    try {
      await widget.client.refreshDiscovery();
      final next = await widget.client.getSnapshot();
      if (mounted) setState(() => _setSnapshot(next));
    } catch (err) {
      _showErrorSnackBar('Could not refresh devices: $err');
    }
  }

  void _openPair({String? initialAddr, String? initialUri}) {
    if (_pairSheetOpen) return;
    _pairSheetOpen = true;
    var didConfirm = false;
    showModalBottomSheet<void>(
      context: context,
      isScrollControlled: true,
      useSafeArea: true,
      builder: (_) => ValueListenableBuilder<CcRuntimeSnapshot?>(
        valueListenable: _snapshotNotifier,
        builder: (ctx, liveSnap, _) {
          final snap = liveSnap ?? _snapshot;
          if (snap == null) return const SizedBox.shrink();
          final cameraStatus = snap.permissions.items
              .firstWhere(
                (i) => i.id == 'camera',
                orElse: () => const CcPermissionItem(
                  id: 'camera',
                  label: 'Camera (QR Scan)',
                  status: 'not_determined',
                  requiredPhase: 1,
                  explanation: '',
                ),
              )
              .status;
          return PairSheet(
            pairing: snap.pairing,
            pendingPair: snap.pendingPair,
            cameraPermissionStatus: cameraStatus,
            initialAddr: initialAddr,
            initialUri: initialUri,
            autoSubmitUri: false,
            onStartQr: widget.client.startQrPairing,
            onStartPin: widget.client.startPinPairing,
            onJoinQr: widget.client.joinQrPairing,
            onJoinPin: (addr, pin) =>
                widget.client.joinPinPairing(addr: addr, pin: pin),
            onConfirm: (id, accepted, role) async {
              await widget.client.confirmPairing(
                requestId: id,
                accepted: accepted,
                localRole: role,
              );
              // Only treat accepted confirmation as completed so Reject + barrier-dismiss cancels.
              didConfirm = accepted;
            },
            onCancel: () async {
              didConfirm = true;
              await widget.client.cancelPairing();
            },
            onOpenCameraSettings: () =>
                widget.client.openPermissionSettings('camera'),
          );
        },
      ),
    ).whenComplete(() {
      _pairSheetOpen = false;
      if (!didConfirm) {
        unawaited(widget.client.cancelPairing().catchError((Object _) {}));
      }
    });
  }

  void _openDetail(CcPeerSummary peer) {
    Navigator.of(context).push(
      MaterialPageRoute<void>(
        builder: (_) => DeviceDetailScreen(
          peer: peer,
          snapshotListenable: _snapshotNotifier,
          onUpdatePermissions: (role, perms) async {
            await widget.client.updatePeerPermissions(
              peerIdHex: peer.peerIdHex,
              role: role,
              perms: perms,
            );
            await _reloadSnapshot();
          },
          onSetSharedRoots: (roots) async {
            await widget.client.setPeerSharedRoots(
              peerIdHex: peer.peerIdHex,
              roots: roots,
            );
            await _reloadSnapshot();
          },
          onPing: () => widget.client.pingPeer(peer.peerIdHex),
          onRevoke: () async {
            await widget.client.revokePeer(peer.peerIdHex);
            await _reloadSnapshot();
          },
        ),
      ),
    );
  }

  Future<void> _connect(Future<String> Function() fn) async {
    await fn();
    await _reloadSnapshot();
  }

  Future<void> _confirmAndRevoke(CcPeerSummary peer) async {
    if (!await showUnpairPeerDialog(context, peer.displayName)) return;
    try {
      await widget.client.revokePeer(peer.peerIdHex);
      await _reloadSnapshot();
    } catch (err) {
      _showErrorSnackBar('Unpair failed: $err');
    }
  }

  @override
  Widget build(BuildContext context) {
    if (_loadError != null) {
      return CoreUnavailableScaffold(message: _loadError!, onRetry: _bootstrap);
    }

    final snap = _snapshot;
    if (snap == null) {
      return Scaffold(
        body: Center(
          child: Semantics(
            label: 'Initializing CrossConnect core',
            child: const CircularProgressIndicator(),
          ),
        ),
      );
    }

    if (!snap.local.onboardingCompleted) {
      return OnboardingScreen(
        local: snap.local,
        permissions: snap.permissions,
        onComplete: (name) async {
          await widget.client.completeOnboarding(name);
          await _reloadSnapshot();
          final queued = _queuedPairUri;
          _queuedPairUri = null;
          if (queued != null && mounted) {
            WidgetsBinding.instance.addPostFrameCallback((_) {
              if (mounted) _openPair(initialUri: queued);
            });
          }
        },
      );
    }

    final pages = [
      DevicesScreen(
        snapshot: snap,
        onOpenPair: _openPair,
        onOpenDetail: _openDetail,
        onConnectManual: (addr) =>
            _connect(() => widget.client.connectPeerManual(addr)),
        onReconnect: (p) =>
            _connect(() => widget.client.reconnectPeer(p.peerIdHex)),
        onRevoke: _confirmAndRevoke,
        onRefresh: _reloadSnapshot,
        onOpenPermissionSettings: widget.client.openPermissionSettings,
      ),
      KvmScreen(
        client: widget.phase2Client,
        snapshot: snap,
        onOpenPermissionSettings: widget.client.openPermissionSettings,
      ),
      HubScreen(client: widget.phase3Client, snapshot: snap),
      FilesHubTab(
        client: widget.phase2Client,
        snapshot: snap,
        onOpenPermissionSettings: widget.client.openPermissionSettings,
      ),
      SettingsScreen(
        local: snap.local,
        permissions: snap.permissions,
        health: _health,
        onRename: (name) async {
          await widget.client.setDisplayName(name);
          await _reloadSnapshot();
        },
        onRegenerateIdentity: () async {
          await widget.client.regenerateIdentity();
          await _reloadSnapshot();
        },
        onOpenSettings: widget.client.openPermissionSettings,
        onRefreshPermissions: _reloadSnapshot,
      ),
    ];

    const destinations = [
      (Icons.devices_outlined, Icons.devices, 'Devices'),
      (Icons.keyboard_outlined, Icons.keyboard, 'KVM'),
      (Icons.headphones_outlined, Icons.headphones, 'Hub'),
      (Icons.folder_outlined, Icons.folder, 'Files'),
      (Icons.settings_outlined, Icons.settings, 'Settings'),
    ];

    return LayoutBuilder(
      builder: (context, constraints) {
        if (constraints.maxWidth >= 720) {
          return Scaffold(
            body: SafeArea(
              child: Row(
                children: [
                  NavigationRail(
                    selectedIndex: _index,
                    onDestinationSelected: (i) => setState(() => _index = i),
                    labelType: .all,
                    destinations: [
                      for (final (icon, sel, label) in destinations)
                        NavigationRailDestination(
                          icon: Icon(icon),
                          selectedIcon: Icon(sel),
                          label: Text(label),
                        ),
                    ],
                  ),
                  const VerticalDivider(width: 1),
                  Expanded(child: pages[_index]),
                ],
              ),
            ),
          );
        }
        return Scaffold(
          body: SafeArea(child: pages[_index]),
          bottomNavigationBar: NavigationBar(
            selectedIndex: _index,
            onDestinationSelected: (i) => setState(() => _index = i),
            destinations: [
              for (final (icon, sel, label) in destinations)
                NavigationDestination(
                  icon: Icon(icon),
                  selectedIcon: Icon(sel),
                  label: label,
                ),
            ],
          ),
        );
      },
    );
  }
}
