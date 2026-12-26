import 'dart:async';

import 'package:crossconnect_app/src/rust/api.dart';
import 'package:crossconnect_app/src/state/crossconnect_client.dart';
import 'package:crossconnect_app/src/state/models.dart';
import 'package:crossconnect_app/src/ui/device_detail_screen.dart';
import 'package:crossconnect_app/src/ui/devices_screen.dart';
import 'package:crossconnect_app/src/ui/onboarding_screen.dart';
import 'package:crossconnect_app/src/ui/pair_sheet.dart';
import 'package:crossconnect_app/src/ui/settings_screen.dart';
import 'package:crossconnect_app/src/ui/widgets/planned_tabs_data.dart';
import 'package:material_ui/material_ui.dart';

/// Adaptive Phase 1 application shell (`NavigationRail` on desktop/tablet,
/// `NavigationBar` on Android phone) hosting active and clearly labeled planned tabs.
class CrossConnectShell extends StatefulWidget {
  const CrossConnectShell({
    super.key,
    required this.client,
    required this.defaultDataDir,
    required this.defaultDeviceName,
  });

  final CrossConnectClient client;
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
  StreamSubscription<CcRuntimeSnapshot>? _sub;

  @override
  void initState() {
    super.initState();
    _bootstrap();
  }

  @override
  void dispose() {
    _sub?.cancel();
    _snapshotNotifier.dispose();
    super.dispose();
  }

  void _setSnapshot(CcRuntimeSnapshot next) {
    _snapshot = next;
    _snapshotNotifier.value = next;
  }

  void _showErrorSnackBar(String message) {
    if (!mounted) {
      return;
    }
    ScaffoldMessenger.of(context)
        .showSnackBar(SnackBar(content: Text(message)));
  }

  Future<void> _bootstrap() async {
    setState(() => _loadError = null);
    try {
      final health = await widget.client.loadHealth();
      final snap = await widget.client.init(
        dataDir: widget.defaultDataDir,
        defaultName: widget.defaultDeviceName,
      );
      if (!mounted) {
        return;
      }
      setState(() {
        _health = health;
        _setSnapshot(snap);
      });
      await _sub?.cancel();
      _sub = widget.client.watchEvents().listen(
        (next) {
          if (mounted) {
            setState(() => _setSnapshot(next));
          }
        },
        onError: (Object err) {
          if (mounted) {
            setState(() => _loadError = '$err');
          }
        },
      );
    } catch (err) {
      if (mounted) {
        setState(() => _loadError = '$err');
      }
    }
  }

  Future<void> _reloadSnapshot() async {
    try {
      await widget.client.refreshDiscovery();
      final next = await widget.client.getSnapshot();
      if (mounted) {
        setState(() => _setSnapshot(next));
      }
    } catch (err) {
      _showErrorSnackBar('Could not refresh devices: $err');
    }
  }

  void _openPair({String? initialAddr}) {
    var didConfirm = false;
    showModalBottomSheet<void>(
      context: context,
      isScrollControlled: true,
      useSafeArea: true,
      builder: (_) => ValueListenableBuilder<CcRuntimeSnapshot?>(
        valueListenable: _snapshotNotifier,
        builder: (ctx, liveSnap, _) {
          final snap = liveSnap ?? _snapshot;
          if (snap == null) {
            return const SizedBox.shrink();
          }
          final cameraStatus = snap.permissions.items
              .firstWhere(
                (i) => i.id == 'camera',
                orElse: () => const CcPermissionItem(
                  id: 'camera',
                  label: 'Camera',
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

  Future<void> _confirmAndRevoke(CcPeerSummary peer) async {
    final confirmed = await showDialog<bool>(
      context: context,
      builder: (ctx) => AlertDialog(
        title: Text('Unpair ${peer.displayName}?'),
        content: const Text(
          'This immediately deletes the pinned certificate and closes active QUIC connections.',
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.of(ctx).pop(false),
            child: const Text('Cancel'),
          ),
          FilledButton(
            onPressed: () => Navigator.of(ctx).pop(true),
            child: const Text('Unpair'),
          ),
        ],
      ),
    );
    if (confirmed != true) {
      return;
    }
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
      return Scaffold(
        appBar: AppBar(title: const Text('CrossConnect')),
        body: Center(
          child: SingleChildScrollView(
            padding: const EdgeInsets.all(24),
            child: Column(
              mainAxisSize: .min,
              children: [
                const ExcludeSemantics(
                  child: Icon(Icons.error_outline, size: 40),
                ),
                const SizedBox(height: 12),
                Semantics(
                  liveRegion: true,
                  child: Text(
                    'Core unavailable: $_loadError',
                    textAlign: .center,
                  ),
                ),
                const SizedBox(height: 16),
                FilledButton(onPressed: _bootstrap, child: const Text('Retry')),
              ],
            ),
          ),
        ),
      );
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
        },
      );
    }

    final pages = [
      DevicesScreen(
        snapshot: snap,
        onOpenPair: _openPair,
        onOpenDetail: _openDetail,
        onConnectManual: (addr) async {
          await widget.client.connectPeerManual(addr);
          await _reloadSnapshot();
        },
        onRevoke: _confirmAndRevoke,
        onRefresh: _reloadSnapshot,
        onOpenPermissionSettings: widget.client.openPermissionSettings,
      ),
      kvmDisplayPlannedTab,
      peripheralHubPlannedTab,
      filesHistoryPlannedTab,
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
        final wide = constraints.maxWidth >= 720;
        if (wide) {
          return Scaffold(
            body: SafeArea(
              child: Row(
                children: [
                  NavigationRail(
                    selectedIndex: _index,
                    onDestinationSelected: (i) => setState(() => _index = i),
                    labelType: .all,
                    destinations: [
                      for (final (icon, selectedIcon, label) in destinations)
                        NavigationRailDestination(
                          icon: Icon(icon),
                          selectedIcon: Icon(selectedIcon),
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
              for (final (icon, selectedIcon, label) in destinations)
                NavigationDestination(
                  icon: Icon(icon),
                  selectedIcon: Icon(selectedIcon),
                  label: label,
                ),
            ],
          ),
        );
      },
    );
  }
}
