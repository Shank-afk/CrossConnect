import 'dart:async';

import 'package:crossconnect_app/src/state/models.dart';
import 'package:crossconnect_app/src/ui/connection_help_sheet.dart';
import 'package:crossconnect_app/src/ui/widgets/devices_components.dart';
import 'package:crossconnect_app/src/ui/widgets/pair_tabs.dart';
import 'package:crossconnect_app/src/ui/widgets/status_badge.dart';
import 'package:material_ui/material_ui.dart';

/// Builds the initiator PIN `IP:port` string only when the peer advertises an
/// active pairing window with an explicit `pairPort` (never prefills port `48900`).
String? nearbyPairingAddr(CcNearbyPeer near) {
  final pairPort = near.pairPort;
  if (!near.pairingOpen || pairPort == null || near.addrs.isEmpty) {
    return null;
  }
  return formatPairingEndpoint(near.addrs.first, pairPort);
}

/// Primary Phase 1 Devices screen: Nearby mDNS peers, Paired devices, AP-isolation
/// banner, manual IP:port connect, quick Unpair, and permission warnings.
class DevicesScreen extends StatefulWidget {
  const DevicesScreen({
    super.key,
    required this.snapshot,
    required this.onOpenPair,
    required this.onOpenDetail,
    required this.onConnectManual,
    required this.onReconnect,
    required this.onRevoke,
    required this.onRefresh,
    required this.onOpenPermissionSettings,
  });

  final CcRuntimeSnapshot snapshot;
  final void Function({String? initialAddr}) onOpenPair;
  final void Function(CcPeerSummary peer) onOpenDetail;
  final Future<void> Function(String addr) onConnectManual;
  final Future<void> Function(CcPeerSummary peer) onReconnect;
  final Future<void> Function(CcPeerSummary peer) onRevoke;
  final Future<void> Function() onRefresh;
  final Future<void> Function(String targetId) onOpenPermissionSettings;

  @override
  State<DevicesScreen> createState() => _DevicesScreenState();
}

class _DevicesScreenState extends State<DevicesScreen> {
  Timer? _apIsolationTimer;
  bool _showApIsolationHint = false;
  String? _failedReconnectPeerHex;
  ScaffoldFeatureController<SnackBar, SnackBarClosedReason>? _reconnectSnackBar;

  @override
  void initState() {
    super.initState();
    _apIsolationTimer = Timer(const Duration(seconds: 6), () {
      if (mounted && widget.snapshot.nearby.isEmpty) {
        setState(() => _showApIsolationHint = true);
      }
    });
  }

  @override
  void didUpdateWidget(covariant DevicesScreen oldWidget) {
    super.didUpdateWidget(oldWidget);
    final hex = _failedReconnectPeerHex;
    if (hex != null &&
        widget.snapshot.paired.any(
          (p) => p.peerIdHex == hex && p.state == .online,
        )) {
      _failedReconnectPeerHex = null;
      final bar = _reconnectSnackBar;
      _reconnectSnackBar = null;
      if (bar != null) {
        WidgetsBinding.instance.addPostFrameCallback((_) {
          if (mounted) {
            bar.close();
          }
        });
      }
    }
  }

  @override
  void dispose() {
    _apIsolationTimer?.cancel();
    super.dispose();
  }

  Future<void> _showAddByIpDialog() async {
    final addr = await showDialog<String>(
      context: context,
      builder: (_) => const AddByIpDialog(),
    );
    if (addr == null || addr.isEmpty) {
      return;
    }
    if (addr.startsWith('PAIR:')) {
      final raw = addr.substring(5).trim();
      widget.onOpenPair(initialAddr: raw.isEmpty ? null : raw);
      return;
    }
    try {
      await widget.onConnectManual(addr);
    } catch (err) {
      if (mounted) {
        ScaffoldMessenger.of(context)
            .showSnackBar(SnackBar(content: Text('Connect failed: $err')));
      }
    }
  }

  Future<void> _reconnect(CcPeerSummary peer) async {
    _failedReconnectPeerHex = null;
    try {
      await widget.onReconnect(peer);
    } catch (err) {
      if (mounted) {
        _failedReconnectPeerHex = peer.peerIdHex;
        final controller = ScaffoldMessenger.of(context).showSnackBar(
          SnackBar(
            content: Text('Reconnect failed: $err'),
            action: SnackBarAction(
              label: 'Add by IP',
              onPressed: _showAddByIpDialog,
            ),
          ),
        );
        _reconnectSnackBar = controller;
        unawaited(
          controller.closed.then((_) {
            if (identical(_reconnectSnackBar, controller)) {
              _reconnectSnackBar = null;
            }
          }),
        );
      }
    }
  }

  Future<void> _openPermissionSettings(String targetId) async {
    try {
      await widget.onOpenPermissionSettings(targetId);
    } catch (err) {
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(
          SnackBar(content: Text('Could not open Settings: $err')),
        );
      }
    }
  }

  void _openHelp() {
    showModalBottomSheet<void>(
      context: context,
      isScrollControlled: true,
      builder: (_) => ConnectionHelpSheet(onManualConnect: _showAddByIpDialog),
    );
  }

  @override
  Widget build(BuildContext context) {
    final textTheme = Theme.of(context).textTheme;
    final snap = widget.snapshot;
    final notifDenied = snap.permissions.items.any(
      (i) => i.id == 'notifications' && i.status == 'denied',
    );
    final localNetWarning = snap.permissions.items.any(
      (i) => i.id == 'local_network' && i.status == 'denied',
    );

    return RefreshIndicator(
      onRefresh: widget.onRefresh,
      child: SingleChildScrollView(
        physics: const AlwaysScrollableScrollPhysics(),
        padding: const EdgeInsets.all(20),
        child: Center(
          child: ConstrainedBox(
            constraints: const BoxConstraints(maxWidth: 780),
            child: Column(
              crossAxisAlignment: .stretch,
              children: [
                Wrap(
                  spacing: 12,
                  runSpacing: 10,
                  alignment: .spaceBetween,
                  crossAxisAlignment: .center,
                  children: [
                    Semantics(
                      header: true,
                      child: Column(
                        crossAxisAlignment: .start,
                        children: [
                          Text('Devices', style: textTheme.headlineSmall),
                          Text(
                            '${snap.local.displayName} · ID ${snap.local.peerIdShort} · UDP ${snap.local.quicPort}',
                            style: textTheme.bodySmall,
                          ),
                        ],
                      ),
                    ),
                    Wrap(
                      spacing: 8,
                      runSpacing: 8,
                      children: [
                        OutlinedButton.icon(
                          onPressed: _showAddByIpDialog,
                          icon: const Icon(Icons.add_link),
                          label: const Text('Add by IP'),
                        ),
                        FilledButton.icon(
                          onPressed: () => widget.onOpenPair(),
                          icon: const Icon(Icons.qr_code_2),
                          label: const Text('Pair Device'),
                        ),
                      ],
                    ),
                  ],
                ),
                if (notifDenied) ...[
                  const SizedBox(height: 12),
                  DevicesWarningBanner(
                    icon: Icons.notifications_off_outlined,
                    text: 'Background status hidden — Notifications are disabled on Android 13+.',
                    actionLabel: 'Open Settings',
                    onAction: () => _openPermissionSettings('notifications'),
                  ),
                ],
                if (localNetWarning) ...[
                  const SizedBox(height: 12),
                  DevicesWarningBanner(
                    icon: Icons.wifi_off,
                    text: 'macOS Local Network permission appears denied. Discovery may be blocked.',
                    actionLabel: 'Open Settings',
                    onAction: () => _openPermissionSettings('local_network'),
                  ),
                ],
                if (snap.discoveryWarning != null) ...[
                  const SizedBox(height: 12),
                  DevicesWarningBanner(
                    icon: Icons.warning_amber_rounded,
                    text: snap.discoveryWarning!,
                    actionLabel: 'Connection Help',
                    onAction: _openHelp,
                  ),
                ],
                const SizedBox(height: 20),
                Semantics(
                  header: true,
                  child: Text('Paired Devices', style: textTheme.titleMedium),
                ),
                const SizedBox(height: 8),
                if (snap.paired.isEmpty)
                  Card(
                    child: Padding(
                      padding: const EdgeInsets.all(20),
                      child: Column(
                        crossAxisAlignment: .start,
                        children: [
                          Text(
                            'No paired devices yet',
                            style: textTheme.titleMedium,
                          ),
                          const SizedBox(height: 6),
                          const Text(
                            'Pair your Mac and Android phone over local Wi-Fi using a QR code or 6-digit PIN.',
                          ),
                          const SizedBox(height: 12),
                          Wrap(
                            spacing: 8,
                            runSpacing: 8,
                            children: [
                              FilledButton(
                                onPressed: () => widget.onOpenPair(),
                                child: const Text('Pair Device'),
                              ),
                              TextButton(
                                onPressed: _openHelp,
                                child: const Text("Can't find your device?"),
                              ),
                            ],
                          ),
                        ],
                      ),
                    ),
                  )
                else
                  for (final peer in snap.paired)
                    Padding(
                      padding: const EdgeInsets.only(bottom: 10),
                      child: PairedPeerCard(
                        peer: peer,
                        onTap: () => widget.onOpenDetail(peer),
                        onReconnect: () => _reconnect(peer),
                        onRevoke: () => widget.onRevoke(peer),
                      ),
                    ),
                const SizedBox(height: 20),
                Wrap(
                  spacing: 12,
                  runSpacing: 6,
                  alignment: .spaceBetween,
                  crossAxisAlignment: .center,
                  children: [
                    Semantics(
                      header: true,
                      child: Text(
                        'Nearby / Unpaired',
                        style: textTheme.titleMedium,
                      ),
                    ),
                    TextButton(
                      onPressed: _openHelp,
                      child: const Text('Connection Help'),
                    ),
                  ],
                ),
                const SizedBox(height: 6),
                if (snap.nearby.isEmpty) ...[
                  Row(
                    children: [
                      const SizedBox(
                        width: 16,
                        height: 16,
                        child: CircularProgressIndicator(strokeWidth: 2),
                      ),
                      const SizedBox(width: 10),
                      Expanded(
                        child: Text(
                          'Looking on local network (_crossconnect._udp.local.)…',
                          style: textTheme.bodyMedium,
                        ),
                      ),
                    ],
                  ),
                  if (_showApIsolationHint) ...[
                    const SizedBox(height: 10),
                    DevicesWarningBanner(
                      icon: Icons.wifi_tethering_error,
                      text: 'No devices found on this Wi-Fi — hotel/campus networks sometimes block device-to-device traffic.',
                      actionLabel: 'Connection Help',
                      onAction: _openHelp,
                    ),
                  ],
                ] else
                  for (final near in snap.nearby)
                    Padding(
                      padding: const EdgeInsets.only(bottom: 8),
                      child: Card(
                        child: ListTile(
                          leading: Icon(osPresentation(near.osKind).$1),
                          title: Text(near.displayName),
                          subtitle: Text(_nearbySubtitle(near)),
                          trailing: TextButton(
                            onPressed: () => widget.onOpenPair(
                              initialAddr: nearbyPairingAddr(near),
                            ),
                            child: const Text('Pair'),
                          ),
                        ),
                      ),
                    ),
              ],
            ),
          ),
        ),
      ),
    );
  }

  String _nearbySubtitle(CcNearbyPeer near) {
    final pinAddr = nearbyPairingAddr(near);
    if (pinAddr != null) {
      return 'Hint ${near.peerIdHint} · Pairing open ($pinAddr)';
    }
    final baseAddr = near.addrs.isEmpty
        ? 'port ${near.quicPort}'
        : near.addrs.first;
    return 'Hint ${near.peerIdHint} · $baseAddr';
  }
}
