import 'package:crossconnect_app/src/state/models.dart';
import 'package:crossconnect_app/src/ui/widgets/device_detail_sections.dart';
import 'package:flutter/foundation.dart';
import 'package:material_ui/material_ui.dart';

/// Peer detail & canonical per-device permissions editor (`ADR-007`).
class DeviceDetailScreen extends StatefulWidget {
  const DeviceDetailScreen({
    super.key,
    required this.peer,
    required this.onUpdatePermissions,
    required this.onSetSharedRoots,
    required this.onPing,
    required this.onRevoke,
    this.snapshotListenable,
  });

  final CcPeerSummary peer;
  final ValueListenable<CcRuntimeSnapshot?>? snapshotListenable;
  final Future<void> Function(CcPeerRole role, CcPeerPermissions perms)
  onUpdatePermissions;
  final Future<void> Function(List<CcSharedRoot> roots) onSetSharedRoots;
  final Future<int> Function() onPing;
  final Future<void> Function() onRevoke;

  @override
  State<DeviceDetailScreen> createState() => _DeviceDetailScreenState();
}

class _DeviceDetailScreenState extends State<DeviceDetailScreen> {
  late CcPeerRole _role;
  late CcPeerPermissions _perms;
  bool _saving = false;
  String? _statusMsg;

  @override
  void initState() {
    super.initState();
    _role = widget.peer.role;
    _perms = widget.peer.permissions;
    widget.snapshotListenable?.addListener(_syncFromLiveSnapshot);
  }

  @override
  void dispose() {
    widget.snapshotListenable?.removeListener(_syncFromLiveSnapshot);
    super.dispose();
  }

  CcPeerSummary _currentPeer() {
    final snap = widget.snapshotListenable?.value;
    if (snap == null) {
      return widget.peer;
    }
    for (final p in snap.paired) {
      if (p.peerIdHex == widget.peer.peerIdHex) {
        return p;
      }
    }
    return widget.peer;
  }

  void _syncFromLiveSnapshot() {
    if (mounted) {
      setState(() {});
    }
  }

  Future<void> _apply(CcPeerRole nextRole, CcPeerPermissions nextPerms) async {
    final prevRole = _role;
    final prevPerms = _perms;
    final normalized = nextRole == .guest
        ? nextPerms.copyWith(allowSyncHistory: false)
        : nextPerms;
    setState(() {
      _saving = true;
      _role = nextRole;
      _perms = normalized;
      _statusMsg = null;
    });
    try {
      await widget.onUpdatePermissions(nextRole, normalized);
      if (mounted) {
        final peer = _currentPeer();
        setState(
          () => _statusMsg = peer.state == .online
              ? 'Permissions saved and enforced in Rust core.'
              : 'Peer offline — permission changes apply locally now and sync on reconnect.',
        );
      }
    } catch (err) {
      if (mounted) {
        setState(() {
          _role = prevRole;
          _perms = prevPerms;
          _statusMsg = 'Could not update permissions: $err';
        });
      }
    } finally {
      if (mounted) {
        setState(() => _saving = false);
      }
    }
  }

  Future<void> _ping() async {
    setState(() => _statusMsg = 'Measuring round-trip latency…');
    try {
      final rtt = await widget.onPing();
      if (mounted) {
        setState(() => _statusMsg = 'Ping reply received in $rtt ms.');
      }
    } catch (err) {
      if (mounted) {
        setState(() => _statusMsg = 'Ping failed: $err');
      }
    }
  }

  Future<void> _addSharedRootDialog() async {
    final added = await showDialog<CcSharedRoot>(
      context: context,
      builder: (_) => const AddSharedRootDialog(),
    );
    if (added == null) {
      return;
    }
    final prevPerms = _perms;
    final nextRoots = [..._perms.sharedRoots, added];
    setState(() {
      _saving = true;
      _perms = _perms.copyWith(sharedRoots: nextRoots);
      _statusMsg = null;
    });
    try {
      await widget.onSetSharedRoots(nextRoots);
      if (mounted) {
        setState(() => _statusMsg = 'Shared folder "${added.label}" saved.');
      }
    } catch (err) {
      if (mounted) {
        setState(() {
          _perms = prevPerms;
          _statusMsg = 'Failed to save folder: $err';
        });
      }
    } finally {
      if (mounted) {
        setState(() => _saving = false);
      }
    }
  }

  Future<void> _removeSharedRoot(CcSharedRoot root) async {
    final prevPerms = _perms;
    final next = _perms.sharedRoots
        .where((r) => r.rootId != root.rootId)
        .toList();
    setState(() {
      _saving = true;
      _perms = _perms.copyWith(sharedRoots: next);
      _statusMsg = null;
    });
    try {
      await widget.onSetSharedRoots(next);
      if (mounted) {
        setState(() => _statusMsg = 'Shared folder "${root.label}" removed.');
      }
    } catch (err) {
      if (mounted) {
        setState(() {
          _perms = prevPerms;
          _statusMsg = 'Failed to remove folder: $err';
        });
      }
    } finally {
      if (mounted) {
        setState(() => _saving = false);
      }
    }
  }

  Future<void> _confirmUnpair() async {
    final ok = await showDialog<bool>(
      context: context,
      builder: (ctx) => AlertDialog(
        title: Text('Unpair ${widget.peer.displayName}?'),
        content: const Text(
          'This immediately disconnects active sessions, deletes the pinned certificate, '
          'and blocks reconnection until paired again.',
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.of(ctx).pop(false),
            child: const Text('Cancel'),
          ),
          FilledButton(
            onPressed: () => Navigator.of(ctx).pop(true),
            child: const Text('Unpair / Revoke'),
          ),
        ],
      ),
    );
    if (ok != true) {
      return;
    }
    try {
      await widget.onRevoke();
      if (mounted) {
        Navigator.of(context).pop();
      }
    } catch (err) {
      if (mounted) {
        final msg = 'Could not unpair device: $err';
        setState(() => _statusMsg = msg);
        ScaffoldMessenger.of(context)
            .showSnackBar(SnackBar(content: Text(msg)));
      }
    }
  }

  void _selectRole(CcPeerRole nextRole) {
    final defaults = nextRole == .guest
        ? CcPeerPermissions.guestDefaults()
        : CcPeerPermissions.ownDefaults();
    // Preserve configured sharedRoots when switching Guest <-> Own defaults.
    _apply(nextRole, defaults.copyWith(sharedRoots: _perms.sharedRoots));
  }

  @override
  Widget build(BuildContext context) {
    final peer = _currentPeer();
    return Scaffold(
      appBar: AppBar(title: Text(peer.displayName)),
      body: SingleChildScrollView(
        padding: const EdgeInsets.all(20),
        child: Center(
          child: ConstrainedBox(
            constraints: const BoxConstraints(maxWidth: 680),
            child: Column(
              crossAxisAlignment: .stretch,
              children: [
                DeviceIdentityCard(
                  peer: peer,
                  role: _role,
                  saving: _saving,
                  onPing: _ping,
                  onSelectRole: _selectRole,
                ),
                if (_statusMsg != null) ...[
                  const SizedBox(height: 12),
                  Semantics(
                    liveRegion: true,
                    child: Card(
                      child: Padding(
                        padding: const EdgeInsets.all(12),
                        child: Text(_statusMsg!),
                      ),
                    ),
                  ),
                ],
                const SizedBox(height: 16),
                DevicePermissionsCard(
                  role: _role,
                  perms: _perms,
                  saving: _saving,
                  onChanged: (next) => _apply(_role, next),
                  onAddSharedRoot: _addSharedRootDialog,
                  onRemoveSharedRoot: _removeSharedRoot,
                ),
                const SizedBox(height: 20),
                OutlinedButton.icon(
                  onPressed: _confirmUnpair,
                  icon: const Icon(Icons.link_off),
                  label: const Text('Unpair / Revoke Device'),
                ),
              ],
            ),
          ),
        ),
      ),
    );
  }
}
