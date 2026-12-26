import 'package:crossconnect_app/src/rust/api.dart';
import 'package:crossconnect_app/src/state/models.dart';
import 'package:crossconnect_app/src/ui/widgets/status_badge.dart';
import 'package:material_ui/material_ui.dart';

/// Settings & OS Permissions Readiness Wizard (non-prompting probes + deep links).
class SettingsScreen extends StatefulWidget {
  const SettingsScreen({
    super.key,
    required this.local,
    required this.permissions,
    required this.health,
    required this.onRename,
    required this.onRegenerateIdentity,
    required this.onOpenSettings,
    required this.onRefreshPermissions,
  });

  final CcLocalDevice local;
  final CcPermissionSnapshot permissions;
  final HealthStatus? health;
  final Future<void> Function(String name) onRename;
  final Future<void> Function() onRegenerateIdentity;
  final Future<void> Function(String targetId) onOpenSettings;
  final Future<void> Function() onRefreshPermissions;

  @override
  State<SettingsScreen> createState() => _SettingsScreenState();
}

class _SettingsScreenState extends State<SettingsScreen> {
  late final TextEditingController _nameController;
  String? _message;
  bool _busy = false;

  @override
  void initState() {
    super.initState();
    _nameController = TextEditingController(text: widget.local.displayName);
  }

  @override
  void didUpdateWidget(covariant SettingsScreen oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (oldWidget.local.displayName != widget.local.displayName &&
        !_busy &&
        _nameController.text == oldWidget.local.displayName) {
      _nameController.text = widget.local.displayName;
    }
  }

  @override
  void dispose() {
    _nameController.dispose();
    super.dispose();
  }

  Future<void> _saveName() async {
    final trimmed = _nameController.text.trim();
    if (trimmed.isEmpty) {
      setState(() => _message = 'Device name cannot be empty.');
      return;
    }
    setState(() => _busy = true);
    try {
      await widget.onRename(trimmed);
      if (mounted) {
        setState(() => _message = 'Device name updated.');
      }
    } catch (err) {
      if (mounted) {
        setState(() => _message = 'Rename failed: $err');
      }
    } finally {
      if (mounted) {
        setState(() => _busy = false);
      }
    }
  }

  Future<void> _openPermSettings(String targetId) async {
    try {
      await widget.onOpenSettings(targetId);
    } catch (err) {
      if (mounted) {
        setState(() => _message = 'Could not open Settings: $err');
      }
    }
  }

  Future<void> _refreshPerms() async {
    try {
      await widget.onRefreshPermissions();
    } catch (err) {
      if (mounted) {
        setState(() => _message = 'Refresh failed: $err');
      }
    }
  }

  Future<void> _confirmRegenerate() async {
    final confirmed = await showDialog<bool>(
      context: context,
      builder: (ctx) => AlertDialog(
        title: const Text('Regenerate device identity?'),
        content: const Text(
          'This replaces your Keychain/Keystore Ed25519 identity seed and unpairs '
          'all currently paired devices. Restart the app afterward to apply the new key.',
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.of(ctx).pop(false),
            child: const Text('Cancel'),
          ),
          FilledButton(
            onPressed: () => Navigator.of(ctx).pop(true),
            child: const Text('Regenerate'),
          ),
        ],
      ),
    );
    if (confirmed != true) {
      return;
    }
    setState(() => _busy = true);
    try {
      await widget.onRegenerateIdentity();
      if (mounted) {
        setState(
          () => _message = 'Identity rotated and existing pins revoked. Restart CrossConnect to use the new key.',
        );
      }
    } catch (err) {
      if (mounted) {
        setState(() => _message = 'Identity rotation failed: $err');
      }
    } finally {
      if (mounted) {
        setState(() => _busy = false);
      }
    }
  }

  @override
  Widget build(BuildContext context) {
    final textTheme = Theme.of(context).textTheme;
    return SingleChildScrollView(
      padding: const EdgeInsets.all(20),
      child: Center(
        child: ConstrainedBox(
          constraints: const BoxConstraints(maxWidth: 720),
          child: Column(
            crossAxisAlignment: .stretch,
            children: [
              Semantics(
                header: true,
                child: Text(
                  'Settings & Permissions',
                  style: textTheme.headlineSmall,
                ),
              ),
              if (_message != null) ...[
                const SizedBox(height: 12),
                Semantics(
                  liveRegion: true,
                  child: Card(
                    child: Padding(
                      padding: const EdgeInsets.all(12),
                      child: Text(_message!),
                    ),
                  ),
                ),
              ],
              const SizedBox(height: 16),
              Card(
                child: Padding(
                  padding: const EdgeInsets.all(16),
                  child: Column(
                    crossAxisAlignment: .start,
                    children: [
                      Text('Device Identity', style: textTheme.titleMedium),
                      const SizedBox(height: 8),
                      Text(
                        'Short Peer ID: ${widget.local.peerIdShort} · UDP Port: ${widget.local.quicPort}',
                        style: textTheme.bodySmall,
                      ),
                      if (widget.local.usingEphemeralIdentity) ...[
                        const SizedBox(height: 8),
                        const StatusBadge(
                          icon: Icons.warning_amber_rounded,
                          label: 'Ephemeral key (native Keychain/Keystore not attached)',
                          tone: .warning,
                        ),
                      ],
                      const SizedBox(height: 12),
                      Wrap(
                        spacing: 12,
                        runSpacing: 12,
                        crossAxisAlignment: .center,
                        children: [
                          ConstrainedBox(
                            constraints: const BoxConstraints(maxWidth: 340),
                            child: TextField(
                              controller: _nameController,
                              enabled: !_busy,
                              decoration: const InputDecoration(
                                labelText: 'Display name',
                              ),
                              onSubmitted: (_) => _saveName(),
                            ),
                          ),
                          FilledButton(
                            onPressed: _busy ? null : _saveName,
                            child: const Text('Save Name'),
                          ),
                        ],
                      ),
                      const SizedBox(height: 12),
                      OutlinedButton.icon(
                        onPressed: _busy ? null : _confirmRegenerate,
                        icon: const Icon(Icons.refresh),
                        label: const Text('Regenerate Identity Key'),
                      ),
                    ],
                  ),
                ),
              ),
              const SizedBox(height: 16),
              Card(
                child: Padding(
                  padding: const EdgeInsets.all(16),
                  child: Column(
                    crossAxisAlignment: .start,
                    children: [
                      Wrap(
                        spacing: 12,
                        runSpacing: 8,
                        alignment: .spaceBetween,
                        crossAxisAlignment: .center,
                        children: [
                          Text(
                            'Permissions Readiness Wizard',
                            style: textTheme.titleMedium,
                          ),
                          TextButton.icon(
                            onPressed: _refreshPerms,
                            icon: const Icon(Icons.refresh),
                            label: const Text('Re-check'),
                          ),
                        ],
                      ),
                      Text(
                        'Channel: ${widget.permissions.distributionChannel}',
                        style: textTheme.bodySmall,
                      ),
                      const SizedBox(height: 12),
                      for (final item in widget.permissions.items)
                        Padding(
                          padding: const EdgeInsets.only(bottom: 12),
                          child: Column(
                            crossAxisAlignment: .start,
                            children: [
                              Wrap(
                                spacing: 10,
                                runSpacing: 6,
                                crossAxisAlignment: .center,
                                children: [
                                  Text(
                                    '${item.label} (Phase ${item.requiredPhase})',
                                    style: textTheme.titleSmall,
                                  ),
                                  StatusBadge.permission(item.status),
                                  TextButton(
                                    onPressed: () => _openPermSettings(item.id),
                                    child: const Text('Open Settings'),
                                  ),
                                ],
                              ),
                              Text(
                                item.explanation,
                                style: textTheme.bodySmall,
                              ),
                            ],
                          ),
                        ),
                      for (final note in widget.permissions.notes)
                        Padding(
                          padding: const EdgeInsets.only(top: 6),
                          child: Row(
                            crossAxisAlignment: .start,
                            children: [
                              const ExcludeSemantics(
                                child: Icon(Icons.info_outline, size: 16),
                              ),
                              const SizedBox(width: 8),
                              Expanded(
                                child: Text(note, style: textTheme.bodySmall),
                              ),
                            ],
                          ),
                        ),
                    ],
                  ),
                ),
              ),
              const SizedBox(height: 16),
              Card(
                child: Padding(
                  padding: const EdgeInsets.all(16),
                  child: Column(
                    crossAxisAlignment: .start,
                    children: [
                      Text('Safety & Privacy', style: textTheme.titleMedium),
                      const SizedBox(height: 8),
                      const Text(
                        'Local panic hotkey: Ctrl+Alt+Shift+Esc (always processed locally, never forwarded).',
                      ),
                      const SizedBox(height: 6),
                      const Text(
                        '100% local — zero cloud accounts, zero telemetry, zero WAN relays.',
                      ),
                      if (widget.health != null) ...[
                        const SizedBox(height: 10),
                        Text(
                          'Core v${widget.health!.coreVersion} · Protocol v${widget.health!.protocolVersion} · '
                          '${widget.health!.cryptoProvider} · SQLite ${widget.health!.sqliteVersion}',
                          style: textTheme.bodySmall,
                        ),
                      ],
                    ],
                  ),
                ),
              ),
            ],
          ),
        ),
      ),
    );
  }
}
