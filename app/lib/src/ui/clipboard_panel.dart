import 'package:crossconnect_app/src/rust/api_types_phase2.dart';
import 'package:crossconnect_app/src/state/models.dart';
import 'package:crossconnect_app/src/state/phase2_client.dart';
import 'package:crossconnect_app/src/ui/widgets/status_badge.dart';
import 'package:material_ui/material_ui.dart';

/// Metadata-only Seamless Clipboard control panel (never displays or stores raw payload).
class ClipboardPanel extends StatefulWidget {
  const ClipboardPanel({
    super.key,
    required this.client,
    required this.snapshot,
    required this.onOpenPermissionSettings,
  });

  final Phase2Client client;
  final CcRuntimeSnapshot snapshot;
  final Future<void> Function(String targetId) onOpenPermissionSettings;

  @override
  State<ClipboardPanel> createState() => _ClipboardPanelState();
}

class _ClipboardPanelState extends State<ClipboardPanel> {
  ClipboardStatusDto? _status;
  String? _error;

  @override
  void initState() {
    super.initState();
    _load();
  }

  Future<void> _load() async {
    try {
      final st = await widget.client.getClipboardStatus();
      if (mounted) setState(() => _status = st);
    } catch (err) {
      if (mounted) setState(() => _error = '$err');
    }
  }

  @override
  Widget build(BuildContext context) {
    final st = _status;
    final mediaPerm = widget.snapshot.permissions.items
        .where((i) => i.id == 'media_images')
        .firstOrNull;
    return SingleChildScrollView(
      padding: const EdgeInsets.all(20),
      child: Center(
        child: ConstrainedBox(
          constraints: const BoxConstraints(maxWidth: 680),
          child: Column(
            crossAxisAlignment: .stretch,
            children: [
              if (_error != null)
                StatusBadge(
                  icon: Icons.error_outline,
                  label: _error!,
                  tone: .error,
                ),
              if (st != null) ...[
                Card(
                  child: Padding(
                    padding: const EdgeInsets.all(16),
                    child: Column(
                      crossAxisAlignment: .start,
                      children: [
                        SwitchListTile(
                          contentPadding: EdgeInsets.zero,
                          title: const Text('Clipboard Sync'),
                          subtitle: Text(
                            st.paused
                                ? 'Paused locally'
                                : 'Syncing text & images with allowed peers',
                          ),
                          value: !st.paused,
                          onChanged: (enabled) async {
                            try {
                              await widget.client.setClipboardPaused(!enabled);
                              await _load();
                            } catch (err) {
                              if (mounted) setState(() => _error = '$err');
                            }
                          },
                        ),
                        const SizedBox(height: 8),
                        Wrap(
                          spacing: 8,
                          runSpacing: 8,
                          children: [
                            FilledButton.icon(
                              onPressed: () async {
                                try {
                                  final sent = await widget.client
                                      .sendClipboardNow();
                                  await _load();
                                  if (context.mounted) {
                                    ScaffoldMessenger.of(context).showSnackBar(
                                      SnackBar(
                                        content: Text(
                                          sent ? 'Clipboard sent' : 'No shareable clipboard item found (empty or concealed)',
                                        ),
                                      ),
                                    );
                                  }
                                } catch (err) {
                                  if (mounted) setState(() => _error = '$err');
                                }
                              },
                              icon: const Icon(Icons.send),
                              label: const Text('Send Clipboard Now'),
                            ),
                            OutlinedButton.icon(
                              onPressed: _load,
                              icon: const Icon(Icons.refresh),
                              label: const Text('Refresh Status'),
                            ),
                          ],
                        ),
                      ],
                    ),
                  ),
                ),
                const SizedBox(height: 12),
                Card(
                  child: ListTile(
                    leading: const Icon(Icons.shield_outlined),
                    title: const Text('Privacy & Activity (metadata only)'),
                    subtitle: Text(
                      'Last: ${st.lastDirection ?? "none"} · '
                      '${st.lastMime ?? "—"} · ${st.lastSizeBytes} bytes'
                      '${st.lastIsScreenshot ? " (screenshot)" : ""}\n'
                      'Concealed / password-manager items skipped: '
                      '${st.skippedConcealedCount}',
                    ),
                  ),
                ),
                if (!st.bgTextSupported) ...[
                  const SizedBox(height: 12),
                  const Card(
                    child: ListTile(
                      leading: Icon(Icons.info_outline),
                      title: Text('Android 10+ background text limit'),
                      subtitle: Text(
                        'In App-only mode, text/image copy syncs when CrossConnect '
                        'is focused or via the Quick Settings "Send Clipboard" tile. '
                        'Automatic background text reads land in Phase 5 Shizuku Pro Mode.',
                      ),
                    ),
                  ),
                ],
              ],
              if (mediaPerm != null && mediaPerm.status != 'granted') ...[
                const SizedBox(height: 12),
                Card(
                  child: ListTile(
                    leading: const Icon(Icons.photo_library_outlined),
                    title: Text(
                      mediaPerm.status == 'partial'
                          ? 'Screenshot access is Partial'
                          : 'Screenshot sync needs Photos access',
                    ),
                    subtitle: Text(mediaPerm.explanation),
                    trailing: TextButton(
                      onPressed: () =>
                          widget.onOpenPermissionSettings('media_images'),
                      child: const Text('Allow All'),
                    ),
                  ),
                ),
              ],
            ],
          ),
        ),
      ),
    );
  }
}
