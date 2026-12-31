import 'package:crossconnect_app/src/rust/api_types_phase3.dart';
import 'package:crossconnect_app/src/ui/widgets/status_badge.dart';
import 'package:material_ui/material_ui.dart';

/// Low-latency gamepad bridge card showing OJD companion status, Xbox/DS4/DualSense
/// profile selector, zero-driver KB/M fallback presets, and connected controllers.
class GamepadHubCard extends StatelessWidget {
  const GamepadHubCard({
    super.key,
    required this.status,
    required this.onSelectProfile,
    required this.onSelectKbmPreset,
    required this.onTestRumble,
    this.isAndroidSender = false,
    this.isMacHost = false,
    this.onSaveOjdToken,
    this.onClearOjdToken,
    this.onOjdTokenUpdated,
  });

  final GamepadHubStatusDto status;
  final ValueChanged<String> onSelectProfile;
  final ValueChanged<String> onSelectKbmPreset;
  final void Function(String peerIdHex, int padId) onTestRumble;
  final bool isAndroidSender;
  final bool isMacHost;
  final Future<int?> Function(String name, String token)? onSaveOjdToken;
  final Future<void> Function()? onClearOjdToken;
  final VoidCallback? onOjdTokenUpdated;

  Future<void> _showOjdTokenDialog(BuildContext context) async {
    final saveFn = onSaveOjdToken;
    if (saveFn == null) return;
    final nameCtrl = TextEditingController(text: 'CrossConnect');
    final tokenCtrl = TextEditingController();
    try {
      final result = await showDialog<(String, String)>(
        context: context,
        builder: (ctx) => AlertDialog(
          title: const Text('Connect OpenJoystickDriver Token'),
          content: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: .stretch,
            children: [
              const Text(
                'Run in Terminal:\n'
                'ojd access grant --token CrossConnect --scope control\n\n'
                'Paste the printed token below. It is saved only in macOS Keychain.',
              ),
              const SizedBox(height: 12),
              TextField(
                controller: nameCtrl,
                decoration: const InputDecoration(
                  labelText: 'Token name',
                  border: OutlineInputBorder(),
                ),
              ),
              const SizedBox(height: 10),
              TextField(
                controller: tokenCtrl,
                obscureText: true,
                enableSuggestions: false,
                autocorrect: false,
                decoration: const InputDecoration(
                  labelText: 'Secret token',
                  border: OutlineInputBorder(),
                ),
              ),
            ],
          ),
          actions: [
            TextButton(
              onPressed: () => Navigator.of(ctx).pop(),
              child: const Text('Cancel'),
            ),
            FilledButton(
              onPressed: () =>
                  Navigator.of(ctx)
                      .pop((nameCtrl.text.trim(), tokenCtrl.text.trim())),
              child: const Text('Connect'),
            ),
          ],
        ),
      );
      if (result == null || result.$1.isEmpty || result.$2.isEmpty) return;
      final rc = await saveFn(result.$1, result.$2);
      onOjdTokenUpdated?.call();
      if (!context.mounted) return;
      final msg = switch (rc) {
        0 => 'Connected to OpenJoystickDriver native virtual controller.',
        1 => 'Token saved, but OJD Local endpoint is off or unreachable.',
        2 => 'Token saved, but OJD rejected authentication (check token & Control scope).',
        _ => 'OJD token is only supported on macOS.',
      };
      ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text(msg)));
    } catch (err) {
      if (context.mounted) {
        ScaffoldMessenger.of(context).showSnackBar(
          SnackBar(content: Text('Failed to save OJD token: $err')),
        );
      }
    } finally {
      tokenCtrl.clear();
      nameCtrl.dispose();
      tokenCtrl.dispose();
    }
  }

  @override
  Widget build(BuildContext context) {
    final textTheme = Theme.of(context).textTheme;
    final isNative = status.backendMode == 'native_ojd';
    final badgeLabel = isAndroidSender
        ? 'Sender mode'
        : switch (status.ojdStatus) {
            'ready' => 'Native via OJD',
            'permission_required' => 'OJD Access Needed · KB/M Active',
            _ => 'KB/M Fallback Active',
          };

    return Card(
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: .stretch,
          children: [
            Wrap(
              alignment: .spaceBetween,
              crossAxisAlignment: .center,
              spacing: 8,
              runSpacing: 8,
              children: [
                Semantics(
                  header: true,
                  child: Text('Gamepad Bridge', style: textTheme.titleMedium),
                ),
                StatusBadge(
                  icon: (isNative || isAndroidSender)
                      ? Icons.sports_esports
                      : Icons.keyboard,
                  label: badgeLabel,
                  tone: (isNative || isAndroidSender) ? .success : .info,
                ),
              ],
            ),
            const SizedBox(height: 6),
            Text(
              isAndroidSender
                  ? 'Sender mode: pair a Bluetooth controller to this device and keep '
                        'CrossConnect focused to forward 18-byte UDP gamepad packets to your Mac.'
                  : 'Connect a Bluetooth controller to Android and play with ultra-low-latency '
                        '18-byte UDP packets. Unrooted Android forwards input while CrossConnect is focused.',
              style: textTheme.bodySmall,
            ),
            if (!isAndroidSender && !isNative) ...[
              const SizedBox(height: 12),
              Container(
                padding: const EdgeInsets.all(12),
                decoration: BoxDecoration(
                  color: Theme.of(context).colorScheme.surfaceContainerHighest,
                  borderRadius: BorderRadius.circular(12),
                ),
                child: Column(
                  crossAxisAlignment: .start,
                  children: [
                    Text(
                      'Optional native Xbox / DualShock 4 / DualSense mode',
                      style: textTheme.labelLarge,
                    ),
                    const SizedBox(height: 4),
                    Text(
                      'Run in Terminal with OJD CLI installed:\n'
                      'ojd access enable\n'
                      'ojd access grant --token CrossConnect --scope control\n'
                      'Then connect the token here so your controller appears natively '
                      'as Xbox / DualShock 4 / DualSense (stored in macOS Keychain).',
                      style: textTheme.bodySmall,
                    ),
                    if (isMacHost && onSaveOjdToken != null) ...[
                      const SizedBox(height: 10),
                      Semantics(
                        button: true,
                        label: 'Connect OpenJoystickDriver token',
                        child: FilledButton.tonalIcon(
                          onPressed: () => _showOjdTokenDialog(context),
                          icon: const Icon(Icons.key),
                          label: const Text('Connect OJD Token'),
                        ),
                      ),
                    ],
                  ],
                ),
              ),
            ],
            if (isMacHost && isNative && onClearOjdToken != null) ...[
              const SizedBox(height: 10),
              Align(
                alignment: Alignment.centerLeft,
                child: Semantics(
                  button: true,
                  label: 'Clear saved OpenJoystickDriver token',
                  child: TextButton.icon(
                    onPressed: () async {
                      await onClearOjdToken!();
                      onOjdTokenUpdated?.call();
                    },
                    icon: const Icon(Icons.link_off),
                    label: const Text('Clear OJD Token'),
                  ),
                ),
              ),
            ],
            if (!isAndroidSender) ...[
              const SizedBox(height: 14),
              Text(
                'Virtual controller profile (OJD)',
                style: textTheme.labelLarge,
              ),
              const SizedBox(height: 6),
              Wrap(
                spacing: 8,
                runSpacing: 8,
                children: [
                  for (final (id, label) in const [
                    ('xbox', 'Xbox'),
                    ('ds4', 'DualShock 4'),
                    ('dualsense', 'DualSense'),
                  ])
                    Semantics(
                      button: true,
                      selected: status.profile == id,
                      label: 'Virtual controller profile $label',
                      child: ChoiceChip(
                        label: Text(label),
                        selected: status.profile == id,
                        onSelected: (_) => onSelectProfile(id),
                      ),
                    ),
                ],
              ),
              const SizedBox(height: 14),
              Text(
                'Zero-driver KB/M fallback preset',
                style: textTheme.labelLarge,
              ),
              const SizedBox(height: 6),
              Wrap(
                spacing: 8,
                runSpacing: 8,
                children: [
                  for (final (id, label) in const [
                    ('wasd_mouse', 'WASD + Mouse'),
                    ('arrow_action', 'Arrow + Action'),
                  ])
                    Semantics(
                      button: true,
                      selected: status.kbmPreset == id,
                      label: 'Keyboard and mouse fallback preset $label',
                      child: ChoiceChip(
                        label: Text(label),
                        selected: status.kbmPreset == id,
                        onSelected: (_) => onSelectKbmPreset(id),
                      ),
                    ),
                ],
              ),
            ],
            const SizedBox(height: 14),
            Text('Connected controllers', style: textTheme.labelLarge),
            const SizedBox(height: 6),
            if (status.activePads.isEmpty)
              const Text(
                'No remote controllers detected yet. Keep CrossConnect open on Android '
                'and press any button on your paired controller.',
              )
            else
              for (final pad in status.activePads)
                ListTile(
                  contentPadding: EdgeInsets.zero,
                  leading: const ExcludeSemantics(
                    child: Icon(Icons.sports_esports_outlined),
                  ),
                  title: Text(pad.name, softWrap: true),
                  subtitle: Text(
                    pad.hasRumble ? 'Rumble supported' : 'No rumble motor',
                  ),
                  trailing: pad.hasRumble
                      ? Semantics(
                          button: true,
                          label: 'Test rumble for ${pad.name}',
                          child: TextButton(
                            onPressed: () =>
                                onTestRumble(pad.peerIdHex, pad.padId),
                            child: const Text('Test Rumble'),
                          ),
                        )
                      : null,
                ),
          ],
        ),
      ),
    );
  }
}
