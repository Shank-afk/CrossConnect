import 'package:crossconnect_app/src/state/models.dart';
import 'package:crossconnect_app/src/ui/widgets/status_badge.dart';
import 'package:material_ui/material_ui.dart';

/// Shared-folder scope section shown inside [DeviceDetailScreen].
class SharedRootsSection extends StatelessWidget {
  const SharedRootsSection({
    super.key,
    required this.sharedRoots,
    required this.saving,
    required this.onAdd,
    required this.onRemove,
  });

  final List<CcSharedRoot> sharedRoots;
  final bool saving;
  final VoidCallback onAdd;
  final ValueChanged<CcSharedRoot> onRemove;

  @override
  Widget build(BuildContext context) {
    final textTheme = Theme.of(context).textTheme;
    return Column(
      crossAxisAlignment: .start,
      children: [
        Wrap(
          spacing: 8,
          runSpacing: 6,
          crossAxisAlignment: .center,
          children: [
            Text(
              'Shared folders (${sharedRoots.length})',
              style: textTheme.bodySmall,
            ),
            TextButton.icon(
              onPressed: saving ? null : onAdd,
              icon: const Icon(Icons.create_new_folder_outlined),
              label: const Text('Add folder scope'),
            ),
          ],
        ),
        for (final root in sharedRoots)
          ListTile(
            dense: true,
            leading: const Icon(Icons.folder_outlined),
            title: Text(root.label),
            subtitle: Text(
              root.modeOverride == null
                  ? root.absPath
                  : '${root.absPath} (${root.modeOverride == .readOnly ? "Read-Only" : "Read-Write"})',
            ),
            trailing: IconButton(
              tooltip: 'Remove folder ${root.label}',
              onPressed: saving ? null : () => onRemove(root),
              icon: const Icon(Icons.delete_outline),
            ),
          ),
      ],
    );
  }
}

/// Summary card showing peer identity, connection diagnostics, Ping, and role chips.
class DeviceIdentityCard extends StatelessWidget {
  const DeviceIdentityCard({
    super.key,
    required this.peer,
    required this.role,
    required this.saving,
    required this.onPing,
    required this.onSelectRole,
  });

  final CcPeerSummary peer;
  final CcPeerRole role;
  final bool saving;
  final VoidCallback onPing;
  final ValueChanged<CcPeerRole> onSelectRole;

  @override
  Widget build(BuildContext context) {
    final textTheme = Theme.of(context).textTheme;
    final (osIcon, osLabel) = osPresentation(peer.osKind);
    return Card(
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: .start,
          children: [
            Wrap(
              spacing: 10,
              runSpacing: 8,
              crossAxisAlignment: .center,
              children: [
                ExcludeSemantics(child: Icon(osIcon)),
                Text(
                  '${peer.displayName} ($osLabel)',
                  style: textTheme.titleLarge,
                ),
                StatusBadge.role(role),
                StatusBadge.connection(peer.state, rttMs: peer.rttMs),
              ],
            ),
            const SizedBox(height: 8),
            Text(
              'Peer ID: ${peer.peerIdShort} · '
              'Cert fingerprint: ${peer.certFingerprintShort}',
              style: textTheme.bodySmall,
            ),
            if (peer.transport != null)
              Text(
                'Transport: ${transportLabel(peer.transport!)}',
                style: textTheme.bodySmall,
              ),
            const SizedBox(height: 12),
            Wrap(
              spacing: 10,
              runSpacing: 8,
              children: [
                OutlinedButton.icon(
                  onPressed: peer.state == .online ? onPing : null,
                  icon: const Icon(Icons.network_ping),
                  label: const Text('Ping'),
                ),
                ChoiceChip(
                  label: const Text('Guest Device'),
                  selected: role == .guest,
                  onSelected: saving ? null : (_) => onSelectRole(.guest),
                ),
                ChoiceChip(
                  label: const Text('Own Device'),
                  selected: role == .own,
                  onSelected: saving ? null : (_) => onSelectRole(.own),
                ),
              ],
            ),
          ],
        ),
      ),
    );
  }
}

/// Permissions card hosting canonical toggles (`ADR-007`) and scoped shared folders.
class DevicePermissionsCard extends StatelessWidget {
  const DevicePermissionsCard({
    super.key,
    required this.role,
    required this.perms,
    required this.saving,
    required this.onChanged,
    required this.onAddSharedRoot,
    required this.onRemoveSharedRoot,
  });

  final CcPeerRole role;
  final CcPeerPermissions perms;
  final bool saving;
  final ValueChanged<CcPeerPermissions> onChanged;
  final VoidCallback onAddSharedRoot;
  final ValueChanged<CcSharedRoot> onRemoveSharedRoot;

  @override
  Widget build(BuildContext context) {
    final textTheme = Theme.of(context).textTheme;
    return Card(
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: .start,
          children: [
            Semantics(
              header: true,
              child: Text(
                'Permissions (enforced in Rust core)',
                style: textTheme.titleMedium,
              ),
            ),
            Text(
              'Changes save immediately. Future-phase toggles apply as soon as their phase ships.',
              style: textTheme.bodySmall,
            ),
            SwitchListTile(
              title: const Text('KVM (Keyboard & Mouse)'),
              subtitle: const Text('Applies when active (Phase 2)'),
              value: perms.allowKvm,
              onChanged: saving
                  ? null
                  : (v) => onChanged(perms.copyWith(allowKvm: v)),
            ),
            SwitchListTile(
              title: const Text('Mirror / Extend Display'),
              subtitle: const Text('Applies when active (Phase 4)'),
              value: perms.allowMirrorExtend,
              onChanged: saving
                  ? null
                  : (v) => onChanged(perms.copyWith(allowMirrorExtend: v)),
            ),
            const SizedBox(height: 8),
            Text('Storage access (Phase 2)', style: textTheme.titleSmall),
            const SizedBox(height: 6),
            SegmentedButton<CcStorageMode>(
              segments: const [
                ButtonSegment(value: .off, label: Text('Off')),
                ButtonSegment(value: .readOnly, label: Text('Read-Only')),
                ButtonSegment(value: .readWrite, label: Text('Read-Write')),
              ],
              selected: {perms.storageMode},
              onSelectionChanged: saving
                  ? null
                  : (sel) => onChanged(perms.copyWith(storageMode: sel.first)),
            ),
            const SizedBox(height: 8),
            SharedRootsSection(
              sharedRoots: perms.sharedRoots,
              saving: saving,
              onAdd: onAddSharedRoot,
              onRemove: onRemoveSharedRoot,
            ),
            SwitchListTile(
              title: const Text('Clipboard Sync'),
              subtitle: const Text(
                'Applies when active (Phase 2). Concealed items are never synced.',
              ),
              value: perms.allowClipboard,
              onChanged: saving
                  ? null
                  : (v) => onChanged(perms.copyWith(allowClipboard: v)),
            ),
            SwitchListTile(
              title: const Text('Audio / Gamepad (Peripheral Hub)'),
              subtitle: const Text('Applies when active (Phase 3)'),
              value: perms.allowAudioGamepad,
              onChanged: saving
                  ? null
                  : (v) => onChanged(perms.copyWith(allowAudioGamepad: v)),
            ),
            SwitchListTile(
              title: const Text('Sync History (21-day Mesh Log)'),
              subtitle: Text(
                role == .guest
                    ? 'Locked OFF for Guest devices (DB trigger enforced).'
                    : 'Applies when active (Phase 2).',
              ),
              value: role == .own && perms.allowSyncHistory,
              onChanged: saving || role == .guest
                  ? null
                  : (v) => onChanged(perms.copyWith(allowSyncHistory: v)),
            ),
            SwitchListTile(
              title: const Text('Remap Cmd ↔ Ctrl'),
              subtitle: const Text('Optional pair key remap (Phase 2)'),
              value: perms.remapCmdCtrl,
              onChanged: saving
                  ? null
                  : (v) => onChanged(perms.copyWith(remapCmdCtrl: v)),
            ),
          ],
        ),
      ),
    );
  }
}

/// Dialog prompting for a scoped shared folder root label, path, and override mode.
class AddSharedRootDialog extends StatefulWidget {
  const AddSharedRootDialog({super.key});

  @override
  State<AddSharedRootDialog> createState() => _AddSharedRootDialogState();
}

class _AddSharedRootDialogState extends State<AddSharedRootDialog> {
  final _labelCtrl = TextEditingController();
  final _pathCtrl = TextEditingController();
  CcStorageMode? _modeOverride;

  @override
  void dispose() {
    _labelCtrl.dispose();
    _pathCtrl.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    return AlertDialog(
      title: const Text('Add scoped shared folder'),
      content: SingleChildScrollView(
        child: Column(
          mainAxisSize: .min,
          crossAxisAlignment: .stretch,
          children: [
            TextField(
              controller: _labelCtrl,
              decoration: const InputDecoration(labelText: 'Folder label'),
            ),
            const SizedBox(height: 12),
            TextField(
              controller: _pathCtrl,
              decoration: const InputDecoration(
                labelText: 'Local folder path',
                hintText: '/Users/you/SharedDrop',
              ),
            ),
            const SizedBox(height: 12),
            Text(
              'Folder access override',
              style: Theme.of(context).textTheme.bodySmall,
            ),
            const SizedBox(height: 6),
            Wrap(
              spacing: 6,
              runSpacing: 6,
              children: [
                ChoiceChip(
                  label: const Text('Inherit'),
                  selected: _modeOverride == null,
                  onSelected: (_) => setState(() => _modeOverride = null),
                ),
                ChoiceChip(
                  label: const Text('Read-Only'),
                  selected: _modeOverride == .readOnly,
                  onSelected: (_) => setState(() => _modeOverride = .readOnly),
                ),
                ChoiceChip(
                  label: const Text('Read-Write'),
                  selected: _modeOverride == .readWrite,
                  onSelected: (_) => setState(() => _modeOverride = .readWrite),
                ),
              ],
            ),
          ],
        ),
      ),
      actions: [
        TextButton(
          onPressed: () => Navigator.of(context).pop(),
          child: const Text('Cancel'),
        ),
        FilledButton(
          onPressed: () {
            final label = _labelCtrl.text.trim();
            final folderPath = _pathCtrl.text.trim();
            if (label.isEmpty || folderPath.isEmpty) {
              return;
            }
            final rootId = 'root-${DateTime.now().millisecondsSinceEpoch}';
            Navigator.of(context).pop(
              CcSharedRoot(
                rootId: rootId,
                label: label,
                absPath: folderPath,
                modeOverride: _modeOverride,
              ),
            );
          },
          child: const Text('Add'),
        ),
      ],
    );
  }
}
