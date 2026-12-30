import 'package:crossconnect_app/src/rust/api_types_phase2.dart';
import 'package:crossconnect_app/src/state/models.dart';
import 'package:material_ui/material_ui.dart';

/// Action toolbar for [FilesScreen] (peer, root, upload, mkdir, conflict, delete, refresh).
class FilesToolbar extends StatelessWidget {
  const FilesToolbar({
    super.key,
    required this.paired,
    required this.selectedPeerHex,
    required this.roots,
    required this.selectedRootId,
    required this.conflictPolicy,
    required this.selectedCount,
    required this.onPeerChanged,
    required this.onRootChanged,
    required this.onUpload,
    required this.onNewFolder,
    required this.onConflictChanged,
    required this.onDeleteSelected,
    required this.onRefresh,
  });

  final List<CcPeerSummary> paired;
  final String? selectedPeerHex;
  final List<RemoteRootDto> roots;
  final String? selectedRootId;
  final String conflictPolicy;
  final int selectedCount;
  final ValueChanged<String?> onPeerChanged;
  final ValueChanged<String?> onRootChanged;
  final VoidCallback onUpload;
  final VoidCallback onNewFolder;
  final ValueChanged<String> onConflictChanged;
  final VoidCallback onDeleteSelected;
  final VoidCallback onRefresh;

  @override
  Widget build(BuildContext context) {
    return Wrap(
      spacing: 8,
      runSpacing: 8,
      crossAxisAlignment: .center,
      children: [
        DropdownButton<String>(
          value: paired.any((p) => p.peerIdHex == selectedPeerHex)
              ? selectedPeerHex
              : null,
          hint: const Text('Select device'),
          items: [
            for (final p in paired)
              DropdownMenuItem(
                value: p.peerIdHex,
                child: Text(
                  '${p.displayName} (${p.state == .online ? "Online" : "Offline"})',
                ),
              ),
          ],
          onChanged: onPeerChanged,
        ),
        if (roots.isNotEmpty)
          DropdownButton<String>(
            value: selectedRootId,
            items: [
              for (final r in roots)
                DropdownMenuItem(value: r.rootId, child: Text(r.label)),
            ],
            onChanged: onRootChanged,
          ),
        FilledButton.icon(
          onPressed: selectedRootId == null ? null : onUpload,
          icon: const Icon(Icons.upload_file),
          label: const Text('Upload File…'),
        ),
        OutlinedButton.icon(
          onPressed: selectedRootId == null ? null : onNewFolder,
          icon: const Icon(Icons.create_new_folder_outlined),
          label: const Text('New Folder'),
        ),
        DropdownButton<String>(
          value: conflictPolicy,
          items: const [
            DropdownMenuItem(value: 'auto_rename', child: Text('Auto-rename')),
            DropdownMenuItem(value: 'skip', child: Text('Skip')),
            DropdownMenuItem(value: 'overwrite', child: Text('Overwrite')),
          ],
          onChanged: (v) {
            if (v != null) onConflictChanged(v);
          },
        ),
        if (selectedCount > 0)
          TextButton.icon(
            onPressed: onDeleteSelected,
            icon: const Icon(Icons.delete_outline),
            label: Text('Delete ($selectedCount)'),
          ),
        IconButton(
          tooltip: 'Refresh directory',
          onPressed: onRefresh,
          icon: const Icon(Icons.refresh),
        ),
      ],
    );
  }
}
