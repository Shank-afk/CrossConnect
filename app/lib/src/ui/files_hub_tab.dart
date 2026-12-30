import 'package:crossconnect_app/src/state/models.dart';
import 'package:crossconnect_app/src/state/phase2_client.dart';
import 'package:crossconnect_app/src/ui/clipboard_panel.dart';
import 'package:crossconnect_app/src/ui/files_screen.dart';
import 'package:crossconnect_app/src/ui/history_screen.dart';
import 'package:material_ui/material_ui.dart';

/// Combined Phase 2 workspace tab hosting Files, 21-day History, and Clipboard.
class FilesHubTab extends StatefulWidget {
  const FilesHubTab({
    super.key,
    required this.client,
    required this.snapshot,
    required this.onOpenPermissionSettings,
  });

  final Phase2Client client;
  final CcRuntimeSnapshot snapshot;
  final Future<void> Function(String targetId) onOpenPermissionSettings;

  @override
  State<FilesHubTab> createState() => _FilesHubTabState();
}

class _FilesHubTabState extends State<FilesHubTab> {
  int _section = 0;

  @override
  Widget build(BuildContext context) {
    return Column(
      crossAxisAlignment: .stretch,
      children: [
        Padding(
          padding: const EdgeInsets.fromLTRB(16, 12, 16, 0),
          child: SegmentedButton<int>(
            segments: const [
              ButtonSegment(
                value: 0,
                icon: Icon(Icons.folder_outlined),
                label: Text('Files'),
              ),
              ButtonSegment(
                value: 1,
                icon: Icon(Icons.history),
                label: Text('History (21d)'),
              ),
              ButtonSegment(
                value: 2,
                icon: Icon(Icons.content_paste),
                label: Text('Clipboard'),
              ),
            ],
            selected: {_section},
            onSelectionChanged: (sel) => setState(() => _section = sel.first),
          ),
        ),
        Expanded(
          child: switch (_section) {
            1 => HistoryScreen(client: widget.client),
            2 => ClipboardPanel(
              client: widget.client,
              snapshot: widget.snapshot,
              onOpenPermissionSettings: widget.onOpenPermissionSettings,
            ),
            _ => FilesScreen(
              client: widget.client,
              snapshot: widget.snapshot,
              onOpenPermissionSettings: widget.onOpenPermissionSettings,
            ),
          },
        ),
      ],
    );
  }
}
