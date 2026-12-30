import 'package:crossconnect_app/src/rust/api_types_phase2.dart';
import 'package:crossconnect_app/src/state/phase2_client.dart';
import 'package:crossconnect_app/src/ui/widgets/status_badge.dart';
import 'package:material_ui/material_ui.dart';

/// 21-day Mesh Session transfer history (metadata only, parameterized SQLite search).
class HistoryScreen extends StatefulWidget {
  const HistoryScreen({super.key, required this.client});

  final Phase2Client client;

  @override
  State<HistoryScreen> createState() => _HistoryScreenState();
}

class _HistoryScreenState extends State<HistoryScreen> {
  final _searchCtrl = TextEditingController();
  String _direction = '';
  List<TransferHistoryItemDto> _items = const [];
  bool _loading = false;
  String? _error;

  @override
  void initState() {
    super.initState();
    _load();
  }

  @override
  void dispose() {
    _searchCtrl.dispose();
    super.dispose();
  }

  Future<void> _load() async {
    setState(() {
      _loading = true;
      _error = null;
    });
    try {
      final rows = await widget.client.searchTransferHistory(
        query: _searchCtrl.text.trim().isEmpty ? null : _searchCtrl.text.trim(),
        direction: _direction.isEmpty ? null : _direction,
        limit: 200,
      );
      if (mounted) {
        setState(() {
          _items = rows;
          _loading = false;
        });
      }
    } catch (err) {
      if (mounted) {
        setState(() {
          _loading = false;
          _error = '$err';
        });
      }
    }
  }

  Future<void> _confirmClear() async {
    final choice = await showDialog<bool>(
      context: context,
      builder: (ctx) => AlertDialog(
        title: const Text('Clear transfer history?'),
        content: const Text(
          'Choose whether to remove metadata only on this device or across all '
          'trusted Own devices. Files on disk are not deleted.',
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.of(ctx).pop(),
            child: const Text('Cancel'),
          ),
          OutlinedButton(
            onPressed: () => Navigator.of(ctx).pop(false),
            child: const Text('This device only'),
          ),
          FilledButton(
            onPressed: () => Navigator.of(ctx).pop(true),
            child: const Text('All own devices'),
          ),
        ],
      ),
    );
    if (choice == null) return;
    try {
      await widget.client.clearHistory(allOwnDevices: choice);
      await _load();
    } catch (err) {
      if (mounted) {
        ScaffoldMessenger.of(
          context,
        ).showSnackBar(SnackBar(content: Text('Clear history failed: $err')));
      }
    }
  }

  @override
  Widget build(BuildContext context) {
    return Padding(
      padding: const EdgeInsets.all(16),
      child: Column(
        crossAxisAlignment: .stretch,
        children: [
          Wrap(
            spacing: 8,
            runSpacing: 8,
            crossAxisAlignment: .center,
            children: [
              SizedBox(
                width: 240,
                child: TextField(
                  controller: _searchCtrl,
                  decoration: const InputDecoration(
                    labelText: 'Search filename',
                    prefixIcon: Icon(Icons.search),
                  ),
                  onSubmitted: (_) => _load(),
                ),
              ),
              DropdownButton<String>(
                value: _direction,
                items: const [
                  DropdownMenuItem(value: '', child: Text('All directions')),
                  DropdownMenuItem(value: 'upload', child: Text('Upload')),
                  DropdownMenuItem(value: 'download', child: Text('Download')),
                  DropdownMenuItem(
                    value: 'device_to_device',
                    child: Text('Device to Device'),
                  ),
                ],
                onChanged: (v) {
                  if (v != null) {
                    setState(() => _direction = v);
                    _load();
                  }
                },
              ),
              IconButton(
                tooltip: 'Refresh history',
                onPressed: _load,
                icon: const Icon(Icons.refresh),
              ),
              OutlinedButton.icon(
                onPressed: _confirmClear,
                icon: const Icon(Icons.delete_sweep_outlined),
                label: const Text('Clear…'),
              ),
            ],
          ),
          const SizedBox(height: 8),
          const Text(
            'Metadata only · Automatically expires after 21 days · Syncs across Own devices only.',
          ),
          const SizedBox(height: 8),
          Expanded(
            child: _loading
                ? const Center(child: CircularProgressIndicator())
                : _error != null
                ? Center(
                    child: StatusBadge(
                      icon: Icons.error_outline,
                      label: _error!,
                      tone: .error,
                    ),
                  )
                : _items.isEmpty
                ? const Center(child: Text('No transfers recorded yet.'))
                : ListView.builder(
                    itemCount: _items.length,
                    itemBuilder: (_, i) {
                      final ev = _items[i];
                      return ListTile(
                        leading: Icon(
                          ev.direction == 'download'
                              ? Icons.download
                              : Icons.upload,
                        ),
                        title: Text(ev.fileName, overflow: .ellipsis),
                        subtitle: Text(
                          '${ev.direction} · ${ev.status} · '
                          '${ev.sourcePeerShort} → ${ev.destPeerShort} · '
                          '${ev.sizeBytes} bytes',
                        ),
                        trailing: IconButton(
                          tooltip: 'Delete ${ev.fileName} from history',
                          onPressed: () async {
                            try {
                              await widget.client.deleteHistoryEvent(
                                ev.eventId,
                              );
                              await _load();
                            } catch (err) {
                              if (context.mounted) {
                                ScaffoldMessenger.of(context).showSnackBar(
                                  SnackBar(
                                    content: Text('Delete failed: $err'),
                                  ),
                                );
                              }
                            }
                          },
                          icon: const Icon(Icons.delete_outline),
                        ),
                      );
                    },
                  ),
          ),
        ],
      ),
    );
  }
}
