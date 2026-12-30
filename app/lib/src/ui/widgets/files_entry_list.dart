import 'dart:typed_data';

import 'package:crossconnect_app/src/rust/api_types_phase2.dart';
import 'package:crossconnect_app/src/state/phase2_client.dart';
import 'package:crossconnect_app/src/ui/widgets/status_badge.dart';
import 'package:material_ui/material_ui.dart';

const int _maxInlineThumbBytes = 256 * 1024;
const int _maxThumbCacheEntries = 48;

/// Paginated remote directory listing widget with file-type icons & lazy image thumbnails.
class FilesEntryList extends StatelessWidget {
  const FilesEntryList({
    super.key,
    required this.client,
    required this.peerIdHex,
    required this.loading,
    required this.loadingMore,
    required this.error,
    required this.entries,
    required this.selectedPaths,
    required this.hasMore,
    required this.onToggleSelection,
    required this.onOpenDir,
    required this.onPreview,
    required this.onDownload,
    required this.onLoadMore,
  });

  final Phase2Client client;
  final String? peerIdHex;
  final bool loading;
  final bool loadingMore;
  final String? error;
  final List<FileEntryDto> entries;
  final Set<String> selectedPaths;
  final bool hasMore;
  final void Function(String relPath, bool selected) onToggleSelection;
  final ValueChanged<String> onOpenDir;
  final ValueChanged<FileEntryDto> onPreview;
  final ValueChanged<FileEntryDto> onDownload;
  final VoidCallback onLoadMore;

  @override
  Widget build(BuildContext context) {
    if (loading) {
      return const Center(child: CircularProgressIndicator());
    }
    if (error != null) {
      return Center(
        child: StatusBadge(
          icon: Icons.error_outline,
          label: error!,
          tone: .error,
        ),
      );
    }
    if (entries.isEmpty) {
      return const Center(
        child: Text(
          'No files visible. Select an online device with Storage enabled.',
        ),
      );
    }
    return ListView.builder(
      itemCount: entries.length + (hasMore ? 1 : 0),
      itemBuilder: (_, i) {
        if (i >= entries.length) {
          return Center(
            child: TextButton(
              onPressed: loadingMore ? null : onLoadMore,
              child: Text(loadingMore ? 'Loading…' : 'Load more'),
            ),
          );
        }
        final e = entries[i];
        return ListTile(
          leading: Row(
            mainAxisSize: .min,
            children: [
              Checkbox(
                value: selectedPaths.contains(e.relativePath),
                onChanged: (v) => onToggleSelection(e.relativePath, v == true),
              ),
              const SizedBox(width: 4),
              _EntryThumb(client: client, peerIdHex: peerIdHex, entry: e),
            ],
          ),
          title: Text(e.name, overflow: .ellipsis),
          subtitle: Text(
            e.isDir ? 'Folder' : '${e.sizeBytes} bytes · ${e.mimeType}',
          ),
          trailing: e.isDir
              ? const Icon(Icons.chevron_right)
              : IconButton(
                  tooltip: 'Download ${e.name}',
                  onPressed: () => onDownload(e),
                  icon: const Icon(Icons.download),
                ),
          onTap: () => e.isDir ? onOpenDir(e.relativePath) : onPreview(e),
        );
      },
    );
  }
}

class _EntryThumb extends StatefulWidget {
  const _EntryThumb({
    required this.client,
    required this.peerIdHex,
    required this.entry,
  });

  final Phase2Client client;
  final String? peerIdHex;
  final FileEntryDto entry;

  @override
  State<_EntryThumb> createState() => _EntryThumbState();
}

class _EntryThumbState extends State<_EntryThumb> {
  static final Map<String, Uint8List> _cache = {};
  Uint8List? _bytes;

  String? get _cacheKey {
    final peer = widget.peerIdHex;
    if (peer == null) return null;
    final e = widget.entry;
    return '$peer:${e.rootId}:${e.relativePath}:${e.modifiedAtMs}';
  }

  bool get _canFetchThumb {
    final e = widget.entry;
    return widget.peerIdHex != null &&
        !e.isDir &&
        e.mimeType.startsWith('image/') &&
        e.sizeBytes > BigInt.zero &&
        e.sizeBytes <= BigInt.from(_maxInlineThumbBytes);
  }

  @override
  void initState() {
    super.initState();
    _maybeLoad();
  }

  @override
  void didUpdateWidget(covariant _EntryThumb oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (oldWidget.entry.relativePath != widget.entry.relativePath ||
        oldWidget.peerIdHex != widget.peerIdHex) {
      _bytes = null;
      _maybeLoad();
    }
  }

  Future<void> _maybeLoad() async {
    if (!_canFetchThumb) return;
    final key = _cacheKey;
    final peer = widget.peerIdHex;
    if (key == null || peer == null) return;
    final cached = _cache[key];
    if (cached != null) {
      _bytes = cached;
      return;
    }
    try {
      final range = await widget.client.readRemotePreview(
        peerIdHex: peer,
        rootId: widget.entry.rootId,
        relPath: widget.entry.relativePath,
        offset: BigInt.zero,
        length: _maxInlineThumbBytes,
      );
      if (!range.eof || range.data.isEmpty) return;
      final img = Uint8List.fromList(range.data);
      if (_cache.length >= _maxThumbCacheEntries) {
        _cache.remove(_cache.keys.first);
      }
      _cache[key] = img;
      if (mounted && _cacheKey == key) {
        setState(() => _bytes = img);
      }
    } catch (_) {
      // Leave clean file-type icon on error.
    }
  }

  IconData _fallbackIcon() {
    final e = widget.entry;
    if (e.isDir) return Icons.folder_outlined;
    final m = e.mimeType;
    if (m.startsWith('image/')) return Icons.image_outlined;
    if (m.startsWith('video/')) return Icons.videocam_outlined;
    if (m.startsWith('audio/')) return Icons.audiotrack_outlined;
    if (m == 'application/pdf') return Icons.picture_as_pdf_outlined;
    if (m.contains('android.package-archive')) return Icons.android_outlined;
    if (m.contains('zip') || m.contains('tar') || m.contains('gzip')) {
      return Icons.archive_outlined;
    }
    if (m.startsWith('text/') || m == 'application/json') {
      return Icons.description_outlined;
    }
    return Icons.insert_drive_file_outlined;
  }

  @override
  Widget build(BuildContext context) {
    final bytes = _bytes;
    return ClipRRect(
      borderRadius: BorderRadius.circular(6),
      child: SizedBox(
        width: 40,
        height: 40,
        child: bytes != null
            ? Image.memory(
                bytes,
                fit: .cover,
                gaplessPlayback: true,
                errorBuilder: (_, _, _) => Icon(_fallbackIcon()),
              )
            : DecoratedBox(
                decoration: BoxDecoration(
                  color: Theme.of(context).colorScheme.surfaceContainerHighest,
                ),
                child: Icon(_fallbackIcon(), size: 22),
              ),
      ),
    );
  }
}
