import 'dart:convert';
import 'dart:typed_data';

import 'package:crossconnect_app/src/rust/api_types_phase2.dart';
import 'package:crossconnect_app/src/state/phase2_client.dart';
import 'package:material_ui/material_ui.dart';

/// Range-streamed remote file preview (`<= 256 KiB`, no full download needed).
class FilePreviewSheet extends StatefulWidget {
  const FilePreviewSheet({
    super.key,
    required this.client,
    required this.peerIdHex,
    required this.entry,
    required this.onDownload,
  });

  final Phase2Client client;
  final String peerIdHex;
  final FileEntryDto entry;
  final VoidCallback onDownload;

  @override
  State<FilePreviewSheet> createState() => _FilePreviewSheetState();
}

class _FilePreviewSheetState extends State<FilePreviewSheet> {
  FilePreviewRangeDto? _preview;
  String? _error;

  @override
  void initState() {
    super.initState();
    _load();
  }

  Future<void> _load() async {
    try {
      final range = await widget.client.readRemotePreview(
        peerIdHex: widget.peerIdHex,
        rootId: widget.entry.rootId,
        relPath: widget.entry.relativePath,
        offset: BigInt.zero,
        length: 256 * 1024,
      );
      if (mounted) setState(() => _preview = range);
    } catch (err) {
      if (mounted) setState(() => _error = '$err');
    }
  }

  @override
  Widget build(BuildContext context) {
    final mime = widget.entry.mimeType;
    final p = _preview;
    return Padding(
      padding: const EdgeInsets.all(20),
      child: Column(
        mainAxisSize: .min,
        crossAxisAlignment: .stretch,
        children: [
          Row(
            children: [
              Expanded(
                child: Semantics(
                  header: true,
                  child: Text(
                    widget.entry.name,
                    style: Theme.of(context).textTheme.titleMedium,
                    overflow: .ellipsis,
                  ),
                ),
              ),
              FilledButton.icon(
                onPressed: () {
                  Navigator.of(context).pop();
                  widget.onDownload();
                },
                icon: const Icon(Icons.download),
                label: const Text('Download'),
              ),
            ],
          ),
          const SizedBox(height: 12),
          if (_error != null)
            Text('Preview unavailable: $_error')
          else if (p == null)
            const Center(child: CircularProgressIndicator())
          else if (mime.startsWith('image/') && p.eof)
            ConstrainedBox(
              constraints: const BoxConstraints(maxHeight: 360),
              child: Image.memory(Uint8List.fromList(p.data), fit: .contain),
            )
          else if (mime.startsWith('image/'))
            Text(
              'Image exceeds 256 KiB inline preview (${p.totalBytes} bytes). '
              'Tap Download to view full resolution.',
            )
          else if (mime.startsWith('text/') || mime == 'application/json')
            ConstrainedBox(
              constraints: const BoxConstraints(maxHeight: 360),
              child: SingleChildScrollView(
                child: SelectableText(
                  utf8.decode(p.data, allowMalformed: true),
                  style: Theme.of(context).textTheme.bodySmall,
                ),
              ),
            )
          else
            Text(
              'Streamed ${p.data.length} of ${p.totalBytes} bytes ($mime). '
              'Download to open full file.',
            ),
        ],
      ),
    );
  }
}
