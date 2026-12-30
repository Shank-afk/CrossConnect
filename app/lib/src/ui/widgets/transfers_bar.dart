import 'package:crossconnect_app/src/rust/api_types_phase2.dart';
import 'package:material_ui/material_ui.dart';

/// Compact live progress strip for active, paused, and failed `FILE_BULK` transfers.
class TransfersBar extends StatelessWidget {
  const TransfersBar({
    super.key,
    required this.transfers,
    required this.onPause,
    required this.onResume,
    required this.onCancel,
  });

  final List<ActiveTransferDto> transfers;
  final void Function(String eventId) onPause;
  final void Function(String eventId) onResume;
  final void Function(String eventId) onCancel;

  @override
  Widget build(BuildContext context) {
    final visible = transfers
        .where(
          (t) =>
              t.status == 'in_progress' ||
              t.status == 'paused' ||
              t.status == 'queued',
        )
        .toList();
    if (visible.isEmpty) return const SizedBox.shrink();

    return Card(
      margin: const EdgeInsets.only(bottom: 12),
      child: Padding(
        padding: const EdgeInsets.all(12),
        child: Column(
          crossAxisAlignment: .stretch,
          children: [
            for (final item in visible)
              _TransferRow(
                item: item,
                onPause: () => onPause(item.eventId),
                onResume: () => onResume(item.eventId),
                onCancel: () => onCancel(item.eventId),
              ),
          ],
        ),
      ),
    );
  }
}

class _TransferRow extends StatelessWidget {
  const _TransferRow({
    required this.item,
    required this.onPause,
    required this.onResume,
    required this.onCancel,
  });

  final ActiveTransferDto item;
  final VoidCallback onPause;
  final VoidCallback onResume;
  final VoidCallback onCancel;

  @override
  Widget build(BuildContext context) {
    final done = item.bytesTransferred.toDouble();
    final total = item.totalBytes.toDouble();
    final progress = total > 0 ? (done / total).clamp(0.0, 1.0) : 0.0;
    final pct = (progress * 100).round();
    final mbps = (item.bytesPerSec.toDouble() / (1024 * 1024)).toStringAsFixed(
      1,
    );
    final statusLabel = item.status == 'paused'
        ? 'Paused · $pct%'
        : '$pct% · $mbps MB/s';

    return Padding(
      padding: const EdgeInsets.symmetric(vertical: 4),
      child: Row(
        children: [
          Icon(
            item.direction == 'download' ? Icons.download : Icons.upload,
            size: 20,
          ),
          const SizedBox(width: 10),
          Expanded(
            child: Column(
              crossAxisAlignment: .start,
              children: [
                Text(item.fileName, overflow: .ellipsis),
                const SizedBox(height: 4),
                LinearProgressIndicator(value: progress),
                const SizedBox(height: 2),
                Text(statusLabel, style: Theme.of(context).textTheme.bodySmall),
              ],
            ),
          ),
          if (item.status == 'in_progress')
            IconButton(
              tooltip: 'Pause ${item.fileName}',
              onPressed: onPause,
              icon: const Icon(Icons.pause),
            )
          else if (item.status == 'paused')
            IconButton(
              tooltip: 'Resume ${item.fileName}',
              onPressed: onResume,
              icon: const Icon(Icons.play_arrow),
            ),
          IconButton(
            tooltip: 'Cancel ${item.fileName}',
            onPressed: onCancel,
            icon: const Icon(Icons.close),
          ),
        ],
      ),
    );
  }
}
