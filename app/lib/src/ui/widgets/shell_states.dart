import 'package:material_ui/material_ui.dart';

/// Shared destructive-action confirmation dialog for revoking/unpairing a peer.
Future<bool> showUnpairPeerDialog(BuildContext context, String peerName) async {
  final confirmed = await showDialog<bool>(
    context: context,
    builder: (ctx) => AlertDialog(
      title: Text('Unpair $peerName?'),
      content: const Text(
        'This immediately disconnects the device and deletes its pinned certificate. '
        'It cannot reconnect until you pair again.',
      ),
      actions: [
        TextButton(
          onPressed: () => Navigator.of(ctx).pop(false),
          child: const Text('Cancel'),
        ),
        FilledButton(
          onPressed: () => Navigator.of(ctx).pop(true),
          child: const Text('Unpair'),
        ),
      ],
    ),
  );
  return confirmed == true;
}

/// Full-screen error state when the local Rust core or Android service is unavailable.
class CoreUnavailableScaffold extends StatelessWidget {
  const CoreUnavailableScaffold({
    super.key,
    required this.message,
    required this.onRetry,
  });

  final String message;
  final VoidCallback onRetry;

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(title: const Text('CrossConnect')),
      body: Center(
        child: SingleChildScrollView(
          padding: const EdgeInsets.all(24),
          child: Column(
            mainAxisSize: .min,
            children: [
              const ExcludeSemantics(
                child: Icon(Icons.error_outline, size: 40),
              ),
              const SizedBox(height: 12),
              Semantics(
                liveRegion: true,
                child: Text('Core unavailable: $message', textAlign: .center),
              ),
              const SizedBox(height: 16),
              FilledButton(onPressed: onRetry, child: const Text('Retry')),
            ],
          ),
        ),
      ),
    );
  }
}
