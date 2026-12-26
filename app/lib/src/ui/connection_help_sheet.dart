import 'package:material_ui/material_ui.dart';

/// 4-step isolated Wi-Fi / offline fallback guide (`ADR-009`).
///
/// Explicitly advises against bare `adb reverse` for QUIC/UDP.
class ConnectionHelpSheet extends StatelessWidget {
  const ConnectionHelpSheet({super.key, this.onManualConnect});

  final VoidCallback? onManualConnect;

  @override
  Widget build(BuildContext context) {
    final textTheme = Theme.of(context).textTheme;
    return SafeArea(
      child: SingleChildScrollView(
        padding: const EdgeInsets.all(24),
        child: Column(
          crossAxisAlignment: .stretch,
          mainAxisSize: .min,
          children: [
            Row(
              children: [
                Expanded(
                  child: Semantics(
                    header: true,
                    child: Text(
                      "Can't find your device?",
                      style: textTheme.titleLarge,
                    ),
                  ),
                ),
                IconButton(
                  tooltip: 'Close connection help',
                  onPressed: () => Navigator.of(context).pop(),
                  icon: const Icon(Icons.close),
                ),
              ],
            ),
            const SizedBox(height: 12),
            const _HelpStep(
              step: '1',
              icon: Icons.wifi_find,
              title: 'Check same Wi-Fi & AP isolation',
              body:
                  'Café, hostel, and campus networks often block device-to-device traffic '
                  'and multicast mDNS discovery.',
            ),
            const _HelpStep(
              step: '2',
              icon: Icons.dialpad,
              title: 'Connect by manual IP:port',
              body:
                  'If unicast UDP is allowed, enter the other device’s IP address and QUIC port '
                  '(default 48900), or bracketed IPv6 like [fe80::1%en0]:48900.',
            ),
            const _HelpStep(
              step: '3',
              icon: Icons.wifi_tethering,
              title: 'Turn on phone or laptop Hotspot',
              body: 'Creating a personal Hotspot creates a private LAN that bypasses router isolation.',
            ),
            const _HelpStep(
              step: '4',
              icon: Icons.usb,
              title: 'Enable USB tethering (~10–25 ms)',
              body:
                  'Lowest-latency fallback when Wi-Fi is unavailable. USB tethering carries '
                  'native QUIC/UDP packets directly without extra relays.',
            ),
            const SizedBox(height: 8),
            Card(
              child: Padding(
                padding: const EdgeInsets.all(14),
                child: Row(
                  crossAxisAlignment: .start,
                  children: [
                    const ExcludeSemantics(child: Icon(Icons.info_outline)),
                    const SizedBox(width: 10),
                    Expanded(
                      child: Text(
                        'Power-user note: bare `adb reverse` cannot forward UDP/QUIC traffic '
                        '(TCP/Unix sockets only). Use USB tethering instead; an optional TCP↔UDP '
                        'relay is planned for Phase 5.',
                        style: textTheme.bodySmall,
                      ),
                    ),
                  ],
                ),
              ),
            ),
            if (onManualConnect != null) ...[
              const SizedBox(height: 16),
              FilledButton.icon(
                onPressed: () {
                  Navigator.of(context).pop();
                  onManualConnect?.call();
                },
                icon: const Icon(Icons.add_link),
                label: const Text('Add by IP:port'),
              ),
            ],
          ],
        ),
      ),
    );
  }
}

class _HelpStep extends StatelessWidget {
  const _HelpStep({
    required this.step,
    required this.icon,
    required this.title,
    required this.body,
  });

  final String step;
  final IconData icon;
  final String title;
  final String body;

  @override
  Widget build(BuildContext context) {
    final textTheme = Theme.of(context).textTheme;
    return Padding(
      padding: const EdgeInsets.only(bottom: 12),
      child: Row(
        crossAxisAlignment: .start,
        children: [
          ExcludeSemantics(child: Icon(icon, size: 22)),
          const SizedBox(width: 12),
          Expanded(
            child: Column(
              crossAxisAlignment: .start,
              children: [
                Text('$step. $title', style: textTheme.titleSmall),
                const SizedBox(height: 2),
                Text(body, style: textTheme.bodyMedium),
              ],
            ),
          ),
        ],
      ),
    );
  }
}
