import 'package:crossconnect_app/src/state/models.dart';
import 'package:crossconnect_app/src/ui/widgets/status_badge.dart';
import 'package:material_ui/material_ui.dart';

/// Card representing a paired device with role badge, status, transport, and quick Unpair.
class PairedPeerCard extends StatelessWidget {
  const PairedPeerCard({
    super.key,
    required this.peer,
    required this.onTap,
    required this.onReconnect,
    required this.onRevoke,
  });

  final CcPeerSummary peer;
  final VoidCallback onTap;
  final VoidCallback onReconnect;
  final VoidCallback onRevoke;

  @override
  Widget build(BuildContext context) {
    final (osIcon, osLabel) = osPresentation(peer.osKind);
    return Card(
      child: InkWell(
        borderRadius: BorderRadius.circular(14),
        onTap: onTap,
        child: Padding(
          padding: const EdgeInsets.all(14),
          child: Wrap(
            spacing: 12,
            runSpacing: 8,
            alignment: .spaceBetween,
            crossAxisAlignment: .center,
            children: [
              Row(
                mainAxisSize: .min,
                children: [
                  ExcludeSemantics(child: Icon(osIcon, size: 28)),
                  const SizedBox(width: 12),
                  Flexible(
                    child: Column(
                      crossAxisAlignment: .start,
                      children: [
                        Text(
                          peer.displayName,
                          style: Theme.of(context).textTheme.titleMedium,
                          softWrap: true,
                        ),
                        Text(
                          '$osLabel · ID ${peer.peerIdShort}',
                          style: Theme.of(context).textTheme.bodySmall,
                          softWrap: true,
                        ),
                      ],
                    ),
                  ),
                ],
              ),
              Wrap(
                spacing: 8,
                runSpacing: 6,
                crossAxisAlignment: .center,
                children: [
                  StatusBadge.role(peer.role),
                  StatusBadge.connection(peer.state, rttMs: peer.rttMs),
                  if (peer.transport != null)
                    StatusBadge(
                      icon: Icons.lan_outlined,
                      label: transportLabel(peer.transport!),
                      tone: .neutral,
                    ),
                  if (peer.state != .online)
                    OutlinedButton.icon(
                      onPressed: onReconnect,
                      icon: const Icon(Icons.refresh, size: 18),
                      label: const Text('Reconnect'),
                    ),
                  Semantics(
                    label: 'Unpair ${peer.displayName}',
                    button: true,
                    child: IconButton(
                      tooltip: 'Unpair ${peer.displayName}',
                      onPressed: onRevoke,
                      icon: const Icon(Icons.link_off),
                    ),
                  ),
                ],
              ),
            ],
          ),
        ),
      ),
    );
  }
}

/// Live-region warning banner used on DevicesScreen for permissions and discovery alerts.
class DevicesWarningBanner extends StatelessWidget {
  const DevicesWarningBanner({
    super.key,
    required this.icon,
    required this.text,
    required this.actionLabel,
    required this.onAction,
  });

  final IconData icon;
  final String text;
  final String actionLabel;
  final VoidCallback onAction;

  @override
  Widget build(BuildContext context) {
    return Semantics(
      liveRegion: true,
      child: Card(
        child: Padding(
          padding: const EdgeInsets.all(12),
          child: Wrap(
            spacing: 10,
            runSpacing: 6,
            crossAxisAlignment: .center,
            alignment: .spaceBetween,
            children: [
              Row(
                mainAxisSize: .min,
                children: [
                  ExcludeSemantics(child: Icon(icon)),
                  const SizedBox(width: 8),
                  Flexible(
                    child: ConstrainedBox(
                      constraints: const BoxConstraints(maxWidth: 460),
                      child: Text(text, softWrap: true),
                    ),
                  ),
                ],
              ),
              TextButton(onPressed: onAction, child: Text(actionLabel)),
            ],
          ),
        ),
      ),
    );
  }
}

/// Dialog allowing manual IP:port reconnect (port `48900`) or opening PIN pairing.
class AddByIpDialog extends StatefulWidget {
  const AddByIpDialog({super.key});

  @override
  State<AddByIpDialog> createState() => _AddByIpDialogState();
}

class _AddByIpDialogState extends State<AddByIpDialog> {
  final _controller = TextEditingController();

  @override
  void dispose() {
    _controller.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    return AlertDialog(
      title: const Text('Add device by IP:port'),
      content: TextField(
        controller: _controller,
        decoration: const InputDecoration(
          labelText: 'Peer address',
          hintText: '192.168.1.42:48900',
          helperText: 'Use port 48900 to reconnect paired peers, or the responder’s PIN port to pair.',
        ),
        autofocus: true,
      ),
      actions: [
        TextButton(
          onPressed: () => Navigator.of(context).pop(),
          child: const Text('Cancel'),
        ),
        OutlinedButton(
          onPressed: () =>
              Navigator.of(context).pop('PAIR:${_controller.text.trim()}'),
          child: const Text('Pair PIN'),
        ),
        FilledButton(
          onPressed: () => Navigator.of(context).pop(_controller.text.trim()),
          child: const Text('Connect'),
        ),
      ],
    );
  }
}
