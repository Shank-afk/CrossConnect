import 'package:crossconnect_app/src/state/models.dart';
import 'package:crossconnect_app/src/ui/connection_help_sheet.dart';
import 'package:crossconnect_app/src/ui/widgets/status_badge.dart';
import 'package:material_ui/material_ui.dart';

/// Lockout alert banner shown when repeated wrong PINs trigger exponential backoff.
class PairLockoutBanner extends StatelessWidget {
  const PairLockoutBanner({super.key, required this.lockoutSeconds});

  final int lockoutSeconds;

  @override
  Widget build(BuildContext context) {
    return Semantics(
      liveRegion: true,
      child: Card(
        child: Padding(
          padding: const EdgeInsets.all(14),
          child: Row(
            children: [
              const ExcludeSemantics(child: Icon(Icons.lock_clock)),
              const SizedBox(width: 10),
              Expanded(
                child: Text(
                  'Pairing locked out after repeated wrong PIN attempts. '
                  'Try again in $lockoutSeconds seconds.',
                ),
              ),
            ],
          ),
        ),
      ),
    );
  }
}

/// Inline pairing error banner linking to Connection Help.
class PairErrorBanner extends StatelessWidget {
  const PairErrorBanner({super.key, required this.message});

  final String message;

  @override
  Widget build(BuildContext context) {
    return Semantics(
      liveRegion: true,
      child: Card(
        child: Padding(
          padding: const EdgeInsets.all(12),
          child: Column(
            crossAxisAlignment: .start,
            children: [
              Text(message),
              TextButton(
                onPressed: () => showModalBottomSheet<void>(
                  context: context,
                  isScrollControlled: true,
                  builder: (_) => const ConnectionHelpSheet(),
                ),
                child: const Text('Open Connection Help'),
              ),
            ],
          ),
        ),
      ),
    );
  }
}

/// Local-only role classification selector (`ADR-014`: always defaults to Guest).
class PairRoleSelector extends StatelessWidget {
  const PairRoleSelector({
    super.key,
    required this.selectedRole,
    required this.onSelected,
  });

  final CcPeerRole selectedRole;
  final ValueChanged<CcPeerRole> onSelected;

  @override
  Widget build(BuildContext context) {
    final textTheme = Theme.of(context).textTheme;
    return Column(
      crossAxisAlignment: .start,
      children: [
        Text(
          'How I trust this device (local only)',
          style: textTheme.titleSmall,
        ),
        const SizedBox(height: 6),
        Wrap(
          spacing: 8,
          runSpacing: 6,
          children: [
            ChoiceChip(
              label: const Text('Guest Device (default)'),
              selected: selectedRole == .guest,
              onSelected: (_) => onSelected(.guest),
            ),
            ChoiceChip(
              label: const Text('Own Device'),
              selected: selectedRole == .own,
              onSelected: (_) => onSelected(.own),
            ),
          ],
        ),
        const SizedBox(height: 4),
        Text(
          selectedRole == .guest
              ? 'Least privilege: KVM, Mirror/Extend, Storage, Clipboard, Audio/Gamepad, and Sync History all OFF.'
              : 'Full defaults: KVM, Mirror/Extend, Storage (Read-Write), Clipboard, Audio/Gamepad, and Sync History ON.',
          style: textTheme.bodySmall,
        ),
      ],
    );
  }
}

/// Mutual confirmation card showing verified `SHA-256(cert_der)` fingerprint and local role picker.
class PairConfirmationCard extends StatelessWidget {
  const PairConfirmationCard({
    super.key,
    required this.pending,
    required this.selectedRole,
    required this.busy,
    required this.onSelectRole,
    required this.onDecision,
  });

  final CcPendingPair pending;
  final CcPeerRole selectedRole;
  final bool busy;
  final ValueChanged<CcPeerRole> onSelectRole;
  final ValueChanged<bool> onDecision;

  @override
  Widget build(BuildContext context) {
    final textTheme = Theme.of(context).textTheme;
    final (osIcon, osLabel) = osPresentation(pending.peerOs);
    return Card(
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: .stretch,
          children: [
            Wrap(
              spacing: 10,
              runSpacing: 6,
              crossAxisAlignment: .center,
              children: [
                ExcludeSemantics(child: Icon(osIcon)),
                Text(
                  'Confirm pairing with ${pending.peerName}',
                  style: textTheme.titleMedium,
                ),
                StatusBadge(
                  icon: Icons.fingerprint,
                  label: pending.certFingerprintShort,
                  tone: .info,
                ),
              ],
            ),
            const SizedBox(height: 6),
            Text('$osLabel · Peer ID ${pending.peerIdShort}'),
            if (pending.isDuplicate) ...[
              const SizedBox(height: 8),
              StatusBadge(
                icon: Icons.warning_amber_rounded,
                label:
                    'Already paired as ${pending.existingName ?? pending.peerName}. Confirm to replace trust entry.',
                tone: .warning,
              ),
            ],
            const SizedBox(height: 12),
            PairRoleSelector(
              selectedRole: selectedRole,
              onSelected: onSelectRole,
            ),
            const SizedBox(height: 16),
            Wrap(
              spacing: 10,
              runSpacing: 8,
              alignment: .end,
              children: [
                OutlinedButton(
                  onPressed: busy ? null : () => onDecision(false),
                  child: const Text('Reject'),
                ),
                FilledButton(
                  onPressed: busy ? null : () => onDecision(true),
                  child: const Text('Confirm & Pair'),
                ),
              ],
            ),
          ],
        ),
      ),
    );
  }
}
