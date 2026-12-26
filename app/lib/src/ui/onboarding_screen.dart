import 'package:crossconnect_app/src/state/models.dart';
import 'package:crossconnect_app/src/ui/widgets/status_badge.dart';
import 'package:material_ui/material_ui.dart';

/// First-launch onboarding: device naming, 100% local privacy card, and
/// non-prompting OS permission readiness preview.
class OnboardingScreen extends StatefulWidget {
  const OnboardingScreen({
    super.key,
    required this.local,
    required this.permissions,
    required this.onComplete,
  });

  final CcLocalDevice local;
  final CcPermissionSnapshot permissions;
  final Future<void> Function(String displayName) onComplete;

  @override
  State<OnboardingScreen> createState() => _OnboardingScreenState();
}

class _OnboardingScreenState extends State<OnboardingScreen> {
  late final TextEditingController _nameController;
  bool _submitting = false;
  String? _error;

  @override
  void initState() {
    super.initState();
    _nameController = TextEditingController(text: widget.local.displayName);
  }

  @override
  void dispose() {
    _nameController.dispose();
    super.dispose();
  }

  Future<void> _submit() async {
    final name = _nameController.text.trim();
    if (name.isEmpty) {
      setState(() => _error = 'Please enter a device name.');
      return;
    }
    setState(() {
      _submitting = true;
      _error = null;
    });
    try {
      await widget.onComplete(name);
    } catch (err) {
      if (mounted) {
        setState(() {
          _error = 'Could not save name: $err';
          _submitting = false;
        });
      }
    }
  }

  @override
  Widget build(BuildContext context) {
    final textTheme = Theme.of(context).textTheme;
    return Scaffold(
      body: SafeArea(
        child: Center(
          child: SingleChildScrollView(
            padding: const EdgeInsets.all(24),
            child: ConstrainedBox(
              constraints: const BoxConstraints(maxWidth: 560),
              child: Column(
                crossAxisAlignment: .stretch,
                children: [
                  Semantics(
                    header: true,
                    child: Text(
                      'Welcome to CrossConnect',
                      style: textTheme.headlineMedium,
                    ),
                  ),
                  const SizedBox(height: 8),
                  Text(
                    'Device ID: ${widget.local.peerIdShort}',
                    style: textTheme.bodyMedium,
                  ),
                  const SizedBox(height: 16),
                  Card(
                    child: Padding(
                      padding: const EdgeInsets.all(16),
                      child: Column(
                        crossAxisAlignment: .start,
                        children: [
                          Row(
                            children: [
                              const ExcludeSemantics(
                                child: Icon(Icons.shield_outlined),
                              ),
                              const SizedBox(width: 8),
                              Expanded(
                                child: Text(
                                  '100% local & private',
                                  style: textTheme.titleMedium,
                                ),
                              ),
                            ],
                          ),
                          const SizedBox(height: 8),
                          const Text(
                            'Zero cloud accounts, zero telemetry, zero internet relays. '
                            'All pairing uses pinned Ed25519 TLS 1.3 keys over local QUIC/UDP.',
                          ),
                        ],
                      ),
                    ),
                  ),
                  const SizedBox(height: 16),
                  Semantics(
                    label: 'Device display name',
                    child: TextField(
                      controller: _nameController,
                      enabled: !_submitting,
                      textInputAction: .done,
                      onSubmitted: (_) => _submit(),
                      decoration: InputDecoration(
                        labelText: 'Device name',
                        helperText: 'Shown on nearby devices when discovering or pairing.',
                        errorText: _error,
                      ),
                    ),
                  ),
                  const SizedBox(height: 20),
                  Semantics(
                    header: true,
                    child: Text(
                      'Permissions readiness (no surprise prompts)',
                      style: textTheme.titleMedium,
                    ),
                  ),
                  const SizedBox(height: 8),
                  for (final item in widget.permissions.items)
                    Padding(
                      padding: const EdgeInsets.only(bottom: 8),
                      child: Card(
                        child: Padding(
                          padding: const EdgeInsets.all(12),
                          child: Wrap(
                            spacing: 12,
                            runSpacing: 8,
                            alignment: .spaceBetween,
                            crossAxisAlignment: .center,
                            children: [
                              Column(
                                crossAxisAlignment: .start,
                                mainAxisSize: .min,
                                children: [
                                  Text(
                                    '${item.label} (Phase ${item.requiredPhase})',
                                    style: textTheme.titleSmall,
                                  ),
                                  const SizedBox(height: 2),
                                  ConstrainedBox(
                                    constraints: const BoxConstraints(
                                      maxWidth: 360,
                                    ),
                                    child: Text(
                                      item.explanation,
                                      style: textTheme.bodySmall,
                                    ),
                                  ),
                                ],
                              ),
                              StatusBadge.permission(item.status),
                            ],
                          ),
                        ),
                      ),
                    ),
                  const SizedBox(height: 16),
                  Semantics(
                    hint: 'Finish onboarding and open Devices',
                    child: FilledButton(
                      onPressed: _submitting ? null : _submit,
                      child: _submitting
                          ? const SizedBox(
                              width: 20,
                              height: 20,
                              child: CircularProgressIndicator(strokeWidth: 2),
                            )
                          : const Text('Continue to Devices'),
                    ),
                  ),
                ],
              ),
            ),
          ),
        ),
      ),
    );
  }
}
