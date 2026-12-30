import 'package:crossconnect_app/src/state/models.dart';
import 'package:material_ui/material_ui.dart';

/// Non-color status indicator pairing icon + color + explicit text label (WCAG 1.4.1).
class StatusBadge extends StatelessWidget {
  const StatusBadge({
    super.key,
    required this.icon,
    required this.label,
    required this.tone,
    this.semanticsLabel,
  });

  final IconData icon;
  final String label;
  final StatusTone tone;
  final String? semanticsLabel;

  factory StatusBadge.connection(CcConnectionState state, {int? rttMs}) {
    return switch (state) {
      .online => StatusBadge(
        icon: Icons.check_circle,
        label: rttMs == null ? 'Online' : 'Online · $rttMs ms',
        tone: .success,
      ),
      .reconnecting => const StatusBadge(
        icon: Icons.sync,
        label: 'Reconnecting…',
        tone: .warning,
      ),
      .offline => const StatusBadge(
        icon: Icons.cloud_off,
        label: 'Offline',
        tone: .neutral,
      ),
    };
  }

  factory StatusBadge.role(CcPeerRole role) {
    return switch (role) {
      .own => const StatusBadge(
        icon: Icons.verified_user,
        label: 'Own',
        tone: .info,
      ),
      .guest => const StatusBadge(
        icon: Icons.lock_outline,
        label: 'Guest',
        tone: .neutral,
      ),
    };
  }

  factory StatusBadge.permission(String status) {
    return switch (status) {
      'granted' => const StatusBadge(
        icon: Icons.check_circle_outline,
        label: 'Ready',
        tone: .success,
      ),
      'partial' => const StatusBadge(
        icon: Icons.warning_amber_rounded,
        label: 'Partial',
        tone: .warning,
      ),
      'denied' => const StatusBadge(
        icon: Icons.block,
        label: 'Needs access',
        tone: .error,
      ),
      'not_required' => const StatusBadge(
        icon: Icons.remove_circle_outline,
        label: 'Not required',
        tone: .neutral,
      ),
      _ => const StatusBadge(
        icon: Icons.help_outline,
        label: 'Check on use',
        tone: .info,
      ),
    };
  }

  @override
  Widget build(BuildContext context) {
    final scheme = Theme.of(context).colorScheme;
    final (bg, fg) = switch (tone) {
      .success => (scheme.secondaryContainer, scheme.onSecondaryContainer),
      .warning => (scheme.tertiaryContainer, scheme.onTertiaryContainer),
      .error => (scheme.errorContainer, scheme.onErrorContainer),
      .info => (scheme.primaryContainer, scheme.onPrimaryContainer),
      .neutral => (scheme.surfaceContainerHighest, scheme.onSurfaceVariant),
    };

    return Semantics(
      label: semanticsLabel ?? label,
      child: Container(
        padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 5),
        decoration: BoxDecoration(
          color: bg,
          borderRadius: BorderRadius.circular(999),
        ),
        child: Row(
          mainAxisSize: .min,
          children: [
            ExcludeSemantics(child: Icon(icon, size: 16, color: fg)),
            const SizedBox(width: 6),
            Flexible(
              child: ExcludeSemantics(
                child: Text(
                  label,
                  style: Theme.of(context).textTheme.labelMedium
                      ?.copyWith(color: fg, fontWeight: .w600),
                  softWrap: true,
                ),
              ),
            ),
          ],
        ),
      ),
    );
  }
}

enum StatusTone { success, warning, error, info, neutral }

/// Helper returning an accessible icon and label for each OS kind.
(IconData, String) osPresentation(CcOsKind os) {
  return switch (os) {
    .macos => (Icons.laptop_mac, 'macOS'),
    .android => (Icons.phone_android, 'Android'),
    .windows => (Icons.desktop_windows, 'Windows'),
    .linux => (Icons.computer, 'Linux'),
    .unknown => (Icons.devices_other, 'Device'),
  };
}

String transportLabel(CcTransportKind kind) {
  return switch (kind) {
    .lan => 'LAN',
    .hotspot => 'Hotspot',
    .usbTether => 'USB Tether',
    .loopback => 'Loopback',
  };
}
