import 'package:crossconnect_app/src/state/models.dart';
import 'package:crossconnect_app/src/ui/widgets/pair_role_and_confirm.dart';
import 'package:crossconnect_app/src/ui/widgets/pair_scanner_widget.dart';
import 'package:material_ui/material_ui.dart';
import 'package:qr_flutter/qr_flutter.dart';

/// Formats an IP literal + UDP port as `IP:port` (bracketing IPv6 literals,
/// including IPv4-mapped IPv6 addresses such as `::ffff:192.0.2.1`).
String formatPairingEndpoint(String rawAddr, int port) {
  final trimmed = rawAddr.trim();
  if (trimmed.startsWith('[')) {
    final end = trimmed.indexOf(']');
    if (end > 0) {
      return '${trimmed.substring(0, end + 1)}:$port';
    }
  }
  final colonCount = ':'.allMatches(trimmed).length;
  if (colonCount > 1) {
    return '[$trimmed]:$port';
  }
  if (colonCount == 1) {
    final host = trimmed.substring(0, trimmed.indexOf(':'));
    return '$host:$port';
  }
  return '$trimmed:$port';
}

/// Show QR responder tab (`120 s` TTL).
class ShowQrTab extends StatelessWidget {
  const ShowQrTab({
    super.key,
    required this.offer,
    required this.countdownSecs,
    required this.busy,
    required this.selectedRole,
    required this.onSelectRole,
    required this.onGenerate,
  });

  final CcQrOffer? offer;
  final int countdownSecs;
  final bool busy;
  final CcPeerRole selectedRole;
  final ValueChanged<CcPeerRole> onSelectRole;
  final VoidCallback onGenerate;

  @override
  Widget build(BuildContext context) {
    final textTheme = Theme.of(context).textTheme;
    final activeOffer = offer;
    final expired = activeOffer != null && countdownSecs == 0;
    return Column(
      crossAxisAlignment: .stretch,
      children: [
        PairRoleSelector(selectedRole: selectedRole, onSelected: onSelectRole),
        const SizedBox(height: 12),
        if (activeOffer != null && !expired) ...[
          Center(
            child: Semantics(
              label: 'QR pairing code expiring in $countdownSecs seconds',
              child: Container(
                padding: const EdgeInsets.all(12),
                decoration: BoxDecoration(
                  color: Colors.white,
                  borderRadius: BorderRadius.circular(12),
                ),
                child: QrImageView(
                  data: activeOffer.uri,
                  size: 200,
                  backgroundColor: Colors.white,
                ),
              ),
            ),
          ),
          const SizedBox(height: 10),
          Text(
            'Expires in ${countdownSecs}s · Port ${activeOffer.quicPort}',
            textAlign: .center,
            style: textTheme.bodyMedium,
          ),
          const SizedBox(height: 8),
          SelectableText(activeOffer.uri, style: textTheme.bodySmall),
        ] else ...[
          if (expired)
            const Text('QR code expired — refresh to generate a new code.'),
          const SizedBox(height: 8),
          FilledButton.icon(
            onPressed: busy ? null : onGenerate,
            icon: const Icon(Icons.qr_code_2),
            label: Text(expired ? 'Refresh QR Code' : 'Generate QR Code'),
          ),
        ],
      ],
    );
  }
}

/// QR scanner (`mobile_scanner`, `ADR-017`) with manual URI paste fallback.
class ScanQrTab extends StatefulWidget {
  const ScanQrTab({
    super.key,
    required this.cameraPermissionStatus,
    required this.controller,
    required this.busy,
    required this.onOpenCameraSettings,
    required this.onSubmit,
  });

  final String cameraPermissionStatus;
  final TextEditingController controller;
  final bool busy;
  final VoidCallback onOpenCameraSettings;
  final VoidCallback onSubmit;

  @override
  State<ScanQrTab> createState() => _ScanQrTabState();
}

class _ScanQrTabState extends State<ScanQrTab> {
  bool _scannerOpen = false;

  void _onScannedUri(String uri) {
    widget.controller.text = uri;
    setState(() => _scannerOpen = false);
    widget.onSubmit();
  }

  @override
  Widget build(BuildContext context) {
    final camDenied = widget.cameraPermissionStatus == 'denied';
    return Column(
      crossAxisAlignment: .stretch,
      children: [
        if (camDenied) ...[
          Card(
            child: Padding(
              padding: const EdgeInsets.all(12),
              child: Column(
                crossAxisAlignment: .start,
                children: [
                  const Text(
                    'Camera permission denied. Enter the pairing URI manually or grant camera access in Settings.',
                  ),
                  TextButton(
                    onPressed: widget.onOpenCameraSettings,
                    child: const Text('Open Settings'),
                  ),
                ],
              ),
            ),
          ),
          const SizedBox(height: 12),
        ],
        if (_scannerOpen) ...[
          PairQrScannerView(
            onValidUri: _onScannedUri,
            onClose: () => setState(() => _scannerOpen = false),
            onOpenSettings: widget.onOpenCameraSettings,
          ),
          const SizedBox(height: 12),
        ] else ...[
          OutlinedButton.icon(
            onPressed: widget.busy
                ? null
                : () => setState(() => _scannerOpen = true),
            icon: const Icon(Icons.qr_code_scanner),
            label: const Text('Scan QR with Camera'),
          ),
          const SizedBox(height: 12),
        ],
        const Text(
          'Scan a CrossConnect QR code with your camera, open it in Google Lens, '
          'or paste the pairing URI (`cc://pair/v1?...`) below.',
        ),
        const SizedBox(height: 12),
        TextField(
          controller: widget.controller,
          decoration: const InputDecoration(
            labelText: 'QR pairing URI',
            hintText: 'cc://pair/v1?...',
          ),
          maxLines: 2,
        ),
        const SizedBox(height: 12),
        FilledButton(
          onPressed: widget.busy ? null : widget.onSubmit,
          child: const Text('Connect with QR Code'),
        ),
      ],
    );
  }
}

/// 6-digit SPAKE2 PIN tab showing active responder `IP:quicPort` endpoints (`Option B`).
class PinPairTab extends StatelessWidget {
  const PinPairTab({
    super.key,
    required this.pinOffer,
    required this.pairing,
    required this.countdownSecs,
    required this.busy,
    required this.lockedOut,
    required this.selectedRole,
    required this.onSelectRole,
    required this.onGeneratePin,
    required this.addrController,
    required this.pinController,
    required this.onSubmitPin,
  });

  final CcPinOffer? pinOffer;
  final CcPairingStatus pairing;
  final int countdownSecs;
  final bool busy;
  final bool lockedOut;
  final CcPeerRole selectedRole;
  final ValueChanged<CcPeerRole> onSelectRole;
  final VoidCallback onGeneratePin;
  final TextEditingController addrController;
  final TextEditingController pinController;
  final VoidCallback onSubmitPin;

  @override
  Widget build(BuildContext context) {
    final textTheme = Theme.of(context).textTheme;
    final activePin = pinOffer;
    final showActivePin =
        activePin != null && !lockedOut && pairing.mode != 'locked_out';
    final pinExpired = showActivePin && countdownSecs == 0;
    final endpoints = activePin == null
        ? const <String>[]
        : [
            for (final addr in activePin.addrs)
              formatPairingEndpoint(addr, activePin.quicPort),
          ];

    return Column(
      crossAxisAlignment: .stretch,
      children: [
        PairRoleSelector(selectedRole: selectedRole, onSelected: onSelectRole),
        const SizedBox(height: 12),
        if (showActivePin && !pinExpired) ...[
          Card(
            child: Padding(
              padding: const EdgeInsets.all(16),
              child: Column(
                children: [
                  Text('Share this 6-digit PIN', style: textTheme.titleSmall),
                  const SizedBox(height: 6),
                  Semantics(
                    label: 'Pairing PIN ${activePin.pinGrouped}',
                    child: Text(
                      activePin.pinGrouped,
                      style: textTheme.displaySmall?.copyWith(letterSpacing: 4),
                    ),
                  ),
                  const SizedBox(height: 6),
                  Text(
                    'Expires in ${countdownSecs}s · '
                    '${pairing.attemptsRemaining} attempts remaining',
                  ),
                  const SizedBox(height: 8),
                  if (endpoints.isNotEmpty)
                    SelectableText(
                      'Pairing address: ${endpoints.join('  ·  ')}',
                      textAlign: .center,
                      style: textTheme.bodySmall,
                    )
                  else
                    Text(
                      'Pairing port: ${activePin.quicPort}',
                      textAlign: .center,
                      style: textTheme.bodySmall,
                    ),
                ],
              ),
            ),
          ),
          const SizedBox(height: 12),
        ] else if (pinExpired) ...[
          const Text('PIN expired — generate a new 6-digit PIN.'),
          const SizedBox(height: 8),
        ],
        OutlinedButton.icon(
          onPressed: busy || lockedOut ? null : onGeneratePin,
          icon: const Icon(Icons.pin_outlined),
          label: Text(
            activePin == null ? 'Show 6-Digit PIN' : 'Generate New PIN',
          ),
        ),
        const Divider(height: 28),
        Text('Join with a peer’s PIN', style: textTheme.titleSmall),
        const SizedBox(height: 8),
        TextField(
          controller: addrController,
          decoration: const InputDecoration(
            labelText: 'Peer IP:port',
            hintText: 'IP:port shown on responder PIN screen',
            helperText: 'PIN pairing opens a dedicated port shown on the other device’s PIN card.',
          ),
        ),
        const SizedBox(height: 10),
        TextField(
          controller: pinController,
          keyboardType: .number,
          maxLength: 6,
          decoration: const InputDecoration(labelText: '6-digit PIN'),
          onSubmitted: (_) => onSubmitPin(),
        ),
        const SizedBox(height: 8),
        FilledButton(
          onPressed: busy || lockedOut ? null : onSubmitPin,
          child: const Text('Verify & Pair'),
        ),
      ],
    );
  }
}
