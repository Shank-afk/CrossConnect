import 'package:crossconnect_app/src/state/host_channel.dart';
import 'package:material_ui/material_ui.dart';
import 'package:mobile_scanner/mobile_scanner.dart';

/// Embedded live QR viewfinder backed by `mobile_scanner` (`ADR-017`).
///
/// Mounted only after the user explicitly taps **Scan QR with Camera**, so
/// CrossConnect never prompts camera permission unexpectedly on launch.
class PairQrScannerView extends StatefulWidget {
  const PairQrScannerView({
    super.key,
    required this.onValidUri,
    required this.onClose,
    required this.onOpenSettings,
  });

  final ValueChanged<String> onValidUri;
  final VoidCallback onClose;
  final VoidCallback onOpenSettings;

  @override
  State<PairQrScannerView> createState() => _PairQrScannerViewState();
}

class _PairQrScannerViewState extends State<PairQrScannerView> {
  final MobileScannerController _controller = MobileScannerController(
    formats: const [BarcodeFormat.qrCode],
    detectionSpeed: DetectionSpeed.noDuplicates,
  );
  bool _handled = false;
  String? _statusMessage;

  @override
  void dispose() {
    _controller.dispose();
    super.dispose();
  }

  void _onDetect(BarcodeCapture capture) {
    if (_handled) {
      return;
    }
    for (final barcode in capture.barcodes) {
      final raw = barcode.rawValue?.trim();
      if (raw == null || raw.isEmpty) {
        continue;
      }
      if (CrossConnectHostChannel.isValidPairUri(raw)) {
        _handled = true;
        widget.onValidUri(raw);
        return;
      }
      if (mounted) {
        setState(
          () => _statusMessage =
              'Ignored non-CrossConnect QR code. Point at a cc://pair/v1 code.',
        );
      }
    }
  }

  @override
  Widget build(BuildContext context) {
    return Column(
      crossAxisAlignment: .stretch,
      children: [
        ClipRRect(
          borderRadius: BorderRadius.circular(12),
          child: SizedBox(
            height: 240,
            child: MobileScanner(
              controller: _controller,
              onDetect: _onDetect,
              errorBuilder: (context, error) => Container(
                color: Theme.of(context).colorScheme.surfaceContainerHighest,
                padding: const EdgeInsets.all(16),
                alignment: .center,
                child: Column(
                  mainAxisSize: .min,
                  children: [
                    const Icon(Icons.videocam_off_outlined),
                    const SizedBox(height: 8),
                    Text(
                      error.errorDetails?.message ??
                          'Camera unavailable or permission denied.',
                      textAlign: .center,
                    ),
                    const SizedBox(height: 8),
                    TextButton(
                      onPressed: widget.onOpenSettings,
                      child: const Text('Open Settings'),
                    ),
                  ],
                ),
              ),
            ),
          ),
        ),
        const SizedBox(height: 8),
        Row(
          mainAxisAlignment: .spaceBetween,
          children: [
            ValueListenableBuilder<MobileScannerState>(
              valueListenable: _controller,
              builder: (_, state, _) {
                final torchOn = state.torchState == TorchState.on;
                return TextButton.icon(
                  onPressed: state.torchState == TorchState.unavailable
                      ? null
                      : _controller.toggleTorch,
                  icon: Icon(torchOn ? Icons.flash_on : Icons.flash_off),
                  label: Text(torchOn ? 'Torch On' : 'Torch Off'),
                );
              },
            ),
            TextButton.icon(
              onPressed: widget.onClose,
              icon: const Icon(Icons.close),
              label: const Text('Close Camera'),
            ),
          ],
        ),
        if (_statusMessage != null)
          Padding(
            padding: const EdgeInsets.only(top: 4),
            child: Semantics(
              liveRegion: true,
              child: Text(
                _statusMessage!,
                style: Theme.of(context).textTheme.bodySmall,
              ),
            ),
          ),
      ],
    );
  }
}
