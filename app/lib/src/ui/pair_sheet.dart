import 'dart:async';

import 'package:crossconnect_app/src/state/models.dart';
import 'package:crossconnect_app/src/ui/widgets/pair_role_and_confirm.dart';
import 'package:crossconnect_app/src/ui/widgets/pair_tabs.dart';
import 'package:material_ui/material_ui.dart';

/// Modal pairing flow supporting Show QR, Scan/Manual QR fallback, and 6-Digit PIN.
///
/// Always defaults local trust classification to **Guest Device** (`ADR-014`) with
/// a 1-tap switch to **Own Device** on the mutual confirmation card.
class PairSheet extends StatefulWidget {
  const PairSheet({
    super.key,
    required this.pairing,
    required this.pendingPair,
    required this.cameraPermissionStatus,
    required this.onStartQr,
    required this.onStartPin,
    required this.onJoinQr,
    required this.onJoinPin,
    required this.onConfirm,
    required this.onCancel,
    required this.onOpenCameraSettings,
    this.initialAddr,
    this.initialUri,
    this.autoSubmitUri = false,
  });

  final CcPairingStatus pairing;
  final CcPendingPair? pendingPair;
  final String cameraPermissionStatus;
  final Future<CcQrOffer> Function() onStartQr;
  final Future<CcPinOffer> Function() onStartPin;
  final Future<CcPendingPair> Function(String uri) onJoinQr;
  final Future<CcPendingPair> Function(String addr, String pin) onJoinPin;
  final Future<void> Function(
    String requestId,
    bool accepted,
    CcPeerRole localRole,
  )
  onConfirm;
  final Future<void> Function() onCancel;
  final Future<void> Function() onOpenCameraSettings;
  final String? initialAddr;
  final String? initialUri;
  final bool autoSubmitUri;

  @override
  State<PairSheet> createState() => _PairSheetState();
}

class _PairSheetState extends State<PairSheet> {
  int _tab = 0; // 0 = Show QR, 1 = Scan / Paste QR, 2 = 6-Digit PIN
  CcQrOffer? _qrOffer;
  CcPinOffer? _pinOffer;
  CcPeerRole _selectedRole = .guest; // ADR-014 least-privilege default
  int _countdownSecs = 0;
  Timer? _timer;
  bool _busy = false;
  String? _error;
  String? _announcement;

  late final TextEditingController _uriController;
  late final TextEditingController _addrController;
  late final TextEditingController _pinController;

  @override
  void initState() {
    super.initState();
    final hasUri =
        widget.initialUri != null && widget.initialUri!.trim().isNotEmpty;
    final hasAddr =
        widget.initialAddr != null && widget.initialAddr!.trim().isNotEmpty;
    _tab = hasUri ? 1 : (hasAddr ? 2 : 0);
    _uriController = TextEditingController(text: widget.initialUri ?? '');
    _addrController = TextEditingController(text: widget.initialAddr ?? '');
    _pinController = TextEditingController();
    if (hasUri && widget.autoSubmitUri) {
      WidgetsBinding.instance.addPostFrameCallback((_) {
        if (mounted) {
          _submitQrUri();
        }
      });
    }
  }

  @override
  void dispose() {
    _timer?.cancel();
    _uriController.dispose();
    _addrController.dispose();
    _pinController.dispose();
    super.dispose();
  }

  void _startCountdown(int secs) {
    _timer?.cancel();
    setState(() => _countdownSecs = secs);
    _timer = Timer.periodic(const Duration(seconds: 1), (t) {
      if (!mounted) {
        t.cancel();
        return;
      }
      if (_countdownSecs <= 1) {
        t.cancel();
        setState(() {
          _countdownSecs = 0;
          _announcement =
              'Pairing code expired. Refresh to generate a new code.';
        });
      } else {
        setState(() => _countdownSecs -= 1);
      }
    });
  }

  Future<void> _generateQr() async {
    setState(() {
      _busy = true;
      _error = null;
    });
    try {
      final offer = await widget.onStartQr();
      if (!mounted) {
        return;
      }
      setState(() {
        _qrOffer = offer;
        _announcement =
            'QR pairing code ready for ${offer.expiresInSecs} seconds.';
      });
      _startCountdown(offer.expiresInSecs);
    } catch (err) {
      if (mounted) {
        setState(() => _error = '$err');
      }
    } finally {
      if (mounted) {
        setState(() => _busy = false);
      }
    }
  }

  Future<void> _generatePin() async {
    setState(() {
      _busy = true;
      _error = null;
    });
    try {
      final offer = await widget.onStartPin();
      if (!mounted) {
        return;
      }
      setState(() {
        _pinOffer = offer;
        _announcement =
            '6-digit PIN ready on port ${offer.quicPort}. '
            '${offer.attemptsRemaining} attempts remaining.';
      });
      _startCountdown(offer.expiresInSecs);
    } catch (err) {
      if (mounted) {
        setState(() => _error = '$err');
      }
    } finally {
      if (mounted) {
        setState(() => _busy = false);
      }
    }
  }

  Future<void> _submitQrUri() async {
    final uri = _uriController.text.trim();
    if (uri.isEmpty) {
      setState(() => _error = 'Paste a cc://pair/v1? QR code URI.');
      return;
    }
    setState(() {
      _busy = true;
      _error = null;
    });
    try {
      await widget.onJoinQr(uri);
    } catch (err) {
      if (mounted) {
        setState(() {
          _error = '$err';
          _announcement = 'QR pairing failed: $err';
        });
      }
    } finally {
      if (mounted) {
        setState(() => _busy = false);
      }
    }
  }

  Future<void> _submitPin() async {
    final addr = _addrController.text.trim();
    final pin = _pinController.text.replaceAll(' ', '').trim();
    if (addr.isEmpty || pin.length != 6) {
      setState(() => _error = 'Enter peer IP:port and a 6-digit PIN.');
      return;
    }
    setState(() {
      _busy = true;
      _error = null;
    });
    try {
      await widget.onJoinPin(addr, pin);
    } catch (err) {
      if (mounted) {
        _pinController.clear();
        setState(() {
          _error = '$err';
          _announcement = 'Pairing rejected: $err';
        });
      }
    } finally {
      if (mounted) {
        setState(() => _busy = false);
      }
    }
  }

  Future<void> _openCameraSettings() async {
    try {
      await widget.onOpenCameraSettings();
    } catch (err) {
      if (mounted) {
        setState(() => _error = 'Could not open Settings: $err');
      }
    }
  }

  Future<void> _handleConfirm(bool accepted) async {
    final pending = widget.pendingPair;
    if (pending == null) {
      return;
    }
    setState(() {
      _busy = true;
      _error = null;
    });
    try {
      await widget.onConfirm(
        pending.requestId,
        accepted,
        accepted ? _selectedRole : .guest,
      );
      if (mounted && accepted) {
        Navigator.of(context).pop();
      }
    } catch (err) {
      if (mounted) {
        setState(() {
          _error = 'Confirmation failed: $err';
          _announcement = 'Confirmation failed: $err';
        });
      }
    } finally {
      if (mounted) {
        setState(() => _busy = false);
      }
    }
  }

  Future<void> _close() async {
    try {
      await widget.onCancel();
    } catch (_) {
      // Always let the user dismiss the sheet cleanly.
    }
    if (mounted) {
      Navigator.of(context).pop();
    }
  }

  @override
  Widget build(BuildContext context) {
    final textTheme = Theme.of(context).textTheme;
    final pending = widget.pendingPair;
    final lockout = widget.pairing.lockoutSeconds;
    final displayError = _error ?? widget.pairing.errorMessage;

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
                    child: Text('Pair Device', style: textTheme.titleLarge),
                  ),
                ),
                IconButton(
                  tooltip: 'Cancel pairing',
                  onPressed: _close,
                  icon: const Icon(Icons.close),
                ),
              ],
            ),
            if (_announcement != null)
              Padding(
                padding: const EdgeInsets.only(top: 6),
                child: Semantics(
                  liveRegion: true,
                  child: Text(_announcement!, style: textTheme.bodySmall),
                ),
              ),
            if (lockout > 0) ...[
              const SizedBox(height: 12),
              PairLockoutBanner(lockoutSeconds: lockout),
            ],
            if (pending != null) ...[
              const SizedBox(height: 12),
              PairConfirmationCard(
                pending: pending,
                selectedRole: _selectedRole,
                busy: _busy,
                onSelectRole: (role) => setState(() => _selectedRole = role),
                onDecision: _handleConfirm,
              ),
            ] else ...[
              const SizedBox(height: 12),
              SegmentedButton<int>(
                segments: const [
                  ButtonSegment(value: 0, label: Text('Show QR')),
                  ButtonSegment(value: 1, label: Text('Scan / Paste')),
                  ButtonSegment(value: 2, label: Text('6-Digit PIN')),
                ],
                selected: {_tab},
                onSelectionChanged: (sel) => setState(() {
                  _tab = sel.first;
                  _error = null;
                }),
              ),
              const SizedBox(height: 16),
              if (displayError != null) ...[
                PairErrorBanner(message: displayError),
                const SizedBox(height: 12),
              ],
              if (_tab == 0)
                ShowQrTab(
                  offer: _qrOffer,
                  countdownSecs: _countdownSecs,
                  busy: _busy,
                  selectedRole: _selectedRole,
                  onSelectRole: (role) => setState(() => _selectedRole = role),
                  onGenerate: _generateQr,
                ),
              if (_tab == 1)
                ScanQrTab(
                  cameraPermissionStatus: widget.cameraPermissionStatus,
                  controller: _uriController,
                  busy: _busy,
                  onOpenCameraSettings: _openCameraSettings,
                  onSubmit: _submitQrUri,
                ),
              if (_tab == 2)
                PinPairTab(
                  pinOffer: _pinOffer,
                  pairing: widget.pairing,
                  countdownSecs: _countdownSecs,
                  busy: _busy,
                  lockedOut: lockout > 0,
                  selectedRole: _selectedRole,
                  onSelectRole: (role) => setState(() => _selectedRole = role),
                  onGeneratePin: _generatePin,
                  addrController: _addrController,
                  pinController: _pinController,
                  onSubmitPin: _submitPin,
                ),
            ],
          ],
        ),
      ),
    );
  }
}
