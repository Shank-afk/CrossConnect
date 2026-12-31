import 'package:crossconnect_app/src/rust/api_types_phase3.dart';
import 'package:crossconnect_app/src/state/models.dart';
import 'package:crossconnect_app/src/state/ojd_channel.dart';
import 'package:crossconnect_app/src/state/phase3_client.dart';
import 'package:crossconnect_app/src/ui/widgets/audio_hub_card.dart';
import 'package:crossconnect_app/src/ui/widgets/gamepad_hub_card.dart';
import 'package:crossconnect_app/src/ui/widgets/status_badge.dart';
import 'package:material_ui/material_ui.dart';

/// Phase 3 Peripheral Hub tab: multi-device synced audio + low-latency gamepad bridge.
class HubScreen extends StatefulWidget {
  const HubScreen({super.key, required this.client, required this.snapshot});

  final Phase3Client client;
  final CcRuntimeSnapshot snapshot;

  @override
  State<HubScreen> createState() => _HubScreenState();
}

class _HubScreenState extends State<HubScreen> {
  AudioHubStatusDto? _audio;
  GamepadHubStatusDto? _gamepad;
  String? _error;

  @override
  void initState() {
    super.initState();
    _load();
  }

  @override
  void didUpdateWidget(covariant HubScreen oldWidget) {
    super.didUpdateWidget(oldWidget);
    final oldSnap = oldWidget.snapshot;
    final newSnap = widget.snapshot;
    final changed =
        oldSnap.local.osKind != newSnap.local.osKind ||
        oldSnap.local.displayName != newSnap.local.displayName ||
        oldSnap.paired.length != newSnap.paired.length ||
        oldSnap.paired.any((p) {
          final match = newSnap.paired
              .where((n) => n.peerIdHex == p.peerIdHex)
              .firstOrNull;
          return match == null ||
              match.state != p.state ||
              match.permissions.allowAudioGamepad !=
                  p.permissions.allowAudioGamepad;
        });
    if (changed) {
      _load();
    }
  }

  Future<void> _load() async {
    try {
      final audio = await widget.client.getAudioHubStatus();
      final gp = await widget.client.getGamepadHubStatus();
      if (!mounted) return;
      setState(() {
        _audio = audio;
        _gamepad = gp;
        _error = null;
      });
    } catch (err) {
      if (mounted) setState(() => _error = '$err');
    }
  }

  Future<void> _toggleOutput(AudioOutputTargetDto target, bool selected) async {
    final current = _audio;
    if (current == null) return;
    final nextLocal = target.isLocal ? selected : current.localOutputEnabled;
    final nextPeers = current.targets
        .where((t) => !t.isLocal)
        .where((t) => t.id == target.id ? selected : t.selected)
        .map((t) => t.id)
        .toList();
    await _runAudio(
      () => widget.client.setAudioOutputs(
        localEnabled: nextLocal,
        targetPeerHexes: nextPeers,
      ),
    );
  }

  Future<void> _runAudio(Future<AudioHubStatusDto> Function() op) async {
    try {
      final updated = await op();
      if (mounted) {
        setState(() {
          _audio = updated;
          _error = null;
        });
      }
    } catch (err) {
      if (mounted) setState(() => _error = '$err');
    }
  }

  Future<void> _runGamepad(Future<GamepadHubStatusDto> Function() op) async {
    try {
      final updated = await op();
      if (mounted) {
        setState(() {
          _gamepad = updated;
          _error = null;
        });
      }
    } catch (err) {
      if (mounted) setState(() => _error = '$err');
    }
  }

  Future<void> _sendAction(Future<void> Function() op, String label) async {
    try {
      await op();
      if (mounted && _error != null) setState(() => _error = null);
    } catch (err) {
      if (mounted) setState(() => _error = '$label failed: $err');
    }
  }

  @override
  Widget build(BuildContext context) {
    final audio = _audio;
    final gp = _gamepad;

    return SingleChildScrollView(
      padding: const EdgeInsets.all(20),
      child: Center(
        child: ConstrainedBox(
          constraints: const BoxConstraints(maxWidth: 720),
          child: Column(
            crossAxisAlignment: .stretch,
            children: [
              Wrap(
                alignment: .spaceBetween,
                crossAxisAlignment: .center,
                spacing: 8,
                runSpacing: 8,
                children: [
                  Semantics(
                    header: true,
                    child: Text(
                      'Audio & Gamepad Hub',
                      style: Theme.of(context).textTheme.headlineSmall,
                    ),
                  ),
                  IconButton(
                    tooltip: 'Refresh Hub status',
                    onPressed: _load,
                    icon: const Icon(Icons.refresh),
                  ),
                ],
              ),
              const SizedBox(height: 6),
              const Text(
                '100% local Opus audio routing and 18-byte UDP gamepad relay. '
                'Hot paths bypass Dart completely.',
              ),
              const SizedBox(height: 14),
              if (_error != null)
                Padding(
                  padding: const EdgeInsets.only(bottom: 12),
                  child: StatusBadge(
                    icon: Icons.error_outline,
                    label: _error!,
                    tone: .error,
                  ),
                ),
              if (_error == null && (audio == null || gp == null))
                const Padding(
                  padding: EdgeInsets.all(24),
                  child: Center(child: CircularProgressIndicator()),
                )
              else if (audio != null && gp != null) ...[
                AudioHubCard(
                  status: audio,
                  isAndroidReceiver: widget.snapshot.local.osKind == .android,
                  onToggleOutput: _toggleOutput,
                  onChangeSyncDelay: (ms) =>
                      _runAudio(() => widget.client.setAudioSyncDelay(ms)),
                  onChangePeerTrim: (id, ms) => _runAudio(
                    () => widget.client.setAudioPeerTrim(
                      peerIdHex: id,
                      trimMs: ms,
                    ),
                  ),
                  onTogglePin: (id, pin) => _runAudio(
                    () => widget.client.setAudioSourcePin(
                      peerIdHex: id,
                      pinned: pin,
                    ),
                  ),
                  onMediaCommand: (k) => _sendAction(
                    () => widget.client.sendMediaCommand(k),
                    'Media command',
                  ),
                ),
                const SizedBox(height: 16),
                GamepadHubCard(
                  status: gp,
                  isAndroidSender: widget.snapshot.local.osKind == .android,
                  isMacHost: widget.snapshot.local.osKind == .macos,
                  onSaveOjdToken: (name, token) =>
                      OjdAuthChannel.saveToken(name: name, token: token),
                  onClearOjdToken: OjdAuthChannel.clearToken,
                  onSelectProfile: (p) =>
                      _runGamepad(() => widget.client.setGamepadProfile(p)),
                  onSelectKbmPreset: (p) =>
                      _runGamepad(() => widget.client.setGamepadKbmPreset(p)),
                  onTestRumble: (peerHex, padId) => _sendAction(
                    () => widget.client.testGamepadRumble(
                      peerIdHex: peerHex,
                      padId: padId,
                    ),
                    'Rumble test',
                  ),
                  onOjdTokenUpdated: _load,
                ),
              ],
            ],
          ),
        ),
      ),
    );
  }
}
