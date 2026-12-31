import 'package:crossconnect_app/src/rust/api_types_phase3.dart';
import 'package:crossconnect_app/src/ui/widgets/status_badge.dart';
import 'package:material_ui/material_ui.dart';

/// Multi-device synchronized audio output selector, sync delay, per-device trim,
/// active-source pin, call-ducking indicator, and media transport controls.
class AudioHubCard extends StatefulWidget {
  const AudioHubCard({
    super.key,
    required this.status,
    required this.onToggleOutput,
    required this.onChangeSyncDelay,
    required this.onChangePeerTrim,
    required this.onTogglePin,
    required this.onMediaCommand,
    this.isAndroidReceiver = false,
  });

  final AudioHubStatusDto status;
  final void Function(AudioOutputTargetDto target, bool selected)
  onToggleOutput;
  final ValueChanged<int> onChangeSyncDelay;
  final void Function(String peerIdHex, int trimMs) onChangePeerTrim;
  final void Function(String? peerIdHex, bool pinned) onTogglePin;
  final ValueChanged<String> onMediaCommand;
  final bool isAndroidReceiver;

  @override
  State<AudioHubCard> createState() => _AudioHubCardState();
}

class _AudioHubCardState extends State<AudioHubCard> {
  double? _draggingSyncMs;
  final Map<String, double> _draggingTrimMs = {};

  @override
  Widget build(BuildContext context) {
    final status = widget.status;
    final textTheme = Theme.of(context).textTheme;
    final hasRemoteTargets = status.targets.any((t) => !t.isLocal);
    final isAndroidReceiver = widget.isAndroidReceiver;
    final activeSource = status.activeSourcePeerHex;
    final shownDelay = (_draggingSyncMs ?? status.syncDelayMs.toDouble()).clamp(
      60.0,
      250.0,
    );

    return Card(
      child: Padding(
        padding: const EdgeInsets.all(16),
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
                    'Audio Output & Sync',
                    style: textTheme.titleMedium,
                  ),
                ),
                StatusBadge(
                  icon: status.streaming
                      ? Icons.graphic_eq
                      : Icons.volume_up_outlined,
                  label: status.streaming
                      ? 'Synced Output Active'
                      : 'Local Only',
                  tone: status.streaming ? .success : .neutral,
                ),
              ],
            ),
            const SizedBox(height: 6),
            Text(
              isAndroidReceiver
                  ? 'Receiver mode: toggle output speakers and sync delay from your Mac.'
                  : 'Select one or multiple devices to play system audio simultaneously. '
                        'When only this device is selected, audio capture stops completely.',
              style: textTheme.bodySmall,
            ),
            if (status.ducked) ...[
              const SizedBox(height: 10),
              StatusBadge(
                icon: Icons.phone_in_talk,
                label: 'Call ducking active (${status.duckingPercent}%)',
                tone: .warning,
              ),
            ],
            const SizedBox(height: 12),
            for (final t in status.targets) ...[
              _OutputTargetTile(
                target: t,
                controlsEnabled: !isAndroidReceiver,
                draggingTrim: _draggingTrimMs[t.id],
                onToggle: (v) => widget.onToggleOutput(t, v),
                onTrimDrag: (v) => setState(() => _draggingTrimMs[t.id] = v),
                onTrimCommit: (v) {
                  setState(() => _draggingTrimMs.remove(t.id));
                  widget.onChangePeerTrim(t.id, v.round());
                },
              ),
              const Divider(height: 12),
            ],
            if (!hasRemoteTargets)
              const Padding(
                padding: EdgeInsets.symmetric(vertical: 6),
                child: Text(
                  'Pair a device with Audio & Gamepad allowed to enable multi-device playback.',
                ),
              ),
            const SizedBox(height: 6),
            Wrap(
              alignment: .spaceBetween,
              spacing: 8,
              runSpacing: 4,
              children: [
                Text('Shared sync delay', style: textTheme.labelLarge),
                Text('${shownDelay.round()} ms', style: textTheme.labelLarge),
              ],
            ),
            Semantics(
              label: 'Shared sync delay in milliseconds',
              value: '${shownDelay.round()} milliseconds',
              child: Slider(
                value: shownDelay,
                min: 60,
                max: 250,
                divisions: 19,
                label: '${shownDelay.round()} ms',
                onChanged: isAndroidReceiver
                    ? null
                    : (v) => setState(() => _draggingSyncMs = v),
                onChangeEnd: isAndroidReceiver
                    ? null
                    : (v) {
                        setState(() => _draggingSyncMs = null);
                        widget.onChangeSyncDelay(v.round());
                      },
              ),
            ),
            const SizedBox(height: 8),
            Wrap(
              spacing: 8,
              runSpacing: 8,
              crossAxisAlignment: .center,
              children: [
                if (activeSource != null)
                  Semantics(
                    button: true,
                    toggled: status.pinned,
                    label: status.pinned
                        ? 'Unpin active audio source'
                        : 'Pin active audio source',
                    child: FilterChip(
                      avatar: ExcludeSemantics(
                        child: Icon(
                          status.pinned
                              ? Icons.push_pin
                              : Icons.push_pin_outlined,
                          size: 16,
                        ),
                      ),
                      label: Text(
                        status.pinned ? 'Source pinned' : 'Pin active source',
                      ),
                      selected: status.pinned,
                      onSelected: (v) => widget.onTogglePin(activeSource, v),
                    ),
                  ),
                IconButton(
                  tooltip: 'Previous track',
                  onPressed: activeSource == null
                      ? null
                      : () => widget.onMediaCommand('prev'),
                  icon: const Icon(Icons.skip_previous),
                ),
                IconButton.filledTonal(
                  tooltip: 'Play or pause',
                  onPressed: activeSource == null
                      ? null
                      : () => widget.onMediaCommand('play_pause'),
                  icon: const Icon(Icons.play_arrow),
                ),
                IconButton(
                  tooltip: 'Next track',
                  onPressed: activeSource == null
                      ? null
                      : () => widget.onMediaCommand('next'),
                  icon: const Icon(Icons.skip_next),
                ),
              ],
            ),
          ],
        ),
      ),
    );
  }
}

class _OutputTargetTile extends StatelessWidget {
  const _OutputTargetTile({
    required this.target,
    required this.controlsEnabled,
    required this.draggingTrim,
    required this.onToggle,
    required this.onTrimDrag,
    required this.onTrimCommit,
  });

  final AudioOutputTargetDto target;
  final bool controlsEnabled;
  final double? draggingTrim;
  final ValueChanged<bool> onToggle;
  final ValueChanged<double> onTrimDrag;
  final ValueChanged<double> onTrimCommit;

  @override
  Widget build(BuildContext context) {
    final textTheme = Theme.of(context).textTheme;
    final canSelect = controlsEnabled && (target.isLocal || target.online);
    final shownTrim = (draggingTrim ?? target.trimMs.toDouble()).clamp(
      -100.0,
      150.0,
    );
    final trimRound = shownTrim.round();
    final metrics = <String>[
      if (target.isLocal) 'Local speaker',
      if (!target.isLocal && !target.online) 'Offline',
      if (target.estimatedRttMs != null) 'RTT ${target.estimatedRttMs} ms',
      if (target.clockOffsetMs != null)
        'Offset ${target.clockOffsetMs! >= 0 ? '+' : ''}${target.clockOffsetMs} ms',
    ];

    return Column(
      crossAxisAlignment: .stretch,
      children: [
        Semantics(
          toggled: target.selected,
          enabled: canSelect,
          label: 'Audio output ${target.label}',
          child: SwitchListTile(
            contentPadding: EdgeInsets.zero,
            secondary: ExcludeSemantics(
              child: Icon(target.isLocal ? Icons.speaker : Icons.headphones),
            ),
            title: Text(target.label, softWrap: true),
            subtitle: metrics.isEmpty
                ? null
                : Text(metrics.join(' · '), softWrap: true),
            value: target.selected,
            onChanged: canSelect ? onToggle : null,
          ),
        ),
        if (!target.isLocal && target.selected) ...[
          Padding(
            padding: const EdgeInsets.only(left: 12, right: 4),
            child: Wrap(
              alignment: .spaceBetween,
              spacing: 8,
              children: [
                Text('Trim (Bluetooth/TWS offset)', style: textTheme.bodySmall),
                Text(
                  '${trimRound >= 0 ? '+' : ''}$trimRound ms',
                  style: textTheme.bodySmall,
                ),
              ],
            ),
          ),
          Semantics(
            label: 'Per-device audio trim for ${target.label}',
            value: '$trimRound milliseconds',
            child: Slider(
              value: shownTrim,
              min: -100,
              max: 150,
              divisions: 50,
              label: '$trimRound ms',
              onChanged: controlsEnabled ? onTrimDrag : null,
              onChangeEnd: controlsEnabled ? onTrimCommit : null,
            ),
          ),
        ],
      ],
    );
  }
}
