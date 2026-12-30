import 'package:crossconnect_app/src/rust/api_types_phase2.dart';
import 'package:crossconnect_app/src/state/models.dart';
import 'package:crossconnect_app/src/state/phase2_client.dart';
import 'package:crossconnect_app/src/ui/widgets/status_badge.dart';
import 'package:material_ui/material_ui.dart';

/// Phase 2 KVM controls (`macOS ↔ Android`) + honest Phase 4 Display placeholder.
class KvmScreen extends StatefulWidget {
  const KvmScreen({
    super.key,
    required this.client,
    required this.snapshot,
    required this.onOpenPermissionSettings,
  });

  final Phase2Client client;
  final CcRuntimeSnapshot snapshot;
  final Future<void> Function(String targetId) onOpenPermissionSettings;

  @override
  State<KvmScreen> createState() => _KvmScreenState();
}

class _KvmScreenState extends State<KvmScreen> {
  KvmStatusDto? _status;
  String _peerHex = '';
  String _edge = 'right';
  double _dwellMs = 180;
  double _deadzonePx = 24;
  String? _error;

  @override
  void initState() {
    super.initState();
    _load();
  }

  Future<void> _load() async {
    try {
      final st = await widget.client.getKvmStatus();
      if (!mounted) return;
      setState(() {
        _status = st;
        _peerHex = st.layout.targetPeerHex.isNotEmpty
            ? st.layout.targetPeerHex
            : (widget.snapshot.paired.firstOrNull?.peerIdHex ?? '');
        _edge = st.layout.edge;
        _dwellMs = st.layout.dwellMs.toDouble();
        _deadzonePx = st.layout.cornerDeadzonePx.toDouble();
        _error = null;
      });
    } catch (err) {
      if (mounted) setState(() => _error = '$err');
    }
  }

  Future<void> _save() async {
    try {
      await widget.client.saveKvmLayout(
        KvmLayoutDto(
          targetPeerHex: _peerHex,
          edge: _edge,
          dwellMs: _dwellMs.round(),
          cornerDeadzonePx: _deadzonePx.round(),
          toggleHotkey: _status?.layout.toggleHotkey ?? 'Ctrl+Alt+Tab',
        ),
      );
      await _load();
      if (mounted) {
        ScaffoldMessenger.of(context)
            .showSnackBar(const SnackBar(content: Text('KVM settings saved')));
      }
    } catch (err) {
      if (mounted) setState(() => _error = '$err');
    }
  }

  @override
  Widget build(BuildContext context) {
    final st = _status;
    final permIds = const [
      'accessibility',
      'input_monitoring',
      'android_accessibility',
    ];
    final relevantPerms = widget.snapshot.permissions.items
        .where((p) => permIds.contains(p.id))
        .toList();
    final controlling = st?.controllingPeerHex != null;

    return SingleChildScrollView(
      padding: const EdgeInsets.all(20),
      child: Center(
        child: ConstrainedBox(
          constraints: const BoxConstraints(maxWidth: 680),
          child: Column(
            crossAxisAlignment: .stretch,
            children: [
              Semantics(
                header: true,
                child: Text(
                  'KVM & Display',
                  style: Theme.of(context).textTheme.headlineSmall,
                ),
              ),
              const SizedBox(height: 6),
              const Text(
                'Direct Native ↔ Rust input sharing (USB HID normalized). '
                'Local panic hotkey: Ctrl+Alt+Shift+Esc.',
              ),
              const SizedBox(height: 12),
              if (_error != null)
                Padding(
                  padding: const EdgeInsets.only(bottom: 12),
                  child: StatusBadge(
                    icon: Icons.error_outline,
                    label: _error!,
                    tone: .error,
                  ),
                ),
              if (st?.lastNotice != null)
                Padding(
                  padding: const EdgeInsets.only(bottom: 12),
                  child: Semantics(
                    liveRegion: true,
                    child: StatusBadge(
                      icon: Icons.verified_user_outlined,
                      label: st!.lastNotice!,
                      tone: .info,
                    ),
                  ),
                ),
              Card(
                child: Padding(
                  padding: const EdgeInsets.all(16),
                  child: Column(
                    crossAxisAlignment: .start,
                    children: [
                      DropdownButton<String>(
                        value:
                            widget.snapshot.paired.any(
                              (p) => p.peerIdHex == _peerHex,
                            )
                            ? _peerHex
                            : null,
                        hint: const Text('Select target device'),
                        items: [
                          for (final p in widget.snapshot.paired)
                            DropdownMenuItem(
                              value: p.peerIdHex,
                              child: Text(
                                '${p.displayName} (${p.state == .online ? "Online" : "Offline"})',
                              ),
                            ),
                        ],
                        onChanged: (v) {
                          if (v != null) setState(() => _peerHex = v);
                        },
                      ),
                      const SizedBox(height: 12),
                      SegmentedButton<String>(
                        segments: const [
                          ButtonSegment(value: 'left', label: Text('Left')),
                          ButtonSegment(value: 'right', label: Text('Right')),
                          ButtonSegment(value: 'top', label: Text('Top')),
                          ButtonSegment(value: 'bottom', label: Text('Bottom')),
                        ],
                        selected: {_edge},
                        onSelectionChanged: (sel) =>
                            setState(() => _edge = sel.first),
                      ),
                      const SizedBox(height: 12),
                      Text('Edge dwell delay (saved): ${_dwellMs.round()} ms'),
                      Slider(
                        min: 80,
                        max: 500,
                        divisions: 21,
                        value: _dwellMs,
                        semanticFormatterCallback: (v) =>
                            '${v.round()} milliseconds',
                        onChanged: (v) => setState(() => _dwellMs = v),
                      ),
                      Text(
                        'Corner dead-zone (saved): ${_deadzonePx.round()} px',
                      ),
                      Slider(
                        min: 0,
                        max: 96,
                        divisions: 12,
                        value: _deadzonePx,
                        semanticFormatterCallback: (v) => '${v.round()} pixels',
                        onChanged: (v) => setState(() => _deadzonePx = v),
                      ),
                      const SizedBox(height: 4),
                      const Text(
                        'Edge crossing active on macOS (dwell at chosen edge, '
                        'push back or press Ctrl+Alt+Shift+Esc / Ctrl+Alt+Tab to reclaim).',
                      ),
                      const SizedBox(height: 8),
                      Wrap(
                        spacing: 8,
                        runSpacing: 8,
                        children: [
                          FilledButton.icon(
                            onPressed: _save,
                            icon: const Icon(Icons.save_outlined),
                            label: const Text('Save Layout'),
                          ),
                          OutlinedButton.icon(
                            onPressed:
                                _peerHex.isEmpty ||
                                    (widget.snapshot.permissions.platform ==
                                            'android' &&
                                        !controlling)
                                ? null
                                : () async {
                                    try {
                                      await widget.client.setKvmFocus(
                                        controlling ? null : _peerHex,
                                      );
                                      await _load();
                                    } catch (err) {
                                      if (mounted) {
                                        setState(() => _error = '$err');
                                      }
                                    }
                                  },
                            icon: Icon(
                              controlling
                                  ? Icons.keyboard_return
                                  : Icons.mouse_outlined,
                            ),
                            label: Text(
                              controlling
                                  ? 'Reclaim Local Control'
                                  : 'Control Selected Device',
                            ),
                          ),
                        ],
                      ),
                    ],
                  ),
                ),
              ),
              const SizedBox(height: 12),
              for (final perm in relevantPerms)
                Card(
                  margin: const EdgeInsets.only(bottom: 8),
                  child: ListTile(
                    leading: const Icon(Icons.security),
                    title: Text(perm.label),
                    subtitle: Text(perm.explanation),
                    trailing: TextButton(
                      onPressed: () => widget.onOpenPermissionSettings(perm.id),
                      child: const Text('Settings'),
                    ),
                  ),
                ),
              const Card(
                margin: EdgeInsets.only(bottom: 8),
                child: ListTile(
                  leading: Icon(Icons.info_outline),
                  title: Text('Android App-only KVM note'),
                  subtitle: Text(
                    'Displays a virtual pointer overlay and sends taps, scrolls, '
                    'and text via AccessibilityService. Raw HID game/hover '
                    'injection lands in Phase 5 Shizuku Pro Mode.',
                  ),
                ),
              ),
              const Card(
                child: ListTile(
                  leading: Icon(Icons.cast),
                  title: Text('Mirror & Extend Display'),
                  subtitle: Text(
                    'Any-to-any hardware H.264 Mirror & Extend via TextureRegistry.',
                  ),
                  trailing: StatusBadge(
                    icon: Icons.schedule,
                    label: 'Planned · Phase 4',
                    tone: .neutral,
                  ),
                ),
              ),
            ],
          ),
        ),
      ),
    );
  }
}
