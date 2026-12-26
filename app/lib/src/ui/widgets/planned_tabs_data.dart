import 'package:crossconnect_app/src/ui/planned_tab.dart';
import 'package:material_ui/material_ui.dart';

/// Clearly labeled placeholder tabs for Phase 2-5 surfaces.
const kvmDisplayPlannedTab = PlannedTab(
  title: 'KVM & Display',
  subtitle: 'Bidirectional local control and zero-copy TextureRegistry screen sharing.',
  items: [
    PlannedFeatureItem(
      icon: Icons.keyboard,
      name: 'KVM Edge-Crossing & Hotkey',
      phase: 2,
      description:
          'Keyboard and mouse sharing with USB HID normalization, dwell delay, '
          'Cmd↔Ctrl remapping, and local panic hotkey (Ctrl+Alt+Shift+Esc).',
    ),
    PlannedFeatureItem(
      icon: Icons.cast,
      name: 'Mirror & Extend Display',
      phase: 4,
      description:
          'Any-to-any hardware H.264 Mirror and Extend via CVPixelBuffer (macOS) '
          'and SurfaceProducer (Android).',
    ),
  ],
);

const peripheralHubPlannedTab = PlannedTab(
  title: 'Peripheral Hub',
  subtitle: 'Bridges Bluetooth peripherals from Android → other connected devices only.',
  items: [
    PlannedFeatureItem(
      icon: Icons.headphones,
      name: 'TWS Audio Out',
      phase: 3,
      description:
          'Desktop loopback → Opus over QUIC datagrams → Android AAudio/Oboe '
          'with active-source switching and 1-click Pin.',
    ),
    PlannedFeatureItem(
      icon: Icons.sports_esports,
      name: 'Gamepad Bridge & Rumble',
      phase: 3,
      description:
          'Low-latency Android MotionEvent/KeyEvent datagrams (< 5 ms LAN) with '
          'reliable rumble back-channel.',
    ),
    PlannedFeatureItem(
      icon: Icons.mic,
      name: 'Opt-in TWS Mic Call Mode & BT KB/Mouse',
      phase: 5,
      description:
          'Opt-in microphone forwarding and reverse Bluetooth keyboard/mouse KVM, '
          'plus optional Shizuku Pro Mode.',
    ),
  ],
);

const filesHistoryPlannedTab = PlannedTab(
  title: 'Files, Clipboard & History',
  subtitle: 'Local-only storage browsing, clipboard sync, and 21-day Mesh Session log.',
  items: [
    PlannedFeatureItem(
      icon: Icons.folder_copy_outlined,
      name: 'Remote File Manager',
      phase: 2,
      description:
          'Full user storage browsing (blocking .ssh/.env/Keychain by default), '
          'QUIC range preview, and chunked resumable transfers.',
    ),
    PlannedFeatureItem(
      icon: Icons.content_paste,
      name: 'Seamless Clipboard Sync',
      phase: 2,
      description:
          'Skips concealed password-manager entries. Android 10+ background text '
          'copy requires optional Shizuku Pro Mode (Phase 5).',
    ),
    PlannedFeatureItem(
      icon: Icons.history,
      name: '21-Day Mesh Session History',
      phase: 2,
      description:
          'Parameterized SQLite transfer log synced across Own devices only, with '
          'automatic 21-day expiry and scoped Clear.',
    ),
  ],
);
