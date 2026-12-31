import 'package:crossconnect_app/src/rust/api.dart' as frb_api;
import 'package:crossconnect_app/src/rust/api_types_phase3.dart';
import 'package:crossconnect_app/src/rust/frb_generated.dart';

/// Thin Phase 3 control-plane facade for Audio Output & Sync and Gamepad Hub.
abstract class Phase3Client {
  Future<AudioHubStatusDto> getAudioHubStatus();
  Future<AudioHubStatusDto> setAudioOutputs({
    required bool localEnabled,
    required List<String> targetPeerHexes,
  });
  Future<AudioHubStatusDto> setAudioPeerTrim({
    required String peerIdHex,
    required int trimMs,
  });
  Future<AudioHubStatusDto> setAudioSyncDelay(int delayMs);
  Future<AudioHubStatusDto> setAudioSourcePin({
    String? peerIdHex,
    required bool pinned,
  });
  Future<void> sendMediaCommand(String key);
  Future<GamepadHubStatusDto> getGamepadHubStatus();
  Future<GamepadHubStatusDto> setGamepadProfile(String profile);
  Future<GamepadHubStatusDto> setGamepadKbmPreset(String preset);
  Future<void> testGamepadRumble({
    required String peerIdHex,
    required int padId,
  });
}

class FrbPhase3Client implements Phase3Client {
  const FrbPhase3Client();

  void _checkReady() {
    if (!RustLib.instance.initialized) {
      throw StateError('CrossConnect runtime is not initialized yet.');
    }
  }

  @override
  Future<AudioHubStatusDto> getAudioHubStatus() async {
    _checkReady();
    return frb_api.getAudioHubStatus();
  }

  @override
  Future<AudioHubStatusDto> setAudioOutputs({
    required bool localEnabled,
    required List<String> targetPeerHexes,
  }) async {
    _checkReady();
    return frb_api.setAudioOutputs(
      localEnabled: localEnabled,
      targetPeerHexes: targetPeerHexes,
    );
  }

  @override
  Future<AudioHubStatusDto> setAudioPeerTrim({
    required String peerIdHex,
    required int trimMs,
  }) async {
    _checkReady();
    return frb_api.setAudioPeerTrim(peerIdHex: peerIdHex, trimMs: trimMs);
  }

  @override
  Future<AudioHubStatusDto> setAudioSyncDelay(int delayMs) async {
    _checkReady();
    return frb_api.setAudioSyncDelay(delayMs: delayMs);
  }

  @override
  Future<AudioHubStatusDto> setAudioSourcePin({
    String? peerIdHex,
    required bool pinned,
  }) async {
    _checkReady();
    return frb_api.setAudioSourcePin(peerIdHex: peerIdHex, pinned: pinned);
  }

  @override
  Future<void> sendMediaCommand(String key) async {
    _checkReady();
    await frb_api.sendMediaCommand(key: key);
  }

  @override
  Future<GamepadHubStatusDto> getGamepadHubStatus() async {
    _checkReady();
    return frb_api.getGamepadHubStatus();
  }

  @override
  Future<GamepadHubStatusDto> setGamepadProfile(String profile) async {
    _checkReady();
    return frb_api.setGamepadProfile(profile: profile);
  }

  @override
  Future<GamepadHubStatusDto> setGamepadKbmPreset(String preset) async {
    _checkReady();
    return frb_api.setGamepadKbmPreset(preset: preset);
  }

  @override
  Future<void> testGamepadRumble({
    required String peerIdHex,
    required int padId,
  }) async {
    _checkReady();
    await frb_api.testGamepadRumble(peerIdHex: peerIdHex, padId: padId);
  }
}
