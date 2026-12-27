import 'package:flutter/services.dart';

/// Thin platform-channel wrapper for Android `cc://pair/v1` deep links
/// (Google Lens / system camera redirect) and Foreground Service restart.
class CrossConnectHostChannel {
  CrossConnectHostChannel._();

  static const MethodChannel _channel = MethodChannel('com.crossconnect/host');

  /// Validates that an external URI is strictly a bounded CrossConnect v1 pair URI.
  static bool isValidPairUri(String raw) {
    final trimmed = raw.trim();
    return trimmed.startsWith('cc://pair/v1?') &&
        trimmed.length > 'cc://pair/v1?'.length &&
        trimmed.length <= 2048;
  }

  /// Registers a listener for live `cc://pair/v1?...` intents while the app is open.
  static void setPairUriHandler(void Function(String uri) onUri) {
    _channel.setMethodCallHandler((call) async {
      if (call.method == 'onPairUri' && call.arguments is String) {
        final raw = call.arguments as String;
        if (isValidPairUri(raw)) {
          onUri(raw.trim());
        }
      }
    });
  }

  /// Clears any registered live deep-link callback.
  static void clearHandler() {
    _channel.setMethodCallHandler(null);
  }

  /// Marks the Dart listener ready and returns any buffered `cc://pair/v1?...` URI.
  static Future<String?> markHostReadyAndTakePendingPairUri() async {
    try {
      final raw = await _channel.invokeMethod<String>('markHostReady');
      if (raw != null && isValidPairUri(raw)) {
        return raw.trim();
      }
      return null;
    } on MissingPluginException {
      return null;
    } on PlatformException {
      return null;
    }
  }

  /// Returns and clears any cold-launch `cc://pair/v1?...` pairing URI.
  static Future<String?> takePendingPairUri() async {
    try {
      final raw = await _channel.invokeMethod<String>('takePendingPairUri');
      if (raw != null && isValidPairUri(raw)) {
        return raw.trim();
      }
      return null;
    } on MissingPluginException {
      return null;
    } on PlatformException {
      return null;
    }
  }

  /// Asks Android to restart and rebind `CrossConnectService` after `ACTION_DISCONNECT`.
  static Future<void> restartServiceIfSupported() async {
    try {
      await _channel.invokeMethod<void>('restartService');
    } on MissingPluginException {
      // macOS / widget tests run without an Android Foreground Service.
    } on PlatformException {
      // Fall back to in-process runtime initialization error handling.
    }
  }
}
