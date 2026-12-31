import 'package:flutter/services.dart';

/// Platform-channel bridge storing the optional OpenJoystickDriver endpoint token
/// strictly in macOS Keychain (never logged or saved in SQLite).
class OjdAuthChannel {
  OjdAuthChannel._();

  static const MethodChannel _channel = MethodChannel(
    'com.crossconnect/ojd_auth',
  );

  /// Saves `(name, token)` in Keychain and probes OJD immediately.
  /// Returns `0` (`NativeReady`), `1` (endpoint off/missing), or `2` (rejected).
  static Future<int?> saveToken({
    required String name,
    required String token,
  }) async {
    try {
      return await _channel.invokeMethod<int>('saveToken', {
        'name': name,
        'token': token,
      });
    } on MissingPluginException {
      return null;
    } on PlatformException catch (err) {
      throw Exception(err.message ?? err.code);
    }
  }

  /// Removes any saved OJD token from Keychain and clears in-memory credentials.
  static Future<void> clearToken() async {
    try {
      await _channel.invokeMethod<bool>('clearToken');
    } on MissingPluginException {
      return;
    }
  }

  /// Returns `true` when an OJD token is currently saved in macOS Keychain.
  static Future<bool> hasToken() async {
    try {
      return (await _channel.invokeMethod<bool>('hasToken')) ?? false;
    } on MissingPluginException {
      return false;
    }
  }
}
