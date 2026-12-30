import 'package:flutter/services.dart';

/// Thin platform-channel wrapper for native file/folder pickers (`NSOpenPanel` /
/// `ACTION_OPEN_DOCUMENT`) plus macOS drag-and-drop and Android Share intents.
class CrossConnectFilesChannel {
  CrossConnectFilesChannel._();

  static const MethodChannel _channel = MethodChannel('com.crossconnect/files');

  static void setDroppedFilesHandler(
    void Function(List<String> paths) onFiles,
  ) {
    _channel.setMethodCallHandler((call) async {
      if (call.method == 'onDroppedFiles' && call.arguments is List) {
        final paths = (call.arguments as List)
            .whereType<String>()
            .where((p) => p.trim().isNotEmpty)
            .toList();
        if (paths.isNotEmpty) {
          onFiles(paths);
        }
      }
    });
  }

  static void clearHandler() {
    _channel.setMethodCallHandler(null);
  }

  static Future<String?> pickFile() async {
    try {
      return await _channel.invokeMethod<String>('pickFile');
    } on MissingPluginException {
      return null;
    } on PlatformException {
      return null;
    }
  }

  static Future<String?> pickDirectory() async {
    try {
      return await _channel.invokeMethod<String>('pickDirectory');
    } on MissingPluginException {
      return null;
    } on PlatformException {
      return null;
    }
  }

  static Future<List<String>> takeSharedFiles() async {
    try {
      final raw = await _channel.invokeMethod<List<Object?>>('takeSharedFiles');
      return raw?.whereType<String>().toList() ?? const [];
    } on MissingPluginException {
      return const [];
    } on PlatformException {
      return const [];
    }
  }
}
