import AppKit
import FlutterMacOS

/// Native macOS file/folder picker & drag-and-drop bridge (zero third-party plugins).
final class CcFilePicker {
  static let shared = CcFilePicker()
  static let channelName = "com.crossconnect/files"

  private var channel: FlutterMethodChannel?

  private init() {}

  func attach(messenger: FlutterBinaryMessenger) {
    let ch = FlutterMethodChannel(name: Self.channelName, binaryMessenger: messenger)
    ch.setMethodCallHandler { [weak self] call, result in
      guard let self else {
        result(nil)
        return
      }
      switch call.method {
      case "pickFile":
        result(self.openPanel(chooseDirectories: false))
      case "pickDirectory":
        result(self.openPanel(chooseDirectories: true))
      default:
        result(FlutterMethodNotImplemented)
      }
    }
    self.channel = ch
  }

  func notifyDroppedFiles(_ paths: [String]) {
    guard !paths.isEmpty else { return }
    DispatchQueue.main.async { [weak self] in
      self?.channel?.invokeMethod("onDroppedFiles", arguments: paths)
    }
  }

  private func openPanel(chooseDirectories: Bool) -> String? {
    let panel = NSOpenPanel()
    panel.canChooseFiles = !chooseDirectories
    panel.canChooseDirectories = chooseDirectories
    panel.allowsMultipleSelection = false
    panel.canCreateDirectories = chooseDirectories
    panel.prompt = chooseDirectories ? "Select Folder" : "Select File"
    return panel.runModal() == .OK ? panel.url?.path : nil
  }
}
