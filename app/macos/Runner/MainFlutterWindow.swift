import Cocoa
import FlutterMacOS

class MainFlutterWindow: NSWindow, NSDraggingDestination {
  override func awakeFromNib() {
    // Register Keychain/TCC shims and bootstrap data_dir before Flutter launches Dart.
    CcBridge.registerAndBootstrap()
    let flutterViewController = FlutterViewController()
    let windowFrame = self.frame
    self.contentViewController = flutterViewController
    self.setFrame(windowFrame, display: true)

    RegisterGeneratedPlugins(registry: flutterViewController)
    CcFilePicker.shared.attach(messenger: flutterViewController.engine.binaryMessenger)
    CcOjdAuth.shared.attach(messenger: flutterViewController.engine.binaryMessenger)
    registerForDraggedTypes([.fileURL])

    super.awakeFromNib()
  }

  func draggingEntered(_ sender: NSDraggingInfo) -> NSDragOperation {
    sender.draggingPasteboard.canReadObject(forClasses: [NSURL.self], options: [.urlReadingFileURLsOnly: true])
      ? .copy
      : []
  }

  func performDragOperation(_ sender: NSDraggingInfo) -> Bool {
    guard let urls = sender.draggingPasteboard.readObjects(
      forClasses: [NSURL.self],
      options: [.urlReadingFileURLsOnly: true]
    ) as? [URL] else {
      return false
    }
    CcFilePicker.shared.notifyDroppedFiles(urls.map(\.path))
    return !urls.isEmpty
  }
}
