import AVFoundation
import AppKit
import ApplicationServices
import CoreGraphics
import Foundation

/// Read-only macOS TCC readiness probes and System Settings deep links.
///
/// Never calls prompting APIs (`kAXTrustedCheckOptionPrompt`, `CGRequestListenEventAccess`,
/// or `CGRequestScreenCaptureAccess`) on launch.
final class CcPermissions {
  static let shared = CcPermissions()

  private init() {}

  /// Returns a compact `id=status;id=status` UTF-8 string consumed by Rust `cc-core`.
  func snapshotCompact() -> String {
    let accessibility = AXIsProcessTrusted() ? "granted" : "denied"
    let inputMonitoring: String
    if #available(macOS 10.15, *) {
      inputMonitoring = CGPreflightListenEventAccess() ? "granted" : "denied"
    } else {
      inputMonitoring = "not_required"
    }
    let screenRecording: String
    if #available(macOS 10.15, *) {
      screenRecording = CGPreflightScreenCaptureAccess() ? "granted" : "denied"
    } else {
      screenRecording = "not_required"
    }
    // macOS provides no non-prompting read-only Local Network TCC preflight API.
    let localNetwork = "not_determined"
    let camera: String
    switch AVCaptureDevice.authorizationStatus(for: .video) {
    case .authorized:
      camera = "granted"
    case .denied, .restricted:
      camera = "denied"
    case .notDetermined:
      camera = "not_determined"
    @unknown default:
      camera = "not_determined"
    }
    return [
      "local_network=\(localNetwork)",
      "camera=\(camera)",
      "accessibility=\(accessibility)",
      "input_monitoring=\(inputMonitoring)",
      "screen_recording=\(screenRecording)",
    ].joined(separator: ";")
  }

  /// Opens the exact macOS System Settings privacy pane for `targetId`.
  func openSettings(targetId: String) -> Int32 {
    let pane: String
    switch targetId {
    case "local_network":
      pane = "Privacy_LocalNetwork"
    case "camera":
      pane = "Privacy_Camera"
    case "accessibility":
      pane = "Privacy_Accessibility"
    case "input_monitoring":
      pane = "Privacy_ListenEvent"
    case "screen_recording":
      pane = "Privacy_ScreenCapture"
    default:
      return -1
    }
    guard
      let url = URL(
        string: "x-apple.systempreferences:com.apple.preference.security?\(pane)"
      )
    else {
      return -2
    }
    if Thread.isMainThread {
      return NSWorkspace.shared.open(url) ? 0 : -3
    }
    var opened = false
    DispatchQueue.main.sync {
      opened = NSWorkspace.shared.open(url)
    }
    return opened ? 0 : -3
  }
}
