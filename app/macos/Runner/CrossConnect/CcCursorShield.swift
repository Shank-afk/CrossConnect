import AppKit
import CoreGraphics
import Darwin
import os

/// Hides and decouples the macOS cursor cleanly from the background during KVM capture.
///
/// Uses dynamic `SkyLight` `SetsCursorInBackground` (same approach as Deskflow, Synergy,
/// and Input Leap for direct-DMG apps under `ADR-014` / `ADR-018`) with zero Space switches,
/// zero window pop-ups, and zero menu-bar focus stealing. Falls back to a non-activating
/// `.screenSaver` panel only if `SkyLight` symbols are absent or reject the property.
final class CcCursorShield {
  static let shared = CcCursorShield()

  private static let log = Logger(subsystem: "com.crossconnect.app", category: "kvm")
  private static let bgProperty = "SetsCursorInBackground" as CFString

  private typealias CGSConnFn = @convention(c) () -> Int32
  private typealias CGSSetPropFn = @convention(c) (Int32, Int32, CFString, CFTypeRef) -> CGError

  private let skyLightHandle: UnsafeMutableRawPointer?
  private let connFn: CGSConnFn?
  private let setPropFn: CGSSetPropFn?

  private var panel: ShieldPanel?
  private var shieldView: ShieldView?
  private var savedCursorPos: CGPoint?
  private var isShown = false
  private var usingSkyLight = false
  private var didHideDisplayCursor = false
  private var didHideNSCursor = false

  private init() {
    let handle = dlopen("/System/Library/PrivateFrameworks/SkyLight.framework/SkyLight", RTLD_LAZY)
    skyLightHandle = handle
    if let handle {
      let cSym = dlsym(handle, "CGSMainConnectionID") ?? dlsym(handle, "_CGSDefaultConnection")
      let pSym = dlsym(handle, "CGSSetConnectionProperty")
      connFn = cSym.map { unsafeBitCast($0, to: CGSConnFn.self) }
      setPropFn = pSym.map { unsafeBitCast($0, to: CGSSetPropFn.self) }
    } else {
      connFn = nil
      setPropFn = nil
    }
  }

  /// Hides the local cursor, decouples hardware motion, and parks the pointer at screen
  /// center (away from Hot Corners, Dock, Menu Bar, and right-edge Notification Center).
  /// Caller MUST invoke on the main thread and only when `CGEventTap` is active.
  func show() {
    guard !isShown else { return }
    isShown = true
    savedCursorPos = CGEvent(source: nil)?.location

    let skyErr = setBackgroundCursorProperty(true)
    if skyErr == .success {
      usingSkyLight = true
    } else {
      usingSkyLight = false
      showFallbackPanel()
    }

    let mainBounds = CGDisplayBounds(CGMainDisplayID())
    let assocErr = CGAssociateMouseAndMouseCursorPosition(boolean_t(0))
    let warpErr = CGWarpMouseCursorPosition(CGPoint(x: mainBounds.midX, y: mainBounds.midY))
    let hideErr = CGDisplayHideCursor(CGMainDisplayID())
    didHideDisplayCursor = (hideErr == .success)

    Self.log.notice(
      "shield show sky=\(self.usingSkyLight, privacy: .public) skyErr=\(skyErr.rawValue, privacy: .public) appActive=\(NSApp.isActive, privacy: .public) assoc=\(assocErr.rawValue, privacy: .public) warp=\(warpErr.rawValue, privacy: .public) hide=\(hideErr.rawValue, privacy: .public)"
    )
  }

  /// Restores pointer visibility, position, hardware association, and background cursor state.
  /// Safe to call repeatedly on the main thread.
  func hide() {
    let wasShown = isShown
    isShown = false
    if didHideNSCursor {
      didHideNSCursor = false
      NSCursor.unhide()
    }
    if let panel {
      panel.resignKey()
      panel.orderOut(nil)
      NSCursor.arrow.set()
    }
    if didHideDisplayCursor {
      didHideDisplayCursor = false
      CGDisplayShowCursor(CGMainDisplayID())
    }
    if usingSkyLight {
      usingSkyLight = false
      _ = setBackgroundCursorProperty(false)
    }
    if let restore = savedCursorPos {
      savedCursorPos = nil
      CGWarpMouseCursorPosition(restore)
    }
    CGAssociateMouseAndMouseCursorPosition(boolean_t(1))
    if wasShown {
      Self.log.notice("shield hide complete")
    }
  }

  private func setBackgroundCursorProperty(_ enabled: Bool) -> CGError {
    guard let connFn, let setPropFn else { return .failure }
    let cid = connFn()
    guard cid != 0 else { return .failure }
    return setPropFn(cid, cid, Self.bgProperty, enabled ? kCFBooleanTrue : kCFBooleanFalse)
  }

  private func showFallbackPanel() {
    let frames = NSScreen.screens.map(\.frame)
    let unionFrame = frames.first.map { first in frames.dropFirst().reduce(first) { $0.union($1) } }
      ?? {
        let b = CGDisplayBounds(CGMainDisplayID())
        return NSRect(x: b.origin.x, y: b.origin.y, width: b.width, height: b.height)
      }()
    let p = panel ?? createPanel(frame: unionFrame)
    panel = p
    p.setFrame(unionFrame, display: true)
    shieldView?.frame = NSRect(origin: .zero, size: unionFrame.size)
    p.orderFrontRegardless()
    p.makeKeyAndOrderFront(nil)
    if let view = shieldView {
      p.invalidateCursorRects(for: view)
      view.applyBlankCursor()
    }
    NSCursor.hide()
    didHideNSCursor = true
  }

  private func createPanel(frame: NSRect) -> ShieldPanel {
    let p = ShieldPanel(
      contentRect: frame,
      styleMask: [.borderless, .nonactivatingPanel],
      backing: .buffered,
      defer: false
    )
    p.level = .screenSaver
    p.collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary, .stationary, .ignoresCycle]
    p.isOpaque = false
    p.hasShadow = false
    p.backgroundColor = NSColor(white: 0, alpha: 0.004)
    p.ignoresMouseEvents = false
    p.isMovable = false
    p.hidesOnDeactivate = false
    p.animationBehavior = .none
    p.becomesKeyOnlyIfNeeded = false
    let view = ShieldView(frame: NSRect(origin: .zero, size: frame.size))
    view.autoresizingMask = [.width, .height]
    p.contentView = view
    shieldView = view
    return p
  }
}

private final class ShieldPanel: NSPanel {
  override var canBecomeKey: Bool { true }
  override var canBecomeMain: Bool { false }
}

private final class ShieldView: NSView {
  private let blankCursor: NSCursor = {
    let img = NSImage(size: NSSize(width: 1, height: 1))
    img.lockFocus()
    NSColor.clear.setFill()
    NSRect(x: 0, y: 0, width: 1, height: 1).fill()
    img.unlockFocus()
    return NSCursor(image: img, hotSpot: .zero)
  }()

  override func resetCursorRects() {
    super.resetCursorRects()
    addCursorRect(bounds, cursor: blankCursor)
  }

  func applyBlankCursor() {
    blankCursor.set()
  }
}
