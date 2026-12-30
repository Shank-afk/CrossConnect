import ApplicationServices
import CoreGraphics
import Foundation

/// macOS `CGEventTap` capture & `CGEvent` injection shim (direct Swift <-> Rust hot path).
///
/// Strictly non-prompting: verifies TCC `AXIsProcessTrusted()` and
/// `CGPreflightListenEventAccess()` before enabling capture. Intercepts
/// `Ctrl+Alt+Shift+Esc` locally before any event crosses the wire.
final class CcInputShim {
  static let shared = CcInputShim()

  private let stateLock = NSLock()
  private var eventTap: CFMachPort?
  private var runLoopSource: CFRunLoopSource?
  private var heldKeys = Set<CGKeyCode>()
  private var heldButtons: UInt8 = 0
  private var lastModifiers: UInt8 = 0
  private var capturingRemote = false
  private var edgeTimer: Timer?
  private var edgeCode: UInt8 = 2
  private var edgeDwellMs: UInt16 = 180
  private var edgeDeadzonePx: UInt16 = 24
  private var edgeEnabled = false
  private var edgeDwellStart: Date?
  private var edgeCooldownUntil: Date = .distantPast
  private var virtualOffset: CGFloat = 0
  private var returnOvershoot: CGFloat = 0
  private var ignoreWarpMovesUntil: Date = .distantPast

  private init() {}

  func updateEdgeConfig(edge: UInt8, dwellMs: UInt16, deadzonePx: UInt16, enabled: Bool) {
    stateLock.lock()
    (edgeCode, edgeDwellMs, edgeDeadzonePx, edgeEnabled, edgeDwellStart) = (edge, dwellMs, deadzonePx, enabled, nil)
    stateLock.unlock()
    DispatchQueue.main.async { [weak self] in
      guard let self else { return }
      self.edgeTimer?.invalidate()
      self.edgeTimer = enabled ? Timer.scheduledTimer(withTimeInterval: 0.05, repeats: true) { [weak self] _ in
        self?.pollEdgeCrossing()
      } : nil
    }
  }

  private func pollEdgeCrossing() {
    stateLock.lock()
    let active = edgeEnabled && !capturingRemote
    let edge = edgeCode
    let dwell = Double(edgeDwellMs) / 1000.0
    let dz = CGFloat(edgeDeadzonePx)
    let cooling = Date() < edgeCooldownUntil
    stateLock.unlock()
    guard active, !cooling, let pos = CGEvent(source: nil)?.location else { return }
    let b = CGDisplayBounds(CGMainDisplayID())
    let atEdge: Bool = {
      switch edge {
      case 1: return pos.x <= b.minX + 2 && pos.y >= b.minY + dz && pos.y <= b.maxY - dz
      case 2: return pos.x >= b.maxX - 3 && pos.y >= b.minY + dz && pos.y <= b.maxY - dz
      case 3: return pos.y <= b.minY + 2 && pos.x >= b.minX + dz && pos.x <= b.maxX - dz
      case 4: return pos.y >= b.maxY - 3 && pos.x >= b.minX + dz && pos.x <= b.maxX - dz
      default: return false
      }
    }()
    if !atEdge {
      stateLock.lock(); edgeDwellStart = nil; stateLock.unlock()
      return
    }
    stateLock.lock()
    let start = edgeDwellStart ?? Date()
    edgeDwellStart = start
    let elapsed = Date().timeIntervalSince(start)
    let triggered = elapsed >= dwell
    if triggered {
      edgeDwellStart = nil
      edgeCooldownUntil = Date().addingTimeInterval(0.8)
    }
    stateLock.unlock()
    if triggered {
      NSLog("[CrossConnect] KVM edge crossing triggered (edge=%d)", edge)
      cc_core_edge_switch_to_target()
    }
  }

  private static func onMainSync<T>(_ block: () -> T) -> T {
    if Thread.isMainThread { return block() }
    return DispatchQueue.main.sync(execute: block)
  }

  /// Toggles remote capture. NEVER hides/decouples the cursor unless the tap is active.
  @discardableResult
  func setCapturingRemote(_ active: Bool) -> Bool {
    if active {
      let ok = Self.onMainSync { startTapIfAuthorized() }
      guard ok else {
        setCapturedFlag(false)
        Self.onMainSync { CcCursorShield.shared.hide() }
        return false
      }
      setCapturedFlag(true)
      stateLock.lock(); ignoreWarpMovesUntil = Date().addingTimeInterval(0.06); stateLock.unlock()
      Self.onMainSync { CcCursorShield.shared.show() }
      return true
    } else {
      setCapturedFlag(false)
      Self.onMainSync { CcCursorShield.shared.hide() }
      return true
    }
  }

  func stopAndRestore() {
    setCapturedFlag(false)
    Self.onMainSync {
      edgeTimer?.invalidate()
      edgeTimer = nil
      CcCursorShield.shared.hide()
      if let tap = eventTap {
        CGEvent.tapEnable(tap: tap, enable: false)
      }
      if let src = runLoopSource {
        CFRunLoopRemoveSource(CFRunLoopGetMain(), src, .commonModes)
      }
      runLoopSource = nil
      eventTap = nil
    }
    _ = releaseAll()
  }

  private func setCapturedFlag(_ active: Bool) {
    stateLock.lock()
    (capturingRemote, edgeDwellStart, virtualOffset, returnOvershoot) = (active, nil, 120, 0)
    if !active { (heldButtons, lastModifiers, edgeCooldownUntil) = (0, 0, Date().addingTimeInterval(0.8)) }
    stateLock.unlock()
  }

  private func isCapturing() -> Bool {
    stateLock.lock()
    defer { stateLock.unlock() }
    return capturingRemote
  }

  func injectKey(page: UInt16, usageId: UInt16, pressed: Bool, mask: UInt8) -> Int32 {
    guard page == 0x07, let code = CcHidMap.hidToCg(usageId) else { return 0 }
    guard let ev = CGEvent(keyboardEventSource: nil, virtualKey: code, keyDown: pressed) else {
      return -1
    }
    var flags = CGEventFlags()
    if (mask & (1 << 0)) != 0 || (mask & (1 << 4)) != 0 { flags.insert(.maskControl) }
    if (mask & (1 << 1)) != 0 || (mask & (1 << 5)) != 0 { flags.insert(.maskShift) }
    if (mask & (1 << 2)) != 0 || (mask & (1 << 6)) != 0 { flags.insert(.maskAlternate) }
    if (mask & (1 << 3)) != 0 || (mask & (1 << 7)) != 0 { flags.insert(.maskCommand) }
    ev.flags = flags
    ev.post(tap: .cghidEventTap)
    stateLock.lock()
    if pressed { heldKeys.insert(code) } else { heldKeys.remove(code) }
    stateLock.unlock()
    return 0
  }

  func injectMouseDelta(dx: Int16, dy: Int16, sx: Int16, sy: Int16, buttons: UInt8) -> Int32 {
    let cur = CGEvent(source: nil)?.location ?? .zero
    let next = CGPoint(x: cur.x + CGFloat(dx), y: cur.y + CGFloat(dy))
    let type: CGEventType = (buttons & 1) != 0 ? .leftMouseDragged : .mouseMoved
    if let ev = CGEvent(mouseEventSource: nil, mouseType: type, mouseCursorPosition: next, mouseButton: .left) {
      ev.post(tap: .cghidEventTap)
    }
    if sx != 0 || sy != 0 {
      if let scroll = CGEvent(
        scrollWheelEvent2Source: nil,
        units: .pixel,
        wheelCount: 2,
        wheel1: Int32(sy),
        wheel2: Int32(sx),
        wheel3: 0
      ) {
        scroll.post(tap: .cghidEventTap)
      }
    }
    return 0
  }

  func injectMouseAbs(xNorm: UInt16, yNorm: UInt16, displayIdx: UInt8, buttons: UInt8) -> Int32 {
    _ = displayIdx
    let bounds = CGDisplayBounds(CGMainDisplayID())
    let x = bounds.origin.x + (CGFloat(xNorm) / 65535.0) * bounds.width
    let y = bounds.origin.y + (CGFloat(yNorm) / 65535.0) * bounds.height
    let type: CGEventType = (buttons & 1) != 0 ? .leftMouseDragged : .mouseMoved
    guard let ev = CGEvent(
      mouseEventSource: nil,
      mouseType: type,
      mouseCursorPosition: CGPoint(x: x, y: y),
      mouseButton: .left
    ) else { return -1 }
    ev.post(tap: .cghidEventTap)
    return 0
  }

  func injectMouseButton(button: UInt8, pressed: Bool) -> Int32 {
    guard (1...3).contains(button) else { return -1 }
    let pos = CGEvent(source: nil)?.location ?? .zero
    let (type, cgBtn): (CGEventType, CGMouseButton) = {
      switch button {
      case 2: return (pressed ? .rightMouseDown : .rightMouseUp, .right)
      case 3: return (pressed ? .otherMouseDown : .otherMouseUp, .center)
      default: return (pressed ? .leftMouseDown : .leftMouseUp, .left)
      }
    }()
    guard let ev = CGEvent(mouseEventSource: nil, mouseType: type, mouseCursorPosition: pos, mouseButton: cgBtn) else {
      return -1
    }
    ev.post(tap: .cghidEventTap)
    let bit: UInt8 = 1 << (button - 1)
    stateLock.lock()
    if pressed { heldButtons |= bit } else { heldButtons &= ~bit }
    stateLock.unlock()
    return 0
  }

  func releaseAll() -> Int32 {
    stateLock.lock()
    let keys = Array(heldKeys)
    heldKeys.removeAll()
    let buttons = heldButtons
    heldButtons = 0
    stateLock.unlock()
    for code in keys {
      if let ev = CGEvent(keyboardEventSource: nil, virtualKey: code, keyDown: false) {
        ev.post(tap: .cghidEventTap)
      }
    }
    for b: UInt8 in 1...3 where (buttons & (1 << (b - 1))) != 0 {
      _ = injectMouseButton(button: b, pressed: false)
    }
    return 0
  }

  private func startTapIfAuthorized() -> Bool {
    guard AXIsProcessTrusted(), CGPreflightListenEventAccess() else { return false }
    if let existing = eventTap {
      CGEvent.tapEnable(tap: existing, enable: true)
      return true
    }
    var mask: CGEventMask =
      (1 << CGEventType.keyDown.rawValue)
      | (1 << CGEventType.keyUp.rawValue)
      | (1 << CGEventType.flagsChanged.rawValue)
      | (1 << CGEventType.mouseMoved.rawValue)
      | (1 << CGEventType.leftMouseDown.rawValue)
      | (1 << CGEventType.leftMouseUp.rawValue)
      | (1 << CGEventType.leftMouseDragged.rawValue)
      | (1 << CGEventType.rightMouseDown.rawValue)
      | (1 << CGEventType.rightMouseUp.rawValue)
      | (1 << CGEventType.rightMouseDragged.rawValue)
      | (1 << CGEventType.otherMouseDown.rawValue)
      | (1 << CGEventType.otherMouseUp.rawValue)
      | (1 << CGEventType.otherMouseDragged.rawValue)
      | (1 << CGEventType.scrollWheel.rawValue)
    // Swallow trackpad gesture events (rotate/begin/end/gesture/magnify/swipe/smartMagnify).
    for raw: UInt64 in [18, 19, 20, 29, 30, 31, 32] { mask |= (1 << raw) }
    let callback: CGEventTapCallBack = { _, type, event, _ in
      CcInputShim.shared.handleTapEvent(type: type, event: event)
    }
    guard let tap = CGEvent.tapCreate(
      tap: .cgSessionEventTap,
      place: .headInsertEventTap,
      options: .defaultTap,
      eventsOfInterest: mask,
      callback: callback,
      userInfo: nil
    ) else { return false }
    self.eventTap = tap
    let src = CFMachPortCreateRunLoopSource(kCFAllocatorDefault, tap, 0)
    self.runLoopSource = src
    CFRunLoopAddSource(CFRunLoopGetMain(), src, .commonModes)
    CGEvent.tapEnable(tap: tap, enable: true)
    return true
  }

  private func handleTapEvent(type: CGEventType, event: CGEvent) -> Unmanaged<CGEvent>? {
    if type == .tapDisabledByTimeout || type == .tapDisabledByUserInput {
      if let tap = eventTap { CGEvent.tapEnable(tap: tap, enable: true) }
      return Unmanaged.passUnretained(event)
    }
    guard isCapturing() else {
      return Unmanaged.passUnretained(event)
    }
    if [18, 19, 20, 29, 30, 31, 32].contains(type.rawValue) { return nil }
    if type == .flagsChanged {
      let code = CGKeyCode(event.getIntegerValueField(.keyboardEventKeycode))
      let usage = CcHidMap.cgToHid(code)
      let mask = CcHidMap.modifiersMask(from: event.flags)
      stateLock.lock(); let prev = lastModifiers; lastModifiers = mask; stateLock.unlock()
      if usage == 0x39 {
        cc_core_push_input_key(0x07, 0x39, true, mask)
      } else if usage != 0 {
        cc_core_push_input_key(0x07, usage, modifierBitPressed(usage: usage, prev: prev, next: mask), mask)
      }
      return nil
    }
    if type == .keyDown || type == .keyUp {
      let code = CGKeyCode(event.getIntegerValueField(.keyboardEventKeycode))
      let usage = CcHidMap.cgToHid(code)
      let mask = CcHidMap.modifiersMask(from: event.flags)
      let pressed = (type == .keyDown)
      let hasPanicMods = event.flags.contains([.maskControl, .maskAlternate, .maskShift])
      let isToggle = event.flags.contains([.maskControl, .maskAlternate]) && usage == 0x2B
      // Local panic hotkey (Ctrl+Alt+Shift+Esc) or toggle (Ctrl+Alt+Tab) stays local.
      if pressed && ((usage == 0x29 && (hasPanicMods || (mask & 0x07) == 0x07)) || isToggle) {
        NSLog("[CrossConnect] KVM local panic/toggle reclaimed control")
        setCapturingRemote(false)
        cc_core_trigger_local_panic()
        return nil
      }
      if usage != 0 {
        cc_core_push_input_key(0x07, usage, pressed, mask)
      }
      return nil
    }
    switch type {
    case .mouseMoved, .leftMouseDragged, .rightMouseDragged, .otherMouseDragged:
      let dx = Int16(clamping: event.getIntegerValueField(.mouseEventDeltaX))
      let dy = Int16(clamping: event.getIntegerValueField(.mouseEventDeltaY))
      stateLock.lock()
      if Date() < ignoreWarpMovesUntil && (abs(Int(dx)) > 200 || abs(Int(dy)) > 200) {
        stateLock.unlock()
        return nil
      }
      let buttons = heldButtons
      let edge = edgeCode
      var shouldReclaim = false
      if buttons == 0 {
        let intoRemote: CGFloat = (edge == 2 ? CGFloat(dx) : edge == 1 ? -CGFloat(dx) : edge == 3 ? -CGFloat(dy) : CGFloat(dy))
        virtualOffset = min(1600, virtualOffset + intoRemote)
        if virtualOffset <= 0 {
          returnOvershoot += -virtualOffset
          virtualOffset = 0
          shouldReclaim = returnOvershoot >= 160
        } else {
          returnOvershoot = 0
        }
      } else {
        returnOvershoot = 0
      }
      stateLock.unlock()
      if shouldReclaim {
        NSLog("[CrossConnect] KVM return-edge gesture reclaimed control")
        setCapturingRemote(false)
        cc_core_trigger_local_panic()
        return nil
      }
      cc_core_push_input_mouse_delta(dx, dy, 0, 0, buttons)
      return nil
    case .scrollWheel:
      // Let Android's native VelocityTracker/OverScroller drive inertial momentum.
      if event.getIntegerValueField(.scrollWheelEventMomentumPhase) != 0 { return nil }
      let isCont = event.getIntegerValueField(.scrollWheelEventIsContinuous) != 0
      let rawY = event.getIntegerValueField(isCont ? .scrollWheelEventPointDeltaAxis1 : .scrollWheelEventDeltaAxis1)
      let rawX = event.getIntegerValueField(isCont ? .scrollWheelEventPointDeltaAxis2 : .scrollWheelEventDeltaAxis2)
      let sy = Int16(clamping: isCont ? rawY : rawY * 16)
      let sx = Int16(clamping: isCont ? rawX : rawX * 16)
      if sx == 0 && sy == 0 { return nil }
      stateLock.lock(); let buttons = heldButtons; stateLock.unlock()
      cc_core_push_input_mouse_delta(0, 0, sx, sy, buttons)
      return nil
    case .leftMouseDown, .leftMouseUp:
      return forwardLocalButton(1, pressed: type == .leftMouseDown)
    case .rightMouseDown, .rightMouseUp:
      return forwardLocalButton(2, pressed: type == .rightMouseDown)
    case .otherMouseDown, .otherMouseUp:
      return forwardLocalButton(3, pressed: type == .otherMouseDown)
    default:
      return Unmanaged.passUnretained(event)
    }
  }

  private func forwardLocalButton(_ button: UInt8, pressed: Bool) -> Unmanaged<CGEvent>? {
    let bit: UInt8 = 1 << (button - 1)
    stateLock.lock()
    if pressed { heldButtons |= bit } else { heldButtons &= ~bit }
    stateLock.unlock()
    cc_core_push_input_mouse_button(button, pressed)
    return nil
  }

  private func modifierBitPressed(usage: UInt16, prev: UInt8, next: UInt8) -> Bool {
    let bit: UInt8
    switch usage {
    case 0xE0, 0xE4: bit = 1 << 0
    case 0xE1, 0xE5: bit = 1 << 1
    case 0xE2, 0xE6: bit = 1 << 2
    case 0xE3, 0xE7: bit = 1 << 3
    default: return next >= prev
    }
    return (next & bit) != 0
  }
}
