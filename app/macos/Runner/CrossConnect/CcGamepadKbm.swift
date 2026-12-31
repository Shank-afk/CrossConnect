import Foundation

/// Zero-driver macOS KB/M gamepad fallback (`ADR-011` / `ADR-020`) used automatically
/// whenever OpenJoystickDriver is absent or ungranted.
final class CcGamepadKbm {
  static let shared = CcGamepadKbm()

  private let lock = NSLock()
  private var presetId: UInt8 = 0 // 0 = wasd_mouse, 1 = arrow_action
  private var pressedKeys = Set<UInt16>()
  private var leftBtnDown = false
  private var rightBtnDown = false

  private init() {}

  func setPreset(_ preset: UInt8) -> Int32 {
    releaseAll()
    lock.lock()
    presetId = preset == 1 ? 1 : 0
    lock.unlock()
    return 0
  }

  func updateState(
    padId: UInt8,
    buttons: UInt32,
    lx: Int16,
    ly: Int16,
    rx: Int16,
    ry: Int16,
    lt: UInt8,
    rt: UInt8
  ) -> Int32 {
    _ = padId
    lock.lock()
    let preset = presetId
    lock.unlock()

    var desired = Set<UInt16>()
    let thresh: Int16 = 11_000
    if preset == 0 {
      // WASD + Mouse
      if ly < -thresh || (buttons & (1 << 11)) != 0 { desired.insert(0x1A) } // W / Up
      if ly > thresh || (buttons & (1 << 12)) != 0 { desired.insert(0x16) }  // S / Down
      if lx < -thresh || (buttons & (1 << 13)) != 0 { desired.insert(0x04) } // A / Left
      if lx > thresh || (buttons & (1 << 14)) != 0 { desired.insert(0x07) }  // D / Right
      if (buttons & (1 << 0)) != 0 { desired.insert(0x2C) } // A btn -> Space
      if (buttons & (1 << 1)) != 0 { desired.insert(0xE0) } // B btn -> Ctrl
      if (buttons & (1 << 2)) != 0 { desired.insert(0x15) } // X btn -> R
      if (buttons & (1 << 3)) != 0 { desired.insert(0x08) } // Y btn -> E
      if (buttons & (1 << 7)) != 0 { desired.insert(0x29) } // Start -> Esc
      let dx = abs(Int(rx)) > 4_000 ? Int16(clamping: Int(rx) / 2_400) : 0
      let dy = abs(Int(ry)) > 4_000 ? Int16(clamping: Int(ry) / 2_400) : 0
      let activeBtns: UInt8 = (rt > 100 ? 1 : 0) | (lt > 100 ? 2 : 0)
      if dx != 0 || dy != 0 {
        _ = CcInputShim.shared.injectMouseDelta(dx: dx, dy: dy, sx: 0, sy: 0, buttons: activeBtns)
      }
      syncMouseButtons(left: rt > 100, right: lt > 100)
    } else {
      // Arrow + Action
      if ly < -thresh || (buttons & (1 << 11)) != 0 { desired.insert(0x52) } // Up
      if ly > thresh || (buttons & (1 << 12)) != 0 { desired.insert(0x51) }  // Down
      if lx < -thresh || (buttons & (1 << 13)) != 0 { desired.insert(0x50) } // Left
      if lx > thresh || (buttons & (1 << 14)) != 0 { desired.insert(0x4F) } // Right
      if (buttons & (1 << 0)) != 0 { desired.insert(0x2C) } // A -> Space
      if (buttons & (1 << 1)) != 0 { desired.insert(0x28) } // B -> Enter
      if (buttons & (1 << 2)) != 0 { desired.insert(0x1D) } // X -> Z
      if (buttons & (1 << 3)) != 0 { desired.insert(0x1B) } // Y -> X
      if (buttons & (1 << 7)) != 0 { desired.insert(0x29) } // Start -> Esc
    }
    syncKeys(desired)
    return 0
  }

  func releaseAll() {
    lock.lock()
    let prev = pressedKeys
    pressedKeys.removeAll()
    let l = leftBtnDown
    let r = rightBtnDown
    leftBtnDown = false
    rightBtnDown = false
    lock.unlock()
    for usage in prev {
      _ = CcInputShim.shared.injectKey(page: 0x07, usageId: usage, pressed: false, mask: 0)
    }
    if l { _ = CcInputShim.shared.injectMouseButton(button: 1, pressed: false) }
    if r { _ = CcInputShim.shared.injectMouseButton(button: 2, pressed: false) }
  }

  private func syncKeys(_ desired: Set<UInt16>) {
    lock.lock()
    let toRelease = pressedKeys.subtracting(desired)
    let toPress = desired.subtracting(pressedKeys)
    pressedKeys = desired
    lock.unlock()
    for usage in toRelease {
      _ = CcInputShim.shared.injectKey(page: 0x07, usageId: usage, pressed: false, mask: 0)
    }
    for usage in toPress {
      _ = CcInputShim.shared.injectKey(page: 0x07, usageId: usage, pressed: true, mask: 0)
    }
  }

  private func syncMouseButtons(left: Bool, right: Bool) {
    lock.lock()
    let lChanged = left != leftBtnDown
    let rChanged = right != rightBtnDown
    leftBtnDown = left
    rightBtnDown = right
    lock.unlock()
    if lChanged { _ = CcInputShim.shared.injectMouseButton(button: 1, pressed: left) }
    if rChanged { _ = CcInputShim.shared.injectMouseButton(button: 2, pressed: right) }
  }
}
