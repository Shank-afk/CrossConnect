import AppKit
import CoreGraphics
import Foundation

/// Posts macOS NX system media key events (`MediaSessionCommand` from TWS earbuds / tablet).
enum CcMediaControl {
  private static let nxPlay: Int32 = 16
  private static let nxNext: Int32 = 17
  private static let nxPrev: Int32 = 18
  private static let nxVolUp: Int32 = 0
  private static let nxVolDown: Int32 = 1

  static func inject(keyCode: UInt8) -> Int32 {
    let nxKey: Int32
    switch keyCode {
    case 1: nxKey = nxPlay
    case 2: nxKey = nxNext
    case 3: nxKey = nxPrev
    case 4: return 0 // Avoid toggling playback when a remote Stop arrives while paused.
    case 5: nxKey = nxVolUp
    case 6: nxKey = nxVolDown
    default: return -1
    }
    postNxKey(nxKey, down: true)
    postNxKey(nxKey, down: false)
    return 0
  }

  private static func postNxKey(_ key: Int32, down: Bool) {
    let flags = NSEvent.ModifierFlags(rawValue: down ? 0xA00 : 0xB00)
    let data1 = Int((key << 16) | (down ? 0xA00 : 0xB00))
    guard let ev = NSEvent.otherEvent(
      with: .systemDefined,
      location: .zero,
      modifierFlags: flags,
      timestamp: 0,
      windowNumber: 0,
      context: nil,
      subtype: 8,
      data1: data1,
      data2: -1
    ) else { return }
    ev.cgEvent?.post(tap: .cghidEventTap)
  }
}
