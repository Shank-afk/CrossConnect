import Carbon.HIToolbox
import CoreGraphics
import Foundation

/// Bidirectional macOS `CGKeyCode` <-> USB HID Usage Page `0x07` translation.
enum CcHidMap {
  private static let pairs: [(CGKeyCode, UInt16)] = [
    (CGKeyCode(kVK_ANSI_A), 0x04), (CGKeyCode(kVK_ANSI_B), 0x05),
    (CGKeyCode(kVK_ANSI_C), 0x06), (CGKeyCode(kVK_ANSI_D), 0x07),
    (CGKeyCode(kVK_ANSI_E), 0x08), (CGKeyCode(kVK_ANSI_F), 0x09),
    (CGKeyCode(kVK_ANSI_G), 0x0A), (CGKeyCode(kVK_ANSI_H), 0x0B),
    (CGKeyCode(kVK_ANSI_I), 0x0C), (CGKeyCode(kVK_ANSI_J), 0x0D),
    (CGKeyCode(kVK_ANSI_K), 0x0E), (CGKeyCode(kVK_ANSI_L), 0x0F),
    (CGKeyCode(kVK_ANSI_M), 0x10), (CGKeyCode(kVK_ANSI_N), 0x11),
    (CGKeyCode(kVK_ANSI_O), 0x12), (CGKeyCode(kVK_ANSI_P), 0x13),
    (CGKeyCode(kVK_ANSI_Q), 0x14), (CGKeyCode(kVK_ANSI_R), 0x15),
    (CGKeyCode(kVK_ANSI_S), 0x16), (CGKeyCode(kVK_ANSI_T), 0x17),
    (CGKeyCode(kVK_ANSI_U), 0x18), (CGKeyCode(kVK_ANSI_V), 0x19),
    (CGKeyCode(kVK_ANSI_W), 0x1A), (CGKeyCode(kVK_ANSI_X), 0x1B),
    (CGKeyCode(kVK_ANSI_Y), 0x1C), (CGKeyCode(kVK_ANSI_Z), 0x1D),
    (CGKeyCode(kVK_ANSI_1), 0x1E), (CGKeyCode(kVK_ANSI_2), 0x1F),
    (CGKeyCode(kVK_ANSI_3), 0x20), (CGKeyCode(kVK_ANSI_4), 0x21),
    (CGKeyCode(kVK_ANSI_5), 0x22), (CGKeyCode(kVK_ANSI_6), 0x23),
    (CGKeyCode(kVK_ANSI_7), 0x24), (CGKeyCode(kVK_ANSI_8), 0x25),
    (CGKeyCode(kVK_ANSI_9), 0x26), (CGKeyCode(kVK_ANSI_0), 0x27),
    (CGKeyCode(kVK_Return), 0x28), (CGKeyCode(kVK_Escape), 0x29),
    (CGKeyCode(kVK_Delete), 0x2A), (CGKeyCode(kVK_Tab), 0x2B),
    (CGKeyCode(kVK_Space), 0x2C), (CGKeyCode(kVK_ANSI_Minus), 0x2D),
    (CGKeyCode(kVK_ANSI_Equal), 0x2E), (CGKeyCode(kVK_ANSI_LeftBracket), 0x2F),
    (CGKeyCode(kVK_ANSI_RightBracket), 0x30), (CGKeyCode(kVK_ANSI_Backslash), 0x31),
    (CGKeyCode(kVK_ANSI_Semicolon), 0x33), (CGKeyCode(kVK_ANSI_Quote), 0x34),
    (CGKeyCode(kVK_ANSI_Grave), 0x35), (CGKeyCode(kVK_ANSI_Comma), 0x36),
    (CGKeyCode(kVK_ANSI_Period), 0x37), (CGKeyCode(kVK_ANSI_Slash), 0x38),
    (CGKeyCode(kVK_F1), 0x3A), (CGKeyCode(kVK_F2), 0x3B),
    (CGKeyCode(kVK_F3), 0x3C), (CGKeyCode(kVK_F4), 0x3D),
    (CGKeyCode(kVK_F5), 0x3E), (CGKeyCode(kVK_F6), 0x3F),
    (CGKeyCode(kVK_F7), 0x40), (CGKeyCode(kVK_F8), 0x41),
    (CGKeyCode(kVK_F9), 0x42), (CGKeyCode(kVK_F10), 0x43),
    (CGKeyCode(kVK_F11), 0x44), (CGKeyCode(kVK_F12), 0x45),
    (CGKeyCode(kVK_RightArrow), 0x4F), (CGKeyCode(kVK_LeftArrow), 0x50),
    (CGKeyCode(kVK_DownArrow), 0x51), (CGKeyCode(kVK_UpArrow), 0x52),
    (CGKeyCode(kVK_Control), 0xE0), (CGKeyCode(kVK_Shift), 0xE1),
    (CGKeyCode(kVK_Option), 0xE2), (CGKeyCode(kVK_Command), 0xE3),
    (CGKeyCode(kVK_RightControl), 0xE4), (CGKeyCode(kVK_RightShift), 0xE5),
    (CGKeyCode(kVK_RightOption), 0xE6), (CGKeyCode(kVK_RightCommand), 0xE7),
    (CGKeyCode(kVK_CapsLock), 0x39),
  ]

  private static let cgToHidMap: [CGKeyCode: UInt16] = Dictionary(uniqueKeysWithValues: pairs)
  private static let hidToCgMap: [UInt16: CGKeyCode] = Dictionary(
    uniqueKeysWithValues: pairs.map { ($0.1, $0.0) }
  )

  static func cgToHid(_ keyCode: CGKeyCode) -> UInt16 {
    cgToHidMap[keyCode] ?? 0
  }

  static func hidToCg(_ usageId: UInt16) -> CGKeyCode? {
    hidToCgMap[usageId]
  }

  static func modifiersMask(from flags: CGEventFlags) -> UInt8 {
    var mask: UInt8 = 0
    if flags.contains(.maskControl) { mask |= 1 << 0 }
    if flags.contains(.maskShift) { mask |= 1 << 1 }
    if flags.contains(.maskAlternate) { mask |= 1 << 2 }
    if flags.contains(.maskCommand) { mask |= 1 << 3 }
    return mask
  }
}
