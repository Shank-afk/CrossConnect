import FlutterMacOS
import Foundation
import Security

private typealias CcAudioTapStartFn = @convention(c) (UnsafeMutableRawPointer?, Bool) -> Int32
private typealias CcAudioTapStopFn = @convention(c) (UnsafeMutableRawPointer?) -> Int32
private typealias CcAudioPassthroughFn = @convention(c) (UnsafeMutableRawPointer?, Bool, UInt32) -> Int32
private typealias CcMediaKeyFn = @convention(c) (UnsafeMutableRawPointer?, UInt8) -> Int32
private typealias CcKbmPadStateFn = @convention(c) (
  UnsafeMutableRawPointer?, UInt8, UInt32, Int16, Int16, Int16, Int16, UInt8, UInt8
) -> Int32
private typealias CcKbmPresetFn = @convention(c) (UnsafeMutableRawPointer?, UInt8) -> Int32

@_silgen_name("cc_platform_register_audio_loopback")
private func cc_platform_register_audio_loopback(
  _ startFn: CcAudioTapStartFn?,
  _ stopFn: CcAudioTapStopFn?,
  _ passthroughFn: CcAudioPassthroughFn?,
  _ ctx: UnsafeMutableRawPointer?
) -> Int32

@_silgen_name("cc_platform_register_media_key_sink")
private func cc_platform_register_media_key_sink(
  _ injectFn: CcMediaKeyFn?,
  _ ctx: UnsafeMutableRawPointer?
) -> Int32

@_silgen_name("cc_platform_register_gamepad_kbm")
private func cc_platform_register_gamepad_kbm(
  _ stateFn: CcKbmPadStateFn?,
  _ presetFn: CcKbmPresetFn?,
  _ ctx: UnsafeMutableRawPointer?
) -> Int32

@_silgen_name("cc_core_push_loopback_pcm")
private func cc_core_push_loopback_pcm(_ ptr: UnsafePointer<UInt8>?, _ len: Int)

@_silgen_name("cc_platform_set_ojd_token")
private func cc_platform_set_ojd_token(
  _ namePtr: UnsafePointer<CChar>?,
  _ tokenPtr: UnsafePointer<CChar>?
) -> Int32

private func audioStartCb(_ ctx: UnsafeMutableRawPointer?, _ muteOriginal: Bool) -> Int32 {
  CcAudioTap.shared.start(muteOriginal: muteOriginal) { data in
    data.withUnsafeBytes { raw in
      cc_core_push_loopback_pcm(raw.bindMemory(to: UInt8.self).baseAddress, data.count)
    }
  }
}

private func audioStopCb(_ ctx: UnsafeMutableRawPointer?) -> Int32 {
  CcAudioTap.shared.stop()
}

private func audioPassthroughCb(_ ctx: UnsafeMutableRawPointer?, _ enabled: Bool, _ delayMs: UInt32) -> Int32 {
  CcAudioTap.shared.setLocalPassthrough(enabled: enabled, delayMs: delayMs)
}

private func mediaKeyCb(_ ctx: UnsafeMutableRawPointer?, _ keyCode: UInt8) -> Int32 {
  CcMediaControl.inject(keyCode: keyCode)
}

private func kbmPadStateCb(
  _ ctx: UnsafeMutableRawPointer?,
  _ padId: UInt8,
  _ buttons: UInt32,
  _ lx: Int16,
  _ ly: Int16,
  _ rx: Int16,
  _ ry: Int16,
  _ lt: UInt8,
  _ rt: UInt8
) -> Int32 {
  CcGamepadKbm.shared.updateState(padId: padId, buttons: buttons, lx: lx, ly: ly, rx: rx, ry: ry, lt: lt, rt: rt)
}

private func kbmPresetCb(_ ctx: UnsafeMutableRawPointer?, _ presetId: UInt8) -> Int32 {
  CcGamepadKbm.shared.setPreset(presetId)
}

/// Registers Phase 3 macOS audio loopback, media key, and gamepad fallback shims.
enum CcBridgePhase3 {
  static func register() {
    let aRc = cc_platform_register_audio_loopback(audioStartCb, audioStopCb, audioPassthroughCb, nil)
    if aRc != 0 {
      NSLog("[CrossConnect] cc_platform_register_audio_loopback returned %d", aRc)
    }
    let mRc = cc_platform_register_media_key_sink(mediaKeyCb, nil)
    if mRc != 0 {
      NSLog("[CrossConnect] cc_platform_register_media_key_sink returned %d", mRc)
    }
    let gRc = cc_platform_register_gamepad_kbm(kbmPadStateCb, kbmPresetCb, nil)
    if gRc != 0 {
      NSLog("[CrossConnect] cc_platform_register_gamepad_kbm returned %d", gRc)
    }
    CcOjdAuth.shared.restoreIntoCore()
  }

  static func shutdown() {
    _ = CcAudioTap.shared.stop()
    CcGamepadKbm.shared.releaseAll()
  }
}

/// Keychain-backed OpenJoystickDriver token store and MethodChannel bridge (never logs secrets).
final class CcOjdAuth {
  static let shared = CcOjdAuth()
  static let channelName = "com.crossconnect/ojd_auth"

  private let service = "com.crossconnect.ojd-token"
  private let account = "endpoint_token"
  private var channel: FlutterMethodChannel?

  private init() {}

  func attach(messenger: FlutterBinaryMessenger) {
    let ch = FlutterMethodChannel(name: Self.channelName, binaryMessenger: messenger)
    ch.setMethodCallHandler { [weak self] call, result in
      guard let self else { result(nil); return }
      switch call.method {
      case "saveToken":
        guard
          let args = call.arguments as? [String: Any],
          let name = (args["name"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines),
          let token = (args["token"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines),
          !name.isEmpty, !token.isEmpty
        else {
          result(FlutterError(code: "INVALID_ARGS", message: "Token name and value are required.", details: nil))
          return
        }
        let saveRc = self.saveToKeychain(name: name, token: token)
        guard saveRc == errSecSuccess else {
          result(FlutterError(code: "KEYCHAIN_ERROR", message: "Keychain save failed (\(saveRc)).", details: nil))
          return
        }
        let probeRc = self.pushToCore(name: name, token: token)
        result(probeRc)
      case "clearToken":
        self.deleteFromKeychain()
        _ = cc_platform_set_ojd_token(nil, nil)
        result(true)
      case "hasToken":
        result(self.loadFromKeychain() != nil)
      default:
        result(FlutterMethodNotImplemented)
      }
    }
    channel = ch
  }

  func restoreIntoCore() {
    guard let saved = loadFromKeychain() else { return }
    _ = pushToCore(name: saved.name, token: saved.token)
  }

  private func pushToCore(name: String, token: String) -> Int32 {
    name.withCString { nPtr in
      token.withCString { tPtr in
        cc_platform_set_ojd_token(nPtr, tPtr)
      }
    }
  }

  private func saveToKeychain(name: String, token: String) -> OSStatus {
    let payload: [String: String] = ["name": name, "token": token]
    guard let data = try? JSONSerialization.data(withJSONObject: payload) else {
      return errSecInternalError
    }
    let match: [String: Any] = [
      kSecClass as String: kSecClassGenericPassword,
      kSecAttrService as String: service,
      kSecAttrAccount as String: account,
    ]
    let updateStatus = SecItemUpdate(match as CFDictionary, [kSecValueData as String: data] as CFDictionary)
    if updateStatus == errSecSuccess { return errSecSuccess }
    if updateStatus != errSecItemNotFound { return updateStatus }
    var add = match
    add[kSecValueData as String] = data
    add[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
    let addStatus = SecItemAdd(add as CFDictionary, nil)
    if addStatus == errSecMissingEntitlement {
      add.removeValue(forKey: kSecAttrAccessible as String)
      return SecItemAdd(add as CFDictionary, nil)
    }
    return addStatus
  }

  private func loadFromKeychain() -> (name: String, token: String)? {
    let query: [String: Any] = [
      kSecClass as String: kSecClassGenericPassword,
      kSecAttrService as String: service,
      kSecAttrAccount as String: account,
      kSecReturnData as String: true,
      kSecMatchLimit as String: kSecMatchLimitOne,
    ]
    var item: CFTypeRef?
    guard SecItemCopyMatching(query as CFDictionary, &item) == errSecSuccess,
          let data = item as? Data,
          let obj = (try? JSONSerialization.jsonObject(with: data)) as? [String: String],
          let name = obj["name"], let token = obj["token"], !name.isEmpty, !token.isEmpty
    else { return nil }
    return (name, token)
  }

  private func deleteFromKeychain() {
    let query: [String: Any] = [
      kSecClass as String: kSecClassGenericPassword,
      kSecAttrService as String: service,
      kSecAttrAccount as String: account,
    ]
    SecItemDelete(query as CFDictionary)
  }
}
