import Foundation
import Security

/// macOS Keychain-backed `SecretStore` for the 32-byte Ed25519 identity private seed.
///
/// Uses `kSecClassGenericPassword` with `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`.
/// `kSecUseDataProtectionKeychain: true` is intentionally NOT enabled for unsigned local
/// debug `.app` builds (it triggers `-34018 errSecMissingEntitlement` without a Team ID /
/// `keychain-access-groups` entitlement); enable it during signed-DMG release packaging.
final class CcKeychain {
  static let shared = CcKeychain()

  private let service = "com.crossconnect.identity"
  private let account = "ed25519_seed"

  private init() {}

  /// Loads the 32-byte identity seed. Returns `0` found, `1` missing, `< 0` error.
  func loadSeed(into outPtr: UnsafeMutablePointer<UInt8>?, length: Int) -> Int32 {
    guard let outPtr, length == 32 else { return -2 }

    let query: [String: Any] = [
      kSecClass as String: kSecClassGenericPassword,
      kSecAttrService as String: service,
      kSecAttrAccount as String: account,
      kSecReturnData as String: true,
      kSecMatchLimit as String: kSecMatchLimitOne,
    ]
    var item: CFTypeRef?
    let status = SecItemCopyMatching(query as CFDictionary, &item)
    if status == errSecItemNotFound {
      return 1
    }
    guard status == errSecSuccess, let data = item as? Data, data.count == 32 else {
      return status == errSecSuccess ? -3 : status
    }
    // `SecItemCopyMatching` returns an immutable CoreFoundation `CFData` bridged to `Data`.
    // Copy into a uniquely owned mutable buffer so we never rely on COW mutation to zero it.
    var copy = [UInt8](repeating: 0, count: 32)
    defer {
      for idx in copy.indices {
        copy[idx] = 0
      }
    }
    data.copyBytes(to: &copy, count: 32)
    for idx in 0..<32 {
      outPtr[idx] = copy[idx]
    }
    return 0
  }

  /// Persists the 32-byte identity seed. Returns `0` on success.
  func saveSeed(from seedPtr: UnsafePointer<UInt8>?, length: Int) -> Int32 {
    guard let seedPtr, length == 32 else { return -2 }
    var bytes = [UInt8](repeating: 0, count: 32)
    defer {
      for idx in bytes.indices {
        bytes[idx] = 0
      }
    }
    for idx in 0..<32 {
      bytes[idx] = seedPtr[idx]
    }

    return bytes.withUnsafeMutableBufferPointer { buffer -> Int32 in
      guard
        let base = buffer.baseAddress,
        let secretData = CFDataCreateWithBytesNoCopy(
          kCFAllocatorDefault,
          base,
          32,
          kCFAllocatorNull
        )
      else {
        return -4
      }
      let matchQuery: [String: Any] = [
        kSecClass as String: kSecClassGenericPassword,
        kSecAttrService as String: service,
        kSecAttrAccount as String: account,
      ]
      let updateAttrs: [String: Any] = [
        kSecValueData as String: secretData,
      ]
      let updateStatus = SecItemUpdate(matchQuery as CFDictionary, updateAttrs as CFDictionary)
      if updateStatus == errSecSuccess {
        return 0
      }
      if updateStatus != errSecItemNotFound {
        return updateStatus
      }

      var addAttrs: [String: Any] = [
        kSecClass as String: kSecClassGenericPassword,
        kSecAttrService as String: service,
        kSecAttrAccount as String: account,
        kSecValueData as String: secretData,
        kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
      ]
      let addStatus = SecItemAdd(addAttrs as CFDictionary, nil)
      if addStatus == errSecMissingEntitlement {
        // Ad-hoc/unsigned local dev builds fall back to standard login Keychain.
        addAttrs.removeValue(forKey: kSecAttrAccessible as String)
        return SecItemAdd(addAttrs as CFDictionary, nil)
      }
      return addStatus
    }
  }

  /// Removes the stored identity seed. Returns `0` on success (or if already absent).
  func deleteSeed() -> Int32 {
    return deleteData(service: service, account: account)
  }

  /// Shared Keychain generic-password helpers (reused by `CcOjdAuth` to avoid duplication).
  func saveData(service: String, account: String, data: Data) -> OSStatus {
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
      // Ad-hoc/unsigned local dev builds fall back to standard login Keychain.
      add.removeValue(forKey: kSecAttrAccessible as String)
      return SecItemAdd(add as CFDictionary, nil)
    }
    return addStatus
  }

  func loadData(service: String, account: String) -> (OSStatus, Data?) {
    let query: [String: Any] = [
      kSecClass as String: kSecClassGenericPassword,
      kSecAttrService as String: service,
      kSecAttrAccount as String: account,
      kSecReturnData as String: true,
      kSecMatchLimit as String: kSecMatchLimitOne,
    ]
    var item: CFTypeRef?
    let status = SecItemCopyMatching(query as CFDictionary, &item)
    return (status, item as? Data)
  }

  func deleteData(service: String, account: String) -> Int32 {
    let query: [String: Any] = [
      kSecClass as String: kSecClassGenericPassword,
      kSecAttrService as String: service,
      kSecAttrAccount as String: account,
    ]
    let status = SecItemDelete(query as CFDictionary)
    if status == errSecSuccess || status == errSecItemNotFound {
      return 0
    }
    return status
  }
}
