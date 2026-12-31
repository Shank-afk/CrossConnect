import Foundation

private typealias CcSecretLoadFn = @convention(c) (
  UnsafeMutableRawPointer?, UnsafeMutablePointer<UInt8>?, Int
) -> Int32
private typealias CcSecretSaveFn = @convention(c) (
  UnsafeMutableRawPointer?, UnsafePointer<UInt8>?, Int
) -> Int32
private typealias CcSecretDeleteFn = @convention(c) (UnsafeMutableRawPointer?) -> Int32

private typealias CcPermSnapshotFn = @convention(c) (
  UnsafeMutableRawPointer?
) -> UnsafeMutablePointer<CChar>?
private typealias CcPermFreeFn = @convention(c) (UnsafeMutablePointer<CChar>?) -> Void
private typealias CcPermOpenSettingsFn = @convention(c) (
  UnsafeMutableRawPointer?, UnsafePointer<CChar>?
) -> Int32

@_silgen_name("cc_platform_register_secret_store")
private func cc_platform_register_secret_store(
  _ load: CcSecretLoadFn?,
  _ save: CcSecretSaveFn?,
  _ delete: CcSecretDeleteFn?,
  _ ctx: UnsafeMutableRawPointer?
) -> Int32

@_silgen_name("cc_platform_register_permission_probe")
private func cc_platform_register_permission_probe(
  _ snapshot: CcPermSnapshotFn?,
  _ freeStr: CcPermFreeFn?,
  _ openSettings: CcPermOpenSettingsFn?,
  _ ctx: UnsafeMutableRawPointer?
) -> Int32

@_silgen_name("cc_core_bootstrap_host")
private func cc_core_bootstrap_host(
  _ dataDir: UnsafePointer<CChar>?,
  _ displayName: UnsafePointer<CChar>?
) -> Int32

@_silgen_name("cc_core_shutdown")
private func cc_core_shutdown() -> Void

private func loadSeedCallback(
  _ ctx: UnsafeMutableRawPointer?,
  _ outPtr: UnsafeMutablePointer<UInt8>?,
  _ outLen: Int
) -> Int32 {
  return CcKeychain.shared.loadSeed(into: outPtr, length: outLen)
}

private func saveSeedCallback(
  _ ctx: UnsafeMutableRawPointer?,
  _ seedPtr: UnsafePointer<UInt8>?,
  _ seedLen: Int
) -> Int32 {
  return CcKeychain.shared.saveSeed(from: seedPtr, length: seedLen)
}

private func deleteSeedCallback(_ ctx: UnsafeMutableRawPointer?) -> Int32 {
  return CcKeychain.shared.deleteSeed()
}

private func permSnapshotCallback(_ ctx: UnsafeMutableRawPointer?) -> UnsafeMutablePointer<CChar>? {
  let encoded = CcPermissions.shared.snapshotCompact()
  return strdup(encoded)
}

private func permFreeCallback(_ ptr: UnsafeMutablePointer<CChar>?) {
  guard let ptr else { return }
  free(ptr)
}

private func permOpenSettingsCallback(
  _ ctx: UnsafeMutableRawPointer?,
  _ targetPtr: UnsafePointer<CChar>?
) -> Int32 {
  guard let targetPtr else { return -1 }
  let targetId = String(cString: targetPtr)
  return CcPermissions.shared.openSettings(targetId: targetId)
}

/// Registers macOS Keychain and TCC readiness shims with the linked `cc-core` library.
enum CcBridge {
  private static var didBootstrap = false

  static func registerAndBootstrap() {
    guard !didBootstrap else { return }
    didBootstrap = true
    let secretRc = cc_platform_register_secret_store(
      loadSeedCallback,
      saveSeedCallback,
      deleteSeedCallback,
      nil
    )
    if secretRc != 0 {
      NSLog("[CrossConnect] cc_platform_register_secret_store returned %d", secretRc)
    }
    let permRc = cc_platform_register_permission_probe(
      permSnapshotCallback,
      permFreeCallback,
      permOpenSettingsCallback,
      nil
    )
    if permRc != 0 {
      NSLog("[CrossConnect] cc_platform_register_permission_probe returned %d", permRc)
    }
    let appSupport = FileManager.default
      .urls(for: .applicationSupportDirectory, in: .userDomainMask)
      .first?
      .appendingPathComponent("CrossConnect", isDirectory: true)
    let dataDir = appSupport?.path ?? (NSHomeDirectory() + "/Library/Application Support/CrossConnect")
    let hostName = Host.current().localizedName ?? "CrossConnect Mac"
    dataDir.withCString { dirPtr in
      hostName.withCString { namePtr in
        let bootRc = cc_core_bootstrap_host(dirPtr, namePtr)
        if bootRc != 0 {
          NSLog("[CrossConnect] cc_core_bootstrap_host returned %d", bootRc)
        }
      }
    }
    CcBridgePhase2.register()
    CcBridgePhase3.register()
  }

  static func shutdown() {
    guard didBootstrap else { return }
    CcBridgePhase3.shutdown()
    CcBridgePhase2.shutdown()
    cc_core_shutdown()
  }
}
