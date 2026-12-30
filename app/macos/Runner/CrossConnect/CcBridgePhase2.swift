import Foundation

private typealias CcClipReadNowFn = @convention(c) (UnsafeMutableRawPointer?) -> Int32
private typealias CcClipWriteFn = @convention(c) (
  UnsafeMutableRawPointer?, UnsafePointer<CChar>?, UnsafePointer<UInt8>?, Int
) -> Int32
private typealias CcInjectKeyFn = @convention(c) (
  UnsafeMutableRawPointer?, UInt16, UInt16, Bool, UInt8
) -> Int32
private typealias CcInjectMouseDeltaFn = @convention(c) (
  UnsafeMutableRawPointer?, Int16, Int16, Int16, Int16, UInt8
) -> Int32
private typealias CcInjectMouseAbsFn = @convention(c) (
  UnsafeMutableRawPointer?, UInt16, UInt16, UInt8, UInt8
) -> Int32
private typealias CcInjectMouseBtnFn = @convention(c) (
  UnsafeMutableRawPointer?, UInt8, Bool
) -> Int32
private typealias CcInjectReleaseAllFn = @convention(c) (UnsafeMutableRawPointer?) -> Int32
private typealias CcCaptureModeFn = @convention(c) (UnsafeMutableRawPointer?, Bool) -> Int32
private typealias CcEdgeConfigFn = @convention(c) (
  UnsafeMutableRawPointer?, UInt8, UInt16, UInt16, Bool
) -> Void

@_silgen_name("cc_platform_register_edge_config")
private func cc_platform_register_edge_config(
  _ cb: CcEdgeConfigFn?,
  _ ctx: UnsafeMutableRawPointer?
) -> Int32

@_silgen_name("cc_core_edge_switch_to_target")
func cc_core_edge_switch_to_target()

@_silgen_name("cc_platform_register_clipboard")
private func cc_platform_register_clipboard(
  _ bgTextSupported: Bool,
  _ readNow: CcClipReadNowFn?,
  _ write: CcClipWriteFn?,
  _ ctx: UnsafeMutableRawPointer?
) -> Int32

@_silgen_name("cc_platform_register_input_inject")
private func cc_platform_register_input_inject(
  _ key: CcInjectKeyFn?,
  _ mouseDelta: CcInjectMouseDeltaFn?,
  _ mouseAbs: CcInjectMouseAbsFn?,
  _ mouseBtn: CcInjectMouseBtnFn?,
  _ releaseAll: CcInjectReleaseAllFn?,
  _ ctx: UnsafeMutableRawPointer?
) -> Int32

@_silgen_name("cc_platform_register_capture_mode")
private func cc_platform_register_capture_mode(
  _ cb: CcCaptureModeFn?,
  _ ctx: UnsafeMutableRawPointer?
) -> Int32

@_silgen_name("cc_core_push_clipboard_item")
private func cc_core_push_clipboard_item(
  _ mimePtr: UnsafePointer<CChar>?,
  _ dataPtr: UnsafePointer<UInt8>?,
  _ len: Int,
  _ concealed: Bool,
  _ isScreenshot: Bool
) -> Int32

@_silgen_name("cc_core_push_input_key")
func cc_core_push_input_key(_ usagePage: UInt16, _ usageId: UInt16, _ pressed: Bool, _ mask: UInt8)

@_silgen_name("cc_core_push_input_mouse_delta")
func cc_core_push_input_mouse_delta(_ dx: Int16, _ dy: Int16, _ sx: Int16, _ sy: Int16, _ buttons: UInt8)

@_silgen_name("cc_core_push_input_mouse_button")
func cc_core_push_input_mouse_button(_ button: UInt8, _ pressed: Bool)

@_silgen_name("cc_core_trigger_local_panic")
func cc_core_trigger_local_panic()

private func clipReadNowCb(_ ctx: UnsafeMutableRawPointer?) -> Int32 {
  CcClipboard.shared.readAndPushNow()
}

private func clipWriteCb(
  _ ctx: UnsafeMutableRawPointer?,
  _ mimePtr: UnsafePointer<CChar>?,
  _ dataPtr: UnsafePointer<UInt8>?,
  _ len: Int
) -> Int32 {
  guard let mimePtr else { return -1 }
  let mime = String(cString: mimePtr)
  let data = (dataPtr != nil && len > 0) ? Data(bytes: dataPtr!, count: len) : Data()
  return CcClipboard.shared.writeRemote(mime: mime, data: data)
}

private func injectKeyCb(
  _ ctx: UnsafeMutableRawPointer?, _ page: UInt16, _ id: UInt16, _ pressed: Bool, _ mask: UInt8
) -> Int32 {
  CcInputShim.shared.injectKey(page: page, usageId: id, pressed: pressed, mask: mask)
}

private func injectMouseDeltaCb(
  _ ctx: UnsafeMutableRawPointer?, _ dx: Int16, _ dy: Int16, _ sx: Int16, _ sy: Int16, _ buttons: UInt8
) -> Int32 {
  CcInputShim.shared.injectMouseDelta(dx: dx, dy: dy, sx: sx, sy: sy, buttons: buttons)
}

private func injectMouseAbsCb(
  _ ctx: UnsafeMutableRawPointer?, _ xNorm: UInt16, _ yNorm: UInt16, _ displayIdx: UInt8, _ buttons: UInt8
) -> Int32 {
  CcInputShim.shared.injectMouseAbs(xNorm: xNorm, yNorm: yNorm, displayIdx: displayIdx, buttons: buttons)
}

private func injectMouseBtnCb(
  _ ctx: UnsafeMutableRawPointer?, _ button: UInt8, _ pressed: Bool
) -> Int32 {
  CcInputShim.shared.injectMouseButton(button: button, pressed: pressed)
}

private func injectReleaseAllCb(_ ctx: UnsafeMutableRawPointer?) -> Int32 {
  CcInputShim.shared.releaseAll()
}

private func captureModeCb(_ ctx: UnsafeMutableRawPointer?, _ active: Bool) -> Int32 {
  CcInputShim.shared.setCapturingRemote(active) ? 0 : -1
}

private func edgeConfigCb(
  _ ctx: UnsafeMutableRawPointer?, _ edge: UInt8, _ dwellMs: UInt16, _ deadzonePx: UInt16, _ enabled: Bool
) {
  CcInputShim.shared.updateEdgeConfig(edge: edge, dwellMs: dwellMs, deadzonePx: deadzonePx, enabled: enabled)
}

/// Registers Phase 2 Clipboard and KVM hot-path shims with `cc-core`.
enum CcBridgePhase2 {
  static func register() {
    let clipRc = cc_platform_register_clipboard(true, clipReadNowCb, clipWriteCb, nil)
    if clipRc != 0 {
      NSLog("[CrossConnect] cc_platform_register_clipboard returned %d", clipRc)
    }
    let injRc = cc_platform_register_input_inject(
      injectKeyCb, injectMouseDeltaCb, injectMouseAbsCb, injectMouseBtnCb, injectReleaseAllCb, nil
    )
    if injRc != 0 {
      NSLog("[CrossConnect] cc_platform_register_input_inject returned %d", injRc)
    }
    let capRc = cc_platform_register_capture_mode(captureModeCb, nil)
    if capRc != 0 {
      NSLog("[CrossConnect] cc_platform_register_capture_mode returned %d", capRc)
    }
    _ = cc_platform_register_edge_config(edgeConfigCb, nil)
    CcClipboard.shared.start { mime, data, concealed, isScreenshot in
      mime.withCString { mimePtr in
        data.withUnsafeBytes { raw in
          let ptr = raw.bindMemory(to: UInt8.self).baseAddress
          _ = cc_core_push_clipboard_item(mimePtr, ptr, data.count, concealed, isScreenshot)
        }
      }
    }
  }

  static func shutdown() {
    CcClipboard.shared.stop()
    CcInputShim.shared.stopAndRestore()
  }
}
