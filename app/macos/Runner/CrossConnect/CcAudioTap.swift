import AudioToolbox
import CoreAudio
import CoreMedia
import Foundation
import ScreenCaptureKit

/// System audio loopback capture for macOS (`ADR-019`).
///
/// Primary path (macOS 14.2+): `AudioHardwareCreateProcessTap` + `CATapDescription`
/// anchored to the default hardware output device UID so `coreaudiod` clocks IOProc.
/// Fallback (macOS 13.0-14.1): `ScreenCaptureKit` `SCStream` (`capturesAudio = true`).
final class CcAudioTap: NSObject {
  static let shared = CcAudioTap()

  private let lifecycleQueue = DispatchQueue(label: "com.crossconnect.audiotap.lifecycle")
  private let captureQueue = DispatchQueue(label: "com.crossconnect.audiotap", qos: .userInteractive)
  private let encodeQueue = DispatchQueue(label: "com.crossconnect.audioenc", qos: .userInitiated)
  private let stateLock = NSLock()

  private var onPcm: ((Data) -> Void)?
  private var running = false
  private var tapGeneration: UInt64 = 0
  private var localEnabled = false
  private var localDelayMs: UInt32 = 0

  private var tapID: AudioObjectID = kAudioObjectUnknown
  private var aggregateDeviceID: AudioObjectID = kAudioObjectUnknown
  private var ioProcID: AudioDeviceIOProcID?
  private var tapSampleRate: Double = 48_000.0
  private var tapChannels: UInt32 = 2
  private var tapBitsPerChannel: UInt32 = 32
  private var tapIsFloat = true
  private var tapIsSignedInt = false
  private var tapIsNonInterleaved = false
  private var scStreamBox: AnyObject?
  private var scOutputBox: AnyObject?
  // Pre-allocated stereo float ring buffer avoids heap allocations inside CoreAudio IOProc.
  private let ringCap = 96_000
  private let ringPtr: UnsafeMutablePointer<Float>
  private var ringWriteHead = 0
  private var ringReadHead = 0
  private var ringCount = 0
  private var resampler = CcAudioPcm.ResamplerState()

  private override init() {
    ringPtr = UnsafeMutablePointer<Float>.allocate(capacity: 96_000)
    ringPtr.initialize(repeating: 0, count: 96_000)
    super.init()
  }

  deinit {
    ringPtr.deinitialize(count: ringCap)
    ringPtr.deallocate()
  }

  func setLocalPassthrough(enabled: Bool, delayMs: UInt32) -> Int32 {
    lifecycleQueue.sync {
      stateLock.lock()
      localEnabled = enabled
      localDelayMs = delayMs
      let isRunning = running
      stateLock.unlock()
      if isRunning && enabled {
        CcLocalAudioOut.shared.start(delayMs: delayMs)
      } else {
        CcLocalAudioOut.shared.stop()
      }
      return 0
    }
  }

  func start(muteOriginal: Bool, onPcm: @escaping (Data) -> Void) -> Int32 {
    lifecycleQueue.sync {
      stateLock.lock()
      self.onPcm = onPcm
      let alreadyRunning = running
      let wantLocal = localEnabled
      let delayMs = localDelayMs
      stateLock.unlock()

      if wantLocal { CcLocalAudioOut.shared.start(delayMs: delayMs) } else { CcLocalAudioOut.shared.stop() }
      if alreadyRunning { return 0 }

      let rc: Int32
      if #available(macOS 14.2, *) {
        rc = startProcessTap(muteOriginal: muteOriginal)
      } else if #available(macOS 13.0, *) {
        rc = startScreenCaptureFallback()
      } else {
        return -10
      }
      if rc == 0 {
        stateLock.lock()
        running = true
        stateLock.unlock()
      } else {
        CcLocalAudioOut.shared.stop()
      }
      return rc
    }
  }

  func stop() -> Int32 {
    lifecycleQueue.sync {
      stateLock.lock()
      let wasRunning = running
      running = false
      tapGeneration &+= 1
      onPcm = nil
      ringWriteHead = 0
      ringReadHead = 0
      ringCount = 0
      let oldStream = scStreamBox
      scStreamBox = nil
      scOutputBox = nil
      stateLock.unlock()

      CcLocalAudioOut.shared.stop()
      if #available(macOS 14.2, *) { stopProcessTap() }
      if #available(macOS 13.0, *) {
        if let s = oldStream as? SCStream { s.stopCapture { _ in } }
      }
      if wasRunning { NSLog("[CrossConnect] CoreAudio Process Tap stopped and destroyed cleanly") }
      return 0
    }
  }

  @available(macOS 14.2, *)
  private func startProcessTap(muteOriginal: Bool) -> Int32 {
    stopProcessTap()
    guard let outputUID = Self.defaultOutputDeviceUID() else {
      NSLog("[CrossConnect] Default output device UID unavailable")
      return -20
    }
    var exclude: [AudioObjectID] = []
    if let selfObj = Self.translatePidToObjectID(pid: getpid()) { exclude.append(selfObj) }
    let desc = CATapDescription(stereoGlobalTapButExcludeProcesses: exclude)
    desc.name = "CrossConnect Audio Tap"
    desc.uuid = UUID()
    desc.isPrivate = true
    desc.muteBehavior = muteOriginal ? .mutedWhenTapped : .unmuted
    if exclude.isEmpty {
      if #available(macOS 26.0, *), let bid = Bundle.main.bundleIdentifier {
        desc.bundleIDs = [bid]
      } else {
        NSLog("[CrossConnect] WARNING: self AudioObjectID not found; disabling local passthrough")
        stateLock.lock(); localEnabled = false; stateLock.unlock()
        CcLocalAudioOut.shared.stop()
      }
    }

    var newTapID: AudioObjectID = kAudioObjectUnknown
    let tapStatus = AudioHardwareCreateProcessTap(desc, &newTapID)
    guard tapStatus == noErr, newTapID != kAudioObjectUnknown else {
      NSLog("[CrossConnect] AudioHardwareCreateProcessTap failed: %d", tapStatus)
      return Int32(tapStatus)
    }
    self.tapID = newTapID

    // Anchor the private aggregate device to the default hardware output device so coreaudiod
    // provides a live hardware clock and drives IOProc continuously.
    let aggDict: [String: Any] = [
      kAudioAggregateDeviceNameKey: "CrossConnect Tap",
      kAudioAggregateDeviceUIDKey: "com.crossconnect.tap.\(UUID().uuidString)",
      kAudioAggregateDeviceIsPrivateKey: true,
      kAudioAggregateDeviceTapAutoStartKey: true,
      kAudioAggregateDeviceMainSubDeviceKey: outputUID,
      kAudioAggregateDeviceSubDeviceListKey: [[kAudioSubDeviceUIDKey: outputUID]],
      kAudioAggregateDeviceTapListKey: [
        [kAudioSubTapUIDKey: desc.uuid.uuidString, kAudioSubTapDriftCompensationKey: true]
      ],
    ]
    var aggID: AudioObjectID = kAudioObjectUnknown
    let aggStatus = AudioHardwareCreateAggregateDevice(aggDict as CFDictionary, &aggID)
    guard aggStatus == noErr, aggID != kAudioObjectUnknown else {
      NSLog("[CrossConnect] AudioHardwareCreateAggregateDevice failed: %d", aggStatus)
      stopProcessTap()
      return Int32(aggStatus)
    }
    self.aggregateDeviceID = aggID
    readInputStreamFormat(deviceID: aggID)

    let gen: UInt64 = {
      stateLock.lock(); defer { stateLock.unlock() }
      tapGeneration &+= 1
      return tapGeneration
    }()
    var procID: AudioDeviceIOProcID?
    let procStatus = AudioDeviceCreateIOProcIDWithBlock(&procID, aggID, captureQueue) {
      [weak self] _, inInputData, _, _, _ in
      self?.handleAudioBufferList(inInputData, generation: gen)
    }
    guard procStatus == noErr, let procID else {
      NSLog("[CrossConnect] AudioDeviceCreateIOProcIDWithBlock failed: %d", procStatus)
      stopProcessTap()
      return Int32(procStatus)
    }
    self.ioProcID = procID
    let startStatus = AudioDeviceStart(aggID, procID)
    guard startStatus == noErr else {
      NSLog("[CrossConnect] AudioDeviceStart failed: %d", startStatus)
      stopProcessTap()
      return Int32(startStatus)
    }
    NSLog(
      "[CrossConnect] CoreAudio Process Tap started (clock=%@ sr=%.0f ch=%u bits=%u float=%d ni=%d self=%@)",
      outputUID, tapSampleRate, tapChannels, tapBitsPerChannel, tapIsFloat ? 1 : 0,
      tapIsNonInterleaved ? 1 : 0, exclude.map(String.init).joined(separator: ",")
    )
    return 0
  }

  @available(macOS 14.2, *)
  private func stopProcessTap() {
    if let procID = ioProcID, aggregateDeviceID != kAudioObjectUnknown {
      AudioDeviceStop(aggregateDeviceID, procID)
      AudioDeviceDestroyIOProcID(aggregateDeviceID, procID)
    }
    ioProcID = nil
    if aggregateDeviceID != kAudioObjectUnknown {
      AudioHardwareDestroyAggregateDevice(aggregateDeviceID)
      aggregateDeviceID = kAudioObjectUnknown
    }
    if tapID != kAudioObjectUnknown {
      AudioHardwareDestroyProcessTap(tapID)
      tapID = kAudioObjectUnknown
    }
  }

  private func readInputStreamFormat(deviceID: AudioObjectID) {
    var addr = AudioObjectPropertyAddress(
      mSelector: kAudioDevicePropertyStreamFormat,
      mScope: kAudioObjectPropertyScopeInput,
      mElement: kAudioObjectPropertyElementMain
    )
    var asbd = AudioStreamBasicDescription()
    var size = UInt32(MemoryLayout<AudioStreamBasicDescription>.size)
    if AudioObjectGetPropertyData(deviceID, &addr, 0, nil, &size, &asbd) == noErr {
      tapSampleRate = asbd.mSampleRate > 0 ? asbd.mSampleRate : 48_000.0
      tapChannels = max(1, asbd.mChannelsPerFrame)
      tapBitsPerChannel = asbd.mBitsPerChannel
      tapIsFloat = (asbd.mFormatFlags & kAudioFormatFlagIsFloat) != 0
      tapIsSignedInt = (asbd.mFormatFlags & kAudioFormatFlagIsSignedInteger) != 0
      tapIsNonInterleaved = (asbd.mFormatFlags & kAudioFormatFlagIsNonInterleaved) != 0
    }
  }

  private func handleAudioBufferList(_ ablPtr: UnsafePointer<AudioBufferList>, generation: UInt64) {
    let abl = UnsafeMutableAudioBufferListPointer(UnsafeMutablePointer(mutating: ablPtr))
    guard abl.count > 0 else { return }
    stateLock.lock()
    let wrote = CcAudioPcm.extractStereoFloatsInto(
      ring: ringPtr, capacity: ringCap, writeHead: &ringWriteHead,
      abl: abl, isFloat: tapIsFloat, isSignedInt: tapIsSignedInt,
      bits: tapBitsPerChannel, nonInterleaved: tapIsNonInterleaved, channels: Int(tapChannels)
    )
    if wrote > ringCap {
      ringReadHead = ringWriteHead
      ringCount = ringCap
    } else if ringCount + wrote > ringCap {
      let drop = ringCount + wrote - ringCap
      ringReadHead = (ringReadHead + drop) % ringCap
      ringCount = ringCap
    } else {
      ringCount += wrote
    }
    let sr = tapSampleRate
    stateLock.unlock()
    guard wrote > 0 else { return }
    encodeQueue.async { [weak self] in
      self?.drainRing(generation: generation, sampleRate: sr)
    }
  }

  private func drainRing(generation: UInt64, sampleRate: Double) {
    stateLock.lock()
    guard running && tapGeneration == generation && ringCount > 0 else {
      stateLock.unlock()
      return
    }
    let avail = ringCount
    var chunk = [Float](repeating: 0, count: avail)
    for i in 0..<avail {
      chunk[i] = ringPtr[ringReadHead]
      ringReadHead = (ringReadHead + 1) % ringCap
    }
    ringCount = 0
    stateLock.unlock()
    let pcm = CcAudioPcm.toI16(
      CcAudioPcm.resampleStereoTo48k(chunk, fromRate: sampleRate, state: &resampler)
    )
    emitPcm(pcm)
  }

  private func emitPcm(_ pcmData: Data) {
    stateLock.lock()
    let cb = onPcm
    let wantLocal = localEnabled
    stateLock.unlock()
    if wantLocal { CcLocalAudioOut.shared.enqueue(pcmData) }
    cb?(pcmData)
  }

  private static func defaultOutputDeviceUID() -> String? {
    var outID = AudioDeviceID(kAudioObjectUnknown)
    var size = UInt32(MemoryLayout<AudioDeviceID>.size)
    var addr = AudioObjectPropertyAddress(
      mSelector: kAudioHardwarePropertyDefaultOutputDevice,
      mScope: kAudioObjectPropertyScopeGlobal,
      mElement: kAudioObjectPropertyElementMain
    )
    guard AudioObjectGetPropertyData(
      AudioObjectID(kAudioObjectSystemObject), &addr, 0, nil, &size, &outID
    ) == noErr, outID != kAudioObjectUnknown else { return nil }
    var uidPtr: Unmanaged<CFString>?
    var uidSize = UInt32(MemoryLayout<Unmanaged<CFString>?>.size)
    addr.mSelector = kAudioDevicePropertyDeviceUID
    let status = AudioObjectGetPropertyData(outID, &addr, 0, nil, &uidSize, &uidPtr)
    guard status == noErr, let cfUid = uidPtr?.takeRetainedValue() else { return nil }
    return cfUid as String
  }

  private static func translatePidToObjectID(pid: pid_t) -> AudioObjectID? {
    var addr = AudioObjectPropertyAddress(
      mSelector: kAudioHardwarePropertyTranslatePIDToProcessObject,
      mScope: kAudioObjectPropertyScopeGlobal,
      mElement: kAudioObjectPropertyElementMain
    )
    var p = pid
    var objID: AudioObjectID = kAudioObjectUnknown
    var size = UInt32(MemoryLayout<AudioObjectID>.size)
    let status = AudioObjectGetPropertyData(
      AudioObjectID(kAudioObjectSystemObject), &addr,
      UInt32(MemoryLayout<pid_t>.size), &p, &size, &objID
    )
    return (status == noErr && objID != kAudioObjectUnknown) ? objID : nil
  }

  @available(macOS 13.0, *)
  private func startScreenCaptureFallback() -> Int32 {
    let sem = DispatchSemaphore(value: 0)
    var result: Int32 = -1
    SCShareableContent.getExcludingDesktopWindows(false, onScreenWindowsOnly: false) { content, err in
      guard err == nil, let display = content?.displays.first else { sem.signal(); return }
      let filter = SCContentFilter(display: display, excludingWindows: [])
      let cfg = SCStreamConfiguration()
      cfg.capturesAudio = true; cfg.excludesCurrentProcessAudio = true
      cfg.sampleRate = 48000; cfg.channelCount = 2; cfg.width = 2; cfg.height = 2
      let stream = SCStream(filter: filter, configuration: cfg, delegate: nil)
      let adapter = ScAudioOutputAdapter { [weak self] sb in
        guard let self else { return }
        if let pcm = CcAudioPcm.decodeSampleBuffer(sb, resampler: &self.resampler) {
          self.emitPcm(pcm)
        }
      }
      try? stream.addStreamOutput(adapter, type: .audio, sampleHandlerQueue: self.encodeQueue)
      stream.startCapture { startErr in
        if startErr == nil {
          self.stateLock.lock()
          self.scStreamBox = stream
          self.scOutputBox = adapter
          self.stateLock.unlock()
          result = 0
        }
        sem.signal()
      }
    }
    _ = sem.wait(timeout: .now() + 3.0)
    return result
  }
}
