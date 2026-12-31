import AudioToolbox
import Foundation

/// Delayed local speaker passthrough (`ADR-019`) using `AudioQueueNewOutput`.
///
/// Uses chunked `memcpy` ring operations, 4 × 20 ms buffers, and drift clamping
/// so Mac speakers stay synchronized with remote devices without crackling.
final class CcLocalAudioOut {
  static let shared = CcLocalAudioOut()

  private let sampleRate: Double = 48_000.0
  private let channels: UInt32 = 2
  private let bytesPerFrame: Int = 4
  private let bufferBytes: Int = 960 * 4 // 20 ms
  private let lock = NSLock()

  private var audioQueue: AudioQueueRef?
  private var ring: [UInt8]
  private var readIdx = 0
  private var writeIdx = 0
  private var count = 0
  private var targetDelayBytes = 0
  private var maxBufferedBytes = 48_000 * 4
  private var primed = false
  private var active = false

  private init() {
    ring = [UInt8](repeating: 0, count: 48_000 * 4) // 1 s cap
  }

  func start(delayMs: UInt32) {
    lock.lock()
    let clampedMs = Int(min(250, delayMs))
    let newTarget = clampedMs * 48 * bytesPerFrame
    maxBufferedBytes = min(ring.count, newTarget + (120 * 48 * bytesPerFrame))
    if active {
      if newTarget != targetDelayBytes {
        targetDelayBytes = newTarget
        if count > newTarget {
          let drop = ((count - newTarget) / bytesPerFrame) * bytesPerFrame
          readIdx = (readIdx + drop) % ring.count
          count -= drop
        }
        primed = (newTarget == 0 || count >= newTarget)
      }
      lock.unlock()
      return
    }
    targetDelayBytes = newTarget
    readIdx = 0
    writeIdx = 0
    count = 0
    primed = (targetDelayBytes == 0)
    active = true
    lock.unlock()

    var asbd = AudioStreamBasicDescription(
      mSampleRate: sampleRate,
      mFormatID: kAudioFormatLinearPCM,
      mFormatFlags: kLinearPCMFormatFlagIsSignedInteger | kLinearPCMFormatFlagIsPacked,
      mBytesPerPacket: UInt32(bytesPerFrame),
      mFramesPerPacket: 1,
      mBytesPerFrame: UInt32(bytesPerFrame),
      mChannelsPerFrame: channels,
      mBitsPerChannel: 16,
      mReserved: 0
    )
    var q: AudioQueueRef?
    let cb: AudioQueueOutputCallback = { userData, queue, buf in
      guard let userData else { return }
      let me = Unmanaged<CcLocalAudioOut>.fromOpaque(userData).takeUnretainedValue()
      me.fillAndEnqueue(queue: queue, buffer: buf)
    }
    let selfPtr = Unmanaged.passUnretained(self).toOpaque()
    guard AudioQueueNewOutput(&asbd, cb, selfPtr, nil, nil, 0, &q) == noErr, let q else {
      lock.lock(); active = false; lock.unlock()
      return
    }
    lock.lock(); audioQueue = q; lock.unlock()
    for _ in 0..<4 {
      var buf: AudioQueueBufferRef?
      if AudioQueueAllocateBuffer(q, UInt32(bufferBytes), &buf) == noErr, let buf {
        fillAndEnqueue(queue: q, buffer: buf)
      }
    }
    AudioQueueStart(q, nil)
  }

  func stop() {
    lock.lock()
    let q = audioQueue
    audioQueue = nil
    active = false
    readIdx = 0
    writeIdx = 0
    count = 0
    primed = false
    lock.unlock()
    if let q {
      AudioQueueStop(q, true)
      AudioQueueDispose(q, true)
    }
  }

  func enqueue(_ pcm: Data) {
    let len = pcm.count
    guard len > 0 else { return }
    lock.lock()
    defer { lock.unlock() }
    guard active else { return }
    let cap = ring.count
    pcm.withUnsafeBytes { raw in
      guard let srcBase = raw.baseAddress else { return }
      var offset = 0
      var remaining = len
      // If chunk exceeds total ring capacity, keep only the newest aligned tail.
      if remaining > cap {
        let skip = ((remaining - cap) / bytesPerFrame) * bytesPerFrame
        offset += skip
        remaining -= skip
      }
      if count + remaining > cap {
        let overflow = ((count + remaining - cap + bytesPerFrame - 1) / bytesPerFrame) * bytesPerFrame
        let drop = min(count, overflow)
        readIdx = (readIdx + drop) % cap
        count -= drop
      }
      ring.withUnsafeMutableBytes { dstRaw in
        guard let dstBase = dstRaw.baseAddress else { return }
        let first = min(remaining, cap - writeIdx)
        memcpy(dstBase.advanced(by: writeIdx), srcBase.advanced(by: offset), first)
        let second = remaining - first
        if second > 0 {
          memcpy(dstBase, srcBase.advanced(by: offset + first), second)
        }
      }
      writeIdx = (writeIdx + remaining) % cap
      count += remaining
    }
    // Keep buffered delay bounded if tap clock runs slightly faster than AudioQueue.
    if primed && count > maxBufferedBytes {
      let trim = ((count - targetDelayBytes) / bytesPerFrame) * bytesPerFrame
      if trim > 0 && trim < count {
        readIdx = (readIdx + trim) % cap
        count -= trim
      }
    }
  }

  private func fillAndEnqueue(queue: AudioQueueRef, buffer: AudioQueueBufferRef) {
    let dst = buffer.pointee.mAudioData.assumingMemoryBound(to: UInt8.self)
    lock.lock()
    if !active {
      lock.unlock()
      return
    }
    if !primed {
      if count >= targetDelayBytes {
        primed = true
      } else {
        memset(dst, 0, bufferBytes)
        lock.unlock()
        buffer.pointee.mAudioDataByteSize = UInt32(bufferBytes)
        AudioQueueEnqueueBuffer(queue, buffer, 0, nil)
        return
      }
    }
    let toRead = min(bufferBytes, (count / bytesPerFrame) * bytesPerFrame)
    let cap = ring.count
    if toRead > 0 {
      ring.withUnsafeBytes { srcRaw in
        guard let srcBase = srcRaw.baseAddress else { return }
        let first = min(toRead, cap - readIdx)
        memcpy(dst, srcBase.advanced(by: readIdx), first)
        let second = toRead - first
        if second > 0 {
          memcpy(dst.advanced(by: first), srcBase, second)
        }
      }
      readIdx = (readIdx + toRead) % cap
      count -= toRead
    }
    if toRead < bufferBytes {
      memset(dst.advanced(by: toRead), 0, bufferBytes - toRead)
      // Re-prime cleanly on genuine underrun so playback recovers without stuttering.
      if count == 0 && targetDelayBytes > 0 {
        primed = false
      }
    }
    lock.unlock()
    buffer.pointee.mAudioDataByteSize = UInt32(bufferBytes)
    AudioQueueEnqueueBuffer(queue, buffer, 0, nil)
  }
}
