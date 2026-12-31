import CoreAudio
import CoreMedia
import Foundation
import ScreenCaptureKit

/// Pure PCM extraction, phase-continuous 48 kHz resampling, and `ScreenCaptureKit` fallback helpers.
enum CcAudioPcm {
  /// Carries fractional phase and previous frame across calls for click-free resampling.
  struct ResamplerState {
    var phase: Double = 0.0
    var prevL: Float = 0.0
    var prevR: Float = 0.0
    var hasPrev = false

    mutating func reset() {
      phase = 0.0
      prevL = 0.0
      prevR = 0.0
      hasPrev = false
    }
  }

  /// Writes interleaved stereo float samples into pre-allocated `ring` without heap allocation.
  /// Returns number of stereo float values (`frames * 2`) extracted.
  @discardableResult
  static func extractStereoFloatsInto(
    ring: UnsafeMutablePointer<Float>,
    capacity: Int,
    writeHead: inout Int,
    abl: UnsafeMutableAudioBufferListPointer,
    isFloat: Bool,
    isSignedInt: Bool,
    bits: UInt32,
    nonInterleaved: Bool,
    channels: Int
  ) -> Int {
    let ch = max(1, channels)
    var written = 0
    if isFloat && bits == 32 {
      if nonInterleaved && abl.count >= 2,
         let lPtr = abl[0].mData?.assumingMemoryBound(to: Float.self),
         let rPtr = abl[1].mData?.assumingMemoryBound(to: Float.self) {
        let frames = Int(abl[0].mDataByteSize) / MemoryLayout<Float>.size
        for i in 0..<frames {
          ring[writeHead] = lPtr[i]; writeHead = (writeHead + 1) % capacity
          ring[writeHead] = rPtr[i]; writeHead = (writeHead + 1) % capacity
        }
        written = frames * 2
      } else if let ptr = abl[0].mData?.assumingMemoryBound(to: Float.self) {
        let frames = (Int(abl[0].mDataByteSize) / MemoryLayout<Float>.size) / ch
        for f in 0..<frames {
          let l = ptr[f * ch]
          let r = ch >= 2 ? ptr[f * ch + 1] : l
          ring[writeHead] = l; writeHead = (writeHead + 1) % capacity
          ring[writeHead] = r; writeHead = (writeHead + 1) % capacity
        }
        written = frames * 2
      }
    } else if isSignedInt && bits == 16, let ptr = abl[0].mData?.assumingMemoryBound(to: Int16.self) {
      let frames = (Int(abl[0].mDataByteSize) / MemoryLayout<Int16>.size) / ch
      for f in 0..<frames {
        let l = Float(ptr[f * ch]) / 32768.0
        let r = ch >= 2 ? Float(ptr[f * ch + 1]) / 32768.0 : l
        ring[writeHead] = l; writeHead = (writeHead + 1) % capacity
        ring[writeHead] = r; writeHead = (writeHead + 1) % capacity
      }
      written = frames * 2
    }
    return written
  }

  static func extractStereoFloats(
    abl: UnsafeMutableAudioBufferListPointer,
    isFloat: Bool,
    isSignedInt: Bool,
    bits: UInt32,
    nonInterleaved: Bool,
    channels: Int
  ) -> [Float] {
    let ch = max(1, channels)
    let estFrames = isFloat && bits == 32
      ? (nonInterleaved ? Int(abl[0].mDataByteSize) / MemoryLayout<Float>.size : (Int(abl[0].mDataByteSize) / MemoryLayout<Float>.size) / ch)
      : (Int(abl[0].mDataByteSize) / MemoryLayout<Int16>.size) / ch
    guard estFrames > 0 else { return [] }
    var out = [Float](repeating: 0, count: estFrames * 2)
    var head = 0
    out.withUnsafeMutableBufferPointer { buf in
      guard let base = buf.baseAddress else { return }
      _ = extractStereoFloatsInto(
        ring: base, capacity: buf.count, writeHead: &head,
        abl: abl, isFloat: isFloat, isSignedInt: isSignedInt,
        bits: bits, nonInterleaved: nonInterleaved, channels: channels
      )
    }
    return out
  }

  static func resampleStereoTo48k(
    _ input: [Float],
    fromRate: Double,
    state: inout ResamplerState
  ) -> [Float] {
    let target = 48_000.0
    if abs(fromRate - target) < 1.0 || fromRate <= 0 {
      state.reset()
      return input
    }
    let inFrames = input.count / 2
    guard inFrames >= 1 else { return [] }
    let step = fromRate / target
    var pos = state.phase
    var out: [Float] = []
    out.reserveCapacity(Int((Double(inFrames) / step).rounded(.up)) * 2 + 2)
    while pos < Double(inFrames) {
      let idx = Int(floor(pos))
      let frac = Float(pos - Double(idx))
      let l0: Float
      let r0: Float
      if idx < 0 || (idx == 0 && pos < 0) {
        l0 = state.hasPrev ? state.prevL : input[0]
        r0 = state.hasPrev ? state.prevR : input[1]
      } else {
        let clamped = min(inFrames - 1, idx)
        l0 = input[clamped * 2]
        r0 = input[clamped * 2 + 1]
      }
      let nextIdx = min(inFrames - 1, idx + 1)
      let l1 = input[max(0, nextIdx) * 2]
      let r1 = input[max(0, nextIdx) * 2 + 1]
      out.append(l0 * (1 - frac) + l1 * frac)
      out.append(r0 * (1 - frac) + r1 * frac)
      pos += step
    }
    state.phase = pos - Double(inFrames)
    state.prevL = input[(inFrames - 1) * 2]
    state.prevR = input[(inFrames - 1) * 2 + 1]
    state.hasPrev = true
    return out
  }

  static func toI16(_ stereo: [Float]) -> Data {
    var pcm = [Int16](repeating: 0, count: stereo.count)
    for i in 0..<stereo.count {
      pcm[i] = Int16(max(-1.0, min(1.0, stereo[i])) * 32767.0)
    }
    return pcm.withUnsafeBytes { Data($0) }
  }

  static func decodeSampleBuffer(
    _ sampleBuffer: CMSampleBuffer,
    resampler: inout ResamplerState
  ) -> Data? {
    guard let fmt = CMSampleBufferGetFormatDescription(sampleBuffer),
          let asbd = CMAudioFormatDescriptionGetStreamBasicDescription(fmt)?.pointee else {
      return nil
    }
    var blockBuffer: CMBlockBuffer?
    let needed = MemoryLayout<AudioBufferList>.size + MemoryLayout<AudioBuffer>.size
    let rawAbl = UnsafeMutableRawPointer.allocate(
      byteCount: needed, alignment: MemoryLayout<AudioBufferList>.alignment
    )
    defer { rawAbl.deallocate() }
    let status = CMSampleBufferGetAudioBufferListWithRetainedBlockBuffer(
      sampleBuffer, bufferListSizeNeededOut: nil,
      bufferListOut: rawAbl.assumingMemoryBound(to: AudioBufferList.self),
      bufferListSize: needed, blockBufferAllocator: nil, blockBufferMemoryAllocator: nil,
      flags: kCMSampleBufferFlag_AudioBufferList_Assure16ByteAlignment,
      blockBufferOut: &blockBuffer
    )
    guard status == noErr else { return nil }
    let ptr = UnsafeMutableAudioBufferListPointer(rawAbl.assumingMemoryBound(to: AudioBufferList.self))
    let stereo = extractStereoFloats(
      abl: ptr,
      isFloat: (asbd.mFormatFlags & kAudioFormatFlagIsFloat) != 0,
      isSignedInt: (asbd.mFormatFlags & kAudioFormatFlagIsSignedInteger) != 0,
      bits: asbd.mBitsPerChannel,
      nonInterleaved: (asbd.mFormatFlags & kAudioFormatFlagIsNonInterleaved) != 0,
      channels: Int(asbd.mChannelsPerFrame)
    )
    guard !stereo.isEmpty else { return nil }
    return toI16(resampleStereoTo48k(stereo, fromRate: asbd.mSampleRate, state: &resampler))
  }
}

@available(macOS 13.0, *)
final class ScAudioOutputAdapter: NSObject, SCStreamOutput {
  private let handler: (CMSampleBuffer) -> Void
  init(handler: @escaping (CMSampleBuffer) -> Void) { self.handler = handler }
  func stream(_ stream: SCStream, didOutputSampleBuffer sampleBuffer: CMSampleBuffer, of type: SCStreamOutputType) {
    guard type == .audio else { return }
    handler(sampleBuffer)
  }
}
