import CoreAudio
import CoreMedia
import Foundation
import ScreenCaptureKit

/// Pure PCM extraction, 48 kHz resampling, and `ScreenCaptureKit` audio fallback
/// helpers split from `CcAudioTap.swift` to keep modules concise.
enum CcAudioPcm {
  static func extractStereoFloats(
    abl: UnsafeMutableAudioBufferListPointer,
    isFloat: Bool,
    isSignedInt: Bool,
    bits: UInt32,
    nonInterleaved: Bool,
    channels: Int
  ) -> [Float] {
    let ch = max(1, channels)
    var out: [Float] = []
    if isFloat && bits == 32 {
      if nonInterleaved && abl.count >= 2,
         let lPtr = abl[0].mData?.assumingMemoryBound(to: Float.self),
         let rPtr = abl[1].mData?.assumingMemoryBound(to: Float.self) {
        let frames = Int(abl[0].mDataByteSize) / MemoryLayout<Float>.size
        out.reserveCapacity(frames * 2)
        for i in 0..<frames { out.append(lPtr[i]); out.append(rPtr[i]) }
      } else if let ptr = abl[0].mData?.assumingMemoryBound(to: Float.self) {
        let frames = (Int(abl[0].mDataByteSize) / MemoryLayout<Float>.size) / ch
        out.reserveCapacity(frames * 2)
        for f in 0..<frames {
          let l = ptr[f * ch]
          out.append(l)
          out.append(ch >= 2 ? ptr[f * ch + 1] : l)
        }
      }
    } else if isSignedInt && bits == 16, let ptr = abl[0].mData?.assumingMemoryBound(to: Int16.self) {
      let frames = (Int(abl[0].mDataByteSize) / MemoryLayout<Int16>.size) / ch
      out.reserveCapacity(frames * 2)
      for f in 0..<frames {
        let l = Float(ptr[f * ch]) / 32768.0
        out.append(l)
        out.append(ch >= 2 ? Float(ptr[f * ch + 1]) / 32768.0 : l)
      }
    }
    return out
  }

  static func resampleStereoTo48k(_ input: [Float], fromRate: Double) -> [Float] {
    let target = 48_000.0
    if abs(fromRate - target) < 1.0 || fromRate <= 0 { return input }
    let inFrames = input.count / 2
    guard inFrames >= 2 else { return input }
    let outFrames = max(1, Int((Double(inFrames) * target / fromRate).rounded()))
    var out = [Float](repeating: 0, count: outFrames * 2)
    let ratio = Double(inFrames - 1) / Double(max(1, outFrames - 1))
    for i in 0..<outFrames {
      let pos = Double(i) * ratio
      let idx = Int(pos)
      let frac = Float(pos - Double(idx))
      let nxt = min(inFrames - 1, idx + 1)
      out[i * 2] = input[idx * 2] * (1 - frac) + input[nxt * 2] * frac
      out[i * 2 + 1] = input[idx * 2 + 1] * (1 - frac) + input[nxt * 2 + 1] * frac
    }
    return out
  }

  static func toI16WithPeak(_ stereo: [Float]) -> (Data, Int, Int16) {
    var peak: Int16 = 0
    let pcm = stereo.map { s -> Int16 in
      let v = Int16(max(-1.0, min(1.0, s)) * 32767.0)
      let mag = v == Int16.min ? Int16.max : abs(v)
      if mag > peak { peak = mag }
      return v
    }
    return (pcm.withUnsafeBytes { Data($0) }, pcm.count / 2, peak)
  }

  static func decodeSampleBuffer(_ sampleBuffer: CMSampleBuffer) -> (Data, Int, Int16)? {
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
    return toI16WithPeak(resampleStereoTo48k(stereo, fromRate: asbd.mSampleRate))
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
