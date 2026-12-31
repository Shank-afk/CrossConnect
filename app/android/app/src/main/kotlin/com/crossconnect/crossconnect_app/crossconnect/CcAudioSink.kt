package com.crossconnect.crossconnect_app.crossconnect

/**
 * Swappable PCM audio output sink (`ADR-019`).
 *
 * Default implementation uses Android `AudioTrack` (`PERFORMANCE_MODE_LOW_LATENCY`, API 26+).
 * Oboe/AAudio can drop in behind this interface without changing Rust or Service wiring.
 */
interface CcAudioSink {
    fun start(sampleRate: Int, channels: Int): Boolean
    fun writePcm(pcm: ShortArray, len: Int, playAtEpochUs: Long): Boolean
    fun setDucking(percent: Int): Boolean
    fun stop()
}
