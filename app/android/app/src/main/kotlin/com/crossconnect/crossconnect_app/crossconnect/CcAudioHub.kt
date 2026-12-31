package com.crossconnect.crossconnect_app.crossconnect

import android.content.Context
import android.media.AudioAttributes
import android.media.AudioFormat
import android.media.AudioTrack
import android.os.Build
import android.os.Process
import android.os.SystemClock
import android.util.Log
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.locks.LockSupport

/**
 * Android low-latency PCM sink (`AudioTrack`) with monotonic-anchored playout pacing
 * and smooth call-ducking gain ramps (`ADR-019`).
 */
class CcAudioHub(
    context: Context,
    private val onPlaybackActiveChanged: (Boolean) -> Unit,
    onMediaCommand: (Int) -> Unit,
    private val onCallDuckingChanged: (Boolean, Int) -> Unit,
) : CcAudioSink {
    private data class QueuedPcm(val pcm: ShortArray, val playAtEpochUs: Long)

    private val queue = ArrayBlockingQueue<QueuedPcm>(32)
    private val running = AtomicBoolean(false)
    private val writtenFrames = AtomicLong(0)
    private val droppedLate = AtomicLong(0)
    private val lifecycleLock = Any()
    private val trackLock = Any()
    @Volatile private var track: AudioTrack? = null
    @Volatile private var trackLeadUs = 40_000L
    @Volatile private var targetDuckPercent = 100
    @Volatile private var currentGain = 1.0f
    @Volatile private var anchorEpochUs = 0L
    @Volatile private var anchorMonoUs = 0L
    @Volatile private var lastWriteRc = 0
    @Volatile private var lastWaitUs = 0L
    private var writerThread: Thread? = null

    private val mediaHost = CcAudioMediaSession(
        context = context,
        onMediaCommand = onMediaCommand,
        onFocusDuckPercent = { active, pct ->
            setDucking(pct)
            onCallDuckingChanged(active, pct)
        },
    )

    override fun start(sampleRate: Int, channels: Int): Boolean = synchronized(lifecycleLock) {
        if (running.get()) return@synchronized true
        val chMask = if (channels <= 1) AudioFormat.CHANNEL_OUT_MONO else AudioFormat.CHANNEL_OUT_STEREO
        val minBuf = AudioTrack.getMinBufferSize(sampleRate, chMask, AudioFormat.ENCODING_PCM_16BIT)
        if (minBuf <= 0) {
            Log.w(TAG, "AudioTrack.getMinBufferSize failed: $minBuf")
            return@synchronized false
        }
        anchorEpochUs = System.currentTimeMillis() * 1_000L
        anchorMonoUs = SystemClock.elapsedRealtimeNanos() / 1_000L
        var useLowLatency = true
        var created = buildAndStartTrack(sampleRate, channels, chMask, minBuf, lowLatency = true)
        if (created == null) {
            Log.w(TAG, "Low-latency AudioTrack failed; retrying standard mode")
            useLowLatency = false
            created = buildAndStartTrack(sampleRate, channels, chMask, minBuf, lowLatency = false)
        }
        if (created == null) {
            Log.w(TAG, "AudioTrack start failed in both modes")
            cleanupAfterFailure()
            return@synchronized false
        }
        trackLeadUs = if (useLowLatency) 40_000L else 80_000L
        running.set(true)
        val wt = Thread({ drainLoop() }, "cc-audio-out").apply {
            isDaemon = true
            start()
        }
        writerThread = wt
        onPlaybackActiveChanged(true)
        Log.i(
            TAG,
            "AudioTrack started sr=$sampleRate ch=$channels minBuf=$minBuf lowLat=$useLowLatency " +
                "bufFrames=${created.bufferSizeInFrames} state=${created.state} playState=${created.playState}",
        )
        true
    }

    private fun nowLocalUs(): Long {
        val monoUs = SystemClock.elapsedRealtimeNanos() / 1_000L
        val anchored = anchorEpochUs + (monoUs - anchorMonoUs)
        val wallUs = System.currentTimeMillis() * 1_000L
        // Re-anchor only on large wall-clock jumps (> 2 s) to preserve monotonic microsecond pacing.
        if (kotlin.math.abs(wallUs - anchored) > 2_000_000L) {
            anchorEpochUs = wallUs
            anchorMonoUs = monoUs
            return wallUs
        }
        return anchored
    }

    private fun buildAndStartTrack(
        sampleRate: Int,
        channels: Int,
        chMask: Int,
        minBuf: Int,
        lowLatency: Boolean,
    ): AudioTrack? {
        val created = buildTrack(sampleRate, channels, chMask, minBuf, lowLatency) ?: return null
        if (created.state != AudioTrack.STATE_INITIALIZED) {
            Log.w(TAG, "AudioTrack uninitialized (lowLat=$lowLatency state=${created.state})")
            runCatching { created.release() }
            return null
        }
        writtenFrames.set(0)
        droppedLate.set(0)
        lastWriteRc = 0
        lastWaitUs = 0L
        currentGain = targetDuckPercent.coerceIn(0, 100) / 100.0f
        synchronized(trackLock) {
            track = created
            runCatching { created.setVolume(currentGain) }
        }
        queue.clear()
        return try {
            mediaHost.requestFocus()
            mediaHost.activateMediaSession()
            created.play()
            created
        } catch (err: Throwable) {
            Log.e(TAG, "AudioTrack play sequence failed (lowLat=$lowLatency): ${err.javaClass.simpleName}: ${err.message}", err)
            cleanupAfterFailure()
            null
        }
    }

    private fun buildTrack(
        sampleRate: Int,
        channels: Int,
        chMask: Int,
        minBuf: Int,
        lowLatency: Boolean,
    ): AudioTrack? {
        val attrs = AudioAttributes.Builder()
            .setUsage(AudioAttributes.USAGE_MEDIA)
            .setContentType(AudioAttributes.CONTENT_TYPE_MUSIC)
            .build()
        val format = AudioFormat.Builder()
            .setSampleRate(sampleRate)
            .setChannelMask(chMask)
            .setEncoding(AudioFormat.ENCODING_PCM_16BIT)
            .build()
        val targetMs = if (lowLatency) 60 else 100
        val bufBytes = maxOf(minBuf, (sampleRate * channels * 2 * targetMs) / 1000)
        val builder = AudioTrack.Builder()
            .setAudioAttributes(attrs)
            .setAudioFormat(format)
            .setTransferMode(AudioTrack.MODE_STREAM)
            .setBufferSizeInBytes(bufBytes)
        if (lowLatency && Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            builder.setPerformanceMode(AudioTrack.PERFORMANCE_MODE_LOW_LATENCY)
        }
        return try {
            builder.build()
        } catch (err: Exception) {
            Log.w(TAG, "AudioTrack build failed (lowLat=$lowLatency): ${err.javaClass.simpleName}: ${err.message}")
            null
        }
    }

    private fun cleanupAfterFailure() {
        running.set(false)
        writerThread?.interrupt()
        writerThread = null
        queue.clear()
        synchronized(trackLock) {
            track?.let {
                runCatching { it.pause() }
                runCatching { it.flush() }
                runCatching { it.release() }
            }
            track = null
        }
        mediaHost.releaseMediaSession()
        mediaHost.abandonFocus()
        onPlaybackActiveChanged(false)
    }

    override fun writePcm(pcm: ShortArray, len: Int, playAtEpochUs: Long): Boolean {
        if (!running.get() || len <= 0 || len > pcm.size) return false
        val copy = pcm.copyOf(len)
        val item = QueuedPcm(copy, playAtEpochUs)
        if (!queue.offer(item)) {
            queue.poll()
            queue.offer(item)
        }
        return true
    }

    override fun setDucking(percent: Int): Boolean {
        targetDuckPercent = percent.coerceIn(0, 100)
        return true
    }

    override fun stop() {
        stop(joinWriter = true)
    }

    fun stop(joinWriter: Boolean) = synchronized(lifecycleLock) {
        val wasRunning = running.getAndSet(false)
        val wt = writerThread
        writerThread = null
        wt?.interrupt()
        val existing = synchronized(trackLock) { track }
        existing?.let {
            runCatching { it.pause() }
            runCatching { it.flush() }
        }
        if (joinWriter && wt != null && wt !== Thread.currentThread()) {
            runCatching { wt.join(500) }
        }
        queue.clear()
        synchronized(trackLock) {
            track?.let { runCatching { it.release() } }
            track = null
        }
        mediaHost.releaseMediaSession()
        mediaHost.abandonFocus()
        if (wasRunning) {
            onPlaybackActiveChanged(false)
            Log.i(TAG, "AudioTrack stopped written=${writtenFrames.get()} droppedLate=${droppedLate.get()}")
        }
    }

    private fun drainLoop() {
        runCatching { Process.setThreadPriority(Process.THREAD_PRIORITY_URGENT_AUDIO) }
        Log.i(TAG, "cc-audio-out drainLoop entered")
        while (running.get()) {
            val item = try {
                queue.poll(50, TimeUnit.MILLISECONDS)
            } catch (_: InterruptedException) {
                break
            } ?: continue
            if (item.playAtEpochUs > 0L) {
                val targetFeedUs = item.playAtEpochUs - trackLeadUs
                val waitUs = targetFeedUs - nowLocalUs()
                lastWaitUs = waitUs
                if (waitUs in -500_000L..-80_000L && queue.size > 4) {
                    val drops = droppedLate.incrementAndGet()
                    if (drops == 1L || drops % 50L == 0L) {
                        Log.w(TAG, "droppedLate=$drops waitUs=$waitUs q=${queue.size}")
                    }
                    continue
                }
                if (waitUs in 5_000L..500_000L) {
                    LockSupport.parkNanos(waitUs * 1_000L)
                }
            } else {
                lastWaitUs = 0L
            }
            if (!running.get()) break
            val t = synchronized(trackLock) {
                val active = track ?: return@synchronized null
                val targetGain = targetDuckPercent.coerceIn(0, 100) / 100.0f
                val diff = targetGain - currentGain
                if (kotlin.math.abs(diff) > 0.01f) {
                    // Smooth ramp across ~60 ms (20 ms per frame) avoids abrupt volume pops.
                    currentGain += diff.coerceIn(-0.25f, 0.25f)
                    runCatching { active.setVolume(currentGain) }
                } else if (currentGain != targetGain) {
                    currentGain = targetGain
                    runCatching { active.setVolume(currentGain) }
                }
                active
            } ?: break
            val rc = try {
                t.write(item.pcm, 0, item.pcm.size, AudioTrack.WRITE_BLOCKING)
            } catch (err: Exception) {
                Log.w(TAG, "AudioTrack.write threw: ${err.javaClass.simpleName}: ${err.message}")
                -1
            }
            lastWriteRc = rc
            if (rc < 0) {
                Log.w(TAG, "AudioTrack.write failed rc=$rc size=${item.pcm.size} playState=${t.playState}")
            } else {
                val n = writtenFrames.incrementAndGet()
                if (n == 1L || n % 50L == 0L) {
                    var peak = 0
                    for (s in item.pcm) {
                        val mag = kotlin.math.abs(s.toInt())
                        if (mag > peak) peak = mag
                    }
                    Log.d(
                        TAG,
                        "stats written=$n droppedLate=${droppedLate.get()} lastRc=$lastWriteRc q=${queue.size} " +
                            "waitUs=$lastWaitUs peak=$peak playState=${t.playState} head=${t.playbackHeadPosition} duck=$targetDuckPercent",
                    )
                }
            }
        }
        Log.i(TAG, "cc-audio-out drainLoop exited running=${running.get()}")
    }

    companion object {
        private const val TAG = "CcAudioHub"
    }
}
