package com.crossconnect.crossconnect_app.crossconnect

import android.content.Context
import android.media.AudioAttributes
import android.media.AudioFocusRequest
import android.media.AudioFormat
import android.media.AudioManager
import android.media.AudioTrack
import android.media.session.MediaSession
import android.media.session.PlaybackState
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.Process
import android.util.Log
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.locks.LockSupport

/**
 * Android low-latency audio sink (`AudioTrack`), `MediaSession` TWS button bridge,
 * and `AudioFocus` call-ducking controller (`ADR-019`).
 */
class CcAudioHub(
    private val context: Context,
    private val onPlaybackActiveChanged: (Boolean) -> Unit,
    private val onMediaCommand: (Int) -> Unit,
    private val onCallDuckingChanged: (Boolean, Int) -> Unit,
) : CcAudioSink {
    private data class QueuedPcm(val pcm: ShortArray, val playAtEpochUs: Long)

    private val audioManager = context.getSystemService(Context.AUDIO_SERVICE) as? AudioManager
    private val mainHandler = Handler(Looper.getMainLooper())
    private val queue = ArrayBlockingQueue<QueuedPcm>(32)
    private val running = AtomicBoolean(false)
    private val writtenFrames = AtomicLong(0)
    private val droppedLate = AtomicLong(0)
    private val lifecycleLock = Any()
    private val trackLock = Any()
    @Volatile private var track: AudioTrack? = null
    @Volatile private var trackLeadUs = 40_000L
    @Volatile private var duckPercent = 100
    @Volatile private var lastWriteRc = 0
    @Volatile private var lastWaitUs = 0L
    private var writerThread: Thread? = null
    private var mediaSession: MediaSession? = null
    private var focusRequest: AudioFocusRequest? = null

    private val focusListener = AudioManager.OnAudioFocusChangeListener { change ->
        Log.i(TAG, "AudioFocus change=$change")
        when (change) {
            AudioManager.AUDIOFOCUS_LOSS_TRANSIENT_CAN_DUCK -> {
                setDucking(20)
                onCallDuckingChanged(true, 20)
            }
            AudioManager.AUDIOFOCUS_GAIN -> {
                setDucking(100)
                onCallDuckingChanged(false, 100)
            }
            AudioManager.AUDIOFOCUS_LOSS_TRANSIENT -> {
                setDucking(0)
                onCallDuckingChanged(true, 0)
            }
            else -> Unit
        }
    }

    override fun start(sampleRate: Int, channels: Int): Boolean = synchronized(lifecycleLock) {
        if (running.get()) return@synchronized true
        val chMask = if (channels <= 1) AudioFormat.CHANNEL_OUT_MONO else AudioFormat.CHANNEL_OUT_STEREO
        val minBuf = AudioTrack.getMinBufferSize(sampleRate, chMask, AudioFormat.ENCODING_PCM_16BIT)
        if (minBuf <= 0) {
            Log.w(TAG, "AudioTrack.getMinBufferSize failed: $minBuf")
            return@synchronized false
        }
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
        synchronized(trackLock) {
            track = created
            applyVolumeLocked(created, duckPercent)
        }
        queue.clear()
        return try {
            requestFocus()
            setupMediaSession()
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
        // Use >= 60 ms (low-latency) or >= 100 ms (standard fallback) to absorb Wi-Fi jitter.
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
        teardownMediaSession()
        abandonFocus()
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
        duckPercent = percent.coerceIn(0, 100)
        synchronized(trackLock) {
            track?.let { applyVolumeLocked(it, duckPercent) }
        }
        return true
    }

    override fun stop() = synchronized(lifecycleLock) {
        val wasRunning = running.getAndSet(false)
        val wt = writerThread
        writerThread = null
        wt?.interrupt()
        // Unblock WRITE_BLOCKING without holding trackLock across write().
        val existing = synchronized(trackLock) { track }
        existing?.let {
            runCatching { it.pause() }
            runCatching { it.flush() }
        }
        if (wt != null && wt !== Thread.currentThread()) {
            runCatching { wt.join(500) }
        }
        queue.clear()
        synchronized(trackLock) {
            track?.let { runCatching { it.release() } }
            track = null
        }
        teardownMediaSession()
        abandonFocus()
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
                // Feed AudioTrack slightly ahead of speaker deadline (Snapcast-style hardware pacing).
                val targetFeedUs = item.playAtEpochUs - trackLeadUs
                val waitUs = targetFeedUs - (System.currentTimeMillis() * 1_000L)
                lastWaitUs = waitUs
                if (waitUs in -500_000L..-80_000L && queue.size > 4) {
                    val drops = droppedLate.incrementAndGet()
                    if (drops == 1L || drops % 50L == 0L) {
                        Log.w(TAG, "droppedLate=$drops waitUs=$waitUs q=${queue.size}")
                    }
                    continue
                }
                if (waitUs in 5_000L..250_000L) {
                    LockSupport.parkNanos(waitUs * 1_000L)
                }
            } else {
                lastWaitUs = 0L
            }
            if (!running.get()) break
            val t = synchronized(trackLock) { track } ?: break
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
                            "waitUs=$lastWaitUs peak=$peak playState=${t.playState} head=${t.playbackHeadPosition} duck=$duckPercent",
                    )
                }
            }
        }
        Log.i(TAG, "cc-audio-out drainLoop exited running=${running.get()}")
    }

    private fun applyVolumeLocked(t: AudioTrack, pct: Int) {
        val vol = (pct.coerceIn(0, 100) / 100.0f)
        runCatching { t.setVolume(vol) }
    }

    private fun requestFocus() {
        val am = audioManager ?: return
        val rc = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val attrs = AudioAttributes.Builder()
                .setUsage(AudioAttributes.USAGE_MEDIA)
                .setContentType(AudioAttributes.CONTENT_TYPE_MUSIC)
                .build()
            val req = AudioFocusRequest.Builder(AudioManager.AUDIOFOCUS_GAIN)
                .setAudioAttributes(attrs)
                .setOnAudioFocusChangeListener(focusListener, mainHandler)
                .build()
            focusRequest = req
            runCatching { am.requestAudioFocus(req) }.getOrDefault(-1)
        } else {
            @Suppress("DEPRECATION")
            runCatching {
                am.requestAudioFocus(focusListener, AudioManager.STREAM_MUSIC, AudioManager.AUDIOFOCUS_GAIN)
            }.getOrDefault(-1)
        }
        Log.i(TAG, "requestAudioFocus rc=$rc")
    }

    private fun abandonFocus() {
        val am = audioManager ?: return
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            focusRequest?.let { runCatching { am.abandonAudioFocusRequest(it) } }
            focusRequest = null
        } else {
            @Suppress("DEPRECATION")
            runCatching { am.abandonAudioFocus(focusListener) }
        }
    }

    private fun setupMediaSession() {
        if (mediaSession != null) return
        // Always supply mainHandler: Rust tokio workers lack an Android Looper.
        runCatching {
            val session = MediaSession(context, "CrossConnectAudio").apply {
                setCallback(
                    object : MediaSession.Callback() {
                        override fun onPlay() = onMediaCommand(1)
                        override fun onPause() = onMediaCommand(1)
                        override fun onSkipToNext() = onMediaCommand(2)
                        override fun onSkipToPrevious() = onMediaCommand(3)
                        override fun onStop() = onMediaCommand(4)
                    },
                    mainHandler,
                )
                val state = PlaybackState.Builder()
                    .setActions(
                        PlaybackState.ACTION_PLAY or
                            PlaybackState.ACTION_PAUSE or
                            PlaybackState.ACTION_PLAY_PAUSE or
                            PlaybackState.ACTION_SKIP_TO_NEXT or
                            PlaybackState.ACTION_SKIP_TO_PREVIOUS or
                            PlaybackState.ACTION_STOP,
                    )
                    .setState(PlaybackState.STATE_PLAYING, PlaybackState.PLAYBACK_POSITION_UNKNOWN, 1.0f)
                    .build()
                setPlaybackState(state)
                isActive = true
            }
            mediaSession = session
            Log.i(TAG, "MediaSession active")
        }.onFailure { err ->
            Log.w(TAG, "MediaSession unavailable; continuing audio playback: ${err.javaClass.simpleName}: ${err.message}")
        }
    }

    private fun teardownMediaSession() {
        val had = mediaSession != null
        mediaSession?.let {
            runCatching { it.isActive = false }
            runCatching { it.release() }
        }
        mediaSession = null
        if (had) Log.i(TAG, "MediaSession released")
    }

    companion object {
        private const val TAG = "CcAudioHub"
    }
}
