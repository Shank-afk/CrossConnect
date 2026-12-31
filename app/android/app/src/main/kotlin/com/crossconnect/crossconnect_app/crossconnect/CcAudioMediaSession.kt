package com.crossconnect.crossconnect_app.crossconnect

import android.content.Context
import android.media.AudioAttributes
import android.media.AudioFocusRequest
import android.media.AudioManager
import android.media.session.MediaSession
import android.media.session.PlaybackState
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.util.Log

/**
 * Manages Android `MediaSession` TWS button forwarding and `AudioFocus` call-ducking
 * separately from `CcAudioHub`'s PCM ring buffer (`ADR-019`).
 */
internal class CcAudioMediaSession(
    private val context: Context,
    private val onMediaCommand: (Int) -> Unit,
    private val onFocusDuckPercent: (Boolean, Int) -> Unit,
) {
    private val audioManager = context.getSystemService(Context.AUDIO_SERVICE) as? AudioManager
    private val mainHandler = Handler(Looper.getMainLooper())
    private var mediaSession: MediaSession? = null
    private var focusRequest: AudioFocusRequest? = null

    private val focusListener = AudioManager.OnAudioFocusChangeListener { change ->
        Log.i(TAG, "AudioFocus change=$change")
        when (change) {
            AudioManager.AUDIOFOCUS_LOSS_TRANSIENT_CAN_DUCK -> onFocusDuckPercent(true, 20)
            AudioManager.AUDIOFOCUS_GAIN -> onFocusDuckPercent(false, 100)
            AudioManager.AUDIOFOCUS_LOSS_TRANSIENT -> onFocusDuckPercent(true, 0)
            else -> Unit
        }
    }

    fun requestFocus() {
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

    fun abandonFocus() {
        val am = audioManager ?: return
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            focusRequest?.let { runCatching { am.abandonAudioFocusRequest(it) } }
            focusRequest = null
        } else {
            @Suppress("DEPRECATION")
            runCatching { am.abandonAudioFocus(focusListener) }
        }
    }

    fun activateMediaSession() {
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

    fun releaseMediaSession() {
        val had = mediaSession != null
        mediaSession?.let {
            runCatching { it.isActive = false }
            runCatching { it.release() }
        }
        mediaSession = null
        if (had) Log.i(TAG, "MediaSession released")
    }

    companion object {
        private const val TAG = "CcAudioMediaSession"
    }
}
