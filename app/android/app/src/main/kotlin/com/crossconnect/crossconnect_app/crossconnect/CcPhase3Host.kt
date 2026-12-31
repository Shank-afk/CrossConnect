package com.crossconnect.crossconnect_app.crossconnect

import android.content.Context
import android.os.Handler
import android.os.Looper
import android.util.Log
import androidx.core.app.ServiceCompat

/**
 * Keeps Phase 3 audio (`CcAudioHub`) and gamepad (`CcGamepadHub`) orchestration
 * modular so `CrossConnectService` remains concise and leak-free.
 */
internal class CcPhase3Host(
    private val service: CrossConnectService,
    context: Context,
    private val isStopping: () -> Boolean,
) {
    private val mainHandler = Handler(Looper.getMainLooper())
    private val stopLock = Any()

    val audioHub = CcAudioHub(
        context = context,
        onPlaybackActiveChanged = { active -> updateForegroundPlaybackType(active) },
        onMediaCommand = { key -> CrossConnectService.sendMediaCommandNative(key) },
        onCallDuckingChanged = { active, pct -> CrossConnectService.setCallDuckingNative(active, pct) },
    )
    val gamepadHub = CcGamepadHub(
        context = context,
        onStateChanged = { padId, buttons, lx, ly, rx, ry, lt, rt ->
            CrossConnectService.pushGamepadStateNative(padId, buttons, lx, ly, rx, ry, lt, rt)
        },
        onPresenceChanged = { padId, connected, name, hasRumble ->
            CrossConnectService.announceGamepadNative(padId, connected, name, hasRumble)
        },
    )

    fun start() {
        gamepadHub.start()
        runCatching { CrossConnectService.registerPhase3Native(audioHub, gamepadHub) }
            .onFailure { Log.w(TAG, "registerPhase3Native failed: ${it.javaClass.simpleName}") }
    }

    fun stop(joinAudio: Boolean = true) = synchronized(stopLock) {
        audioHub.stop(joinWriter = joinAudio)
        gamepadHub.stop()
        runCatching { CrossConnectService.unregisterPhase3Native() }
            .onFailure { Log.w(TAG, "unregisterPhase3Native failed: ${it.javaClass.simpleName}") }
    }

    private fun updateForegroundPlaybackType(mediaPlaybackActive: Boolean) {
        mainHandler.post {
            if (isStopping()) return@post
            val notification = CcServiceNotifications.build(service, service.currentStatusSummary())
            val mask = CcServiceNotifications.foregroundServiceTypeMask(service, mediaPlaybackActive)
            runCatching {
                ServiceCompat.startForeground(service, CcServiceNotifications.NOTIFICATION_ID, notification, mask)
                Log.i(TAG, "Updated FGS mask=0x${mask.toString(16)} mediaPlayback=$mediaPlaybackActive")
            }.onFailure { err ->
                Log.w(TAG, "FGS mediaPlayback update failed: ${err.javaClass.simpleName}: ${err.message}")
            }
        }
    }

    companion object {
        private const val TAG = "CcPhase3Host"
    }
}
