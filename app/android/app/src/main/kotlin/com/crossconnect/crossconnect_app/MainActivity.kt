package com.crossconnect.crossconnect_app

import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.ServiceConnection
import android.os.Build
import android.os.IBinder
import com.crossconnect.crossconnect_app.crossconnect.CrossConnectService
import io.flutter.embedding.android.FlutterActivity

/**
 * Ephemeral Flutter UI host attaching to [CrossConnectService].
 *
 * Finishing or swiping away this Activity NEVER stops the Rust core or active QUIC sessions.
 * When `ACTION_DISCONNECT` stops the service, we unbind cleanly so the service can exit
 * without keeping a stale bound instance alive.
 */
class MainActivity : FlutterActivity() {
    private var bound = false
    private var boundService: CrossConnectService? = null

    private val lifecycleListener = CrossConnectService.LifecycleListener {
        unbindSafely()
    }

    private val connection = object : ServiceConnection {
        override fun onServiceConnected(name: ComponentName?, service: IBinder?) {
            val binder = service as? CrossConnectService.LocalBinder ?: return
            boundService = binder.service().also { it.addLifecycleListener(lifecycleListener) }
            bound = true
        }

        override fun onServiceDisconnected(name: ComponentName?) {
            boundService = null
            bound = false
        }
    }

    override fun onStart() {
        super.onStart()
        val intent = Intent(this, CrossConnectService::class.java)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            try {
                startForegroundService(intent)
            } catch (_: Exception) {
                // Keep UI usable even if OEM background start policy restricts auto-start.
            }
        } else {
            startService(intent)
        }
        bindService(intent, connection, Context.BIND_AUTO_CREATE)
    }

    override fun onStop() {
        unbindSafely()
        super.onStop()
    }

    private fun unbindSafely() {
        boundService?.removeLifecycleListener(lifecycleListener)
        boundService = null
        if (bound) {
            try {
                unbindService(connection)
            } catch (_: IllegalArgumentException) {
                // Already unbound by the system.
            }
            bound = false
        }
    }
}
