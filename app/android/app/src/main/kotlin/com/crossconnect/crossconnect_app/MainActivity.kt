package com.crossconnect.crossconnect_app

import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.ServiceConnection
import android.os.Build
import android.os.Bundle
import android.os.IBinder
import com.crossconnect.crossconnect_app.crossconnect.CrossConnectService
import io.flutter.embedding.android.FlutterActivity
import io.flutter.embedding.engine.FlutterEngine
import io.flutter.plugin.common.MethodChannel

/**
 * Ephemeral Flutter UI host attaching to [CrossConnectService].
 *
 * Finishing or swiping away this Activity NEVER stops the Rust core or active QUIC sessions.
 * Also forwards validated `cc://pair/v1?...` deep links (e.g., from Google Lens / system camera)
 * to Flutter so pairing pre-fills cleanly and still requires explicit user confirmation.
 */
class MainActivity : FlutterActivity() {
    private var bound = false
    private var boundService: CrossConnectService? = null
    private var hostChannel: MethodChannel? = null
    private var hostReady = false
    private var pendingPairUri: String? = null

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

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        capturePairUri(intent, deliverLive = false)
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        capturePairUri(intent, deliverLive = true)
    }

    override fun configureFlutterEngine(flutterEngine: FlutterEngine) {
        super.configureFlutterEngine(flutterEngine)
        hostChannel = MethodChannel(flutterEngine.dartExecutor.binaryMessenger, HOST_CHANNEL)
            .also { channel ->
                channel.setMethodCallHandler { call, result ->
                    when (call.method) {
                        "markHostReady" -> {
                            hostReady = true
                            val uri = pendingPairUri
                            pendingPairUri = null
                            result.success(uri)
                        }
                        "takePendingPairUri" -> {
                            val uri = pendingPairUri
                            pendingPairUri = null
                            result.success(uri)
                        }
                        "restartService" -> {
                            startServiceAndBind()
                            result.success(null)
                        }
                        else -> result.notImplemented()
                    }
                }
            }
    }

    override fun onStart() {
        super.onStart()
        startServiceAndBind()
    }

    override fun onStop() {
        unbindSafely()
        super.onStop()
    }

    private fun startServiceAndBind() {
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
        if (!bound) {
            bindService(intent, connection, Context.BIND_AUTO_CREATE)
        }
    }

    private fun capturePairUri(intent: Intent?, deliverLive: Boolean) {
        if (intent?.action != Intent.ACTION_VIEW) {
            return
        }
        val uri = intent.data ?: return
        val raw = uri.toString()
        val valid = raw.startsWith("cc://pair/v1?") &&
            uri.scheme == "cc" &&
            uri.host == "pair" &&
            uri.path == "/v1" &&
            uri.userInfo == null &&
            uri.port == -1 &&
            uri.fragment == null &&
            !uri.encodedQuery.isNullOrEmpty() &&
            raw.length <= MAX_PAIR_URI_LEN
        if (!valid) {
            return
        }
        val ch = hostChannel
        if (deliverLive && hostReady && ch != null) {
            ch.invokeMethod("onPairUri", raw)
        } else {
            pendingPairUri = raw
        }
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

    companion object {
        private const val HOST_CHANNEL = "com.crossconnect/host"
        private const val MAX_PAIR_URI_LEN = 2048
    }
}
