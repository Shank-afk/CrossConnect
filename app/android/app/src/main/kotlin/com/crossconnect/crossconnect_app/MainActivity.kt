package com.crossconnect.crossconnect_app

import android.app.Activity
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.ServiceConnection
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.IBinder
import android.view.KeyEvent
import android.view.MotionEvent
import java.util.concurrent.Executors
import com.crossconnect.crossconnect_app.crossconnect.CcFilePicker
import com.crossconnect.crossconnect_app.crossconnect.CrossConnectService
import com.crossconnect.crossconnect_app.crossconnect.CrossConnectTileService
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
    private var filesChannel: MethodChannel? = null
    private var pendingPickerResult: MethodChannel.Result? = null
    private var pendingSharedPaths: List<String>? = null
    private var pendingSendClipboard = false
    private val ioExecutor = Executors.newSingleThreadExecutor { r ->
        Thread(r, "cc-main-io").apply { isDaemon = true }
    }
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
            if (pendingSendClipboard && hasWindowFocus()) {
                pendingSendClipboard = false
                boundService?.triggerReadClipboardNow()
            }
        }

        override fun onServiceDisconnected(name: ComponentName?) {
            boundService = null
            bound = false
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        if (intent?.action == CrossConnectTileService.ACTION_SEND_CLIPBOARD) {
            pendingSendClipboard = true
        }
        capturePairUri(intent, deliverLive = false)
        captureSharedIntent(intent)
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        capturePairUri(intent, deliverLive = true)
        captureSharedIntent(intent)
        if (intent.action == CrossConnectTileService.ACTION_SEND_CLIPBOARD) {
            val svc = boundService
            if (svc != null && hasWindowFocus()) {
                pendingSendClipboard = false
                svc.triggerReadClipboardNow()
                intent.action = Intent.ACTION_MAIN
            } else {
                pendingSendClipboard = true
            }
        }
    }

    override fun onWindowFocusChanged(hasFocus: Boolean) {
        super.onWindowFocusChanged(hasFocus)
        if (!hasFocus) return
        val svc = boundService
        if (svc != null) {
            // Android 10+ allows clipboard reads while focused; Rust enforces pause,
            // concealed-item skip, allow_clipboard, and 10 s SHA-256 dedup.
            pendingSendClipboard = false
            if (intent?.action == CrossConnectTileService.ACTION_SEND_CLIPBOARD) {
                intent?.action = Intent.ACTION_MAIN
            }
            svc.triggerReadClipboardNow()
        } else if (intent?.action == CrossConnectTileService.ACTION_SEND_CLIPBOARD) {
            pendingSendClipboard = true
        }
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
        filesChannel = MethodChannel(flutterEngine.dartExecutor.binaryMessenger, FILES_CHANNEL)
            .also { channel ->
                channel.setMethodCallHandler { call, result ->
                    when (call.method) {
                        "pickFile" -> {
                            if (pendingPickerResult != null) {
                                result.error("PICKER_BUSY", "A file picker is already open", null)
                            } else {
                                pendingPickerResult = result
                                CcFilePicker.openFilePicker(this)
                            }
                        }
                        "pickDirectory" -> {
                            result.error(
                                "UNSUPPORTED",
                                "Folder picker uses POSIX paths; type the folder path on Android.",
                                null,
                            )
                        }
                        "takeSharedFiles" -> {
                            val items = pendingSharedPaths
                            pendingSharedPaths = null
                            result.success(items)
                        }
                        else -> result.notImplemented()
                    }
                }
            }
    }

    @Deprecated("Deprecated in Java")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == CcFilePicker.REQ_PICK_FILE) {
            val cb = pendingPickerResult
            pendingPickerResult = null
            if (resultCode != Activity.RESULT_OK || data?.data == null) {
                cb?.success(null)
                return
            }
            val uri = data.data!!
            ioExecutor.execute {
                val staged = CcFilePicker.stageUriToCache(this, uri)
                runOnUiThread { cb?.success(staged) }
            }
        }
    }

    private fun captureSharedIntent(intent: Intent?) {
        if (intent?.action != Intent.ACTION_SEND && intent?.action != Intent.ACTION_SEND_MULTIPLE) {
            return
        }
        val uris: List<Uri> = if (intent.action == Intent.ACTION_SEND) {
            @Suppress("DEPRECATION")
            listOfNotNull(intent.getParcelableExtra(Intent.EXTRA_STREAM))
        } else {
            @Suppress("DEPRECATION")
            intent.getParcelableArrayListExtra<Uri>(Intent.EXTRA_STREAM) ?: emptyList()
        }
        if (uris.isEmpty()) return
        ioExecutor.execute {
            val staged = uris.mapNotNull { CcFilePicker.stageUriToCache(this, it) }
            if (staged.isEmpty()) return@execute
            runOnUiThread {
                val ch = filesChannel
                if (ch != null && hostReady) {
                    ch.invokeMethod("onDroppedFiles", staged)
                } else {
                    pendingSharedPaths = (pendingSharedPaths ?: emptyList()) + staged
                }
            }
        }
    }

    override fun onDestroy() {
        ioExecutor.shutdownNow()
        super.onDestroy()
    }

    override fun dispatchGenericMotionEvent(event: MotionEvent): Boolean {
        if (boundService?.handleGamepadMotion(event) == true) return true
        return super.dispatchGenericMotionEvent(event)
    }

    override fun dispatchKeyEvent(event: KeyEvent): Boolean {
        if (boundService?.handleGamepadKey(event) == true) return true
        return super.dispatchKeyEvent(event)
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
        private const val FILES_CHANNEL = "com.crossconnect/files"
        private const val MAX_PAIR_URI_LEN = 2048
    }
}
