package com.crossconnect.crossconnect_app.crossconnect

import android.app.Service
import android.content.Context
import android.content.Intent
import android.net.wifi.WifiManager
import android.os.Binder
import android.os.Build
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.util.Log
import androidx.core.app.ServiceCompat
import java.lang.ref.WeakReference
import java.util.concurrent.CopyOnWriteArraySet
import java.util.concurrent.Executors
import java.util.concurrent.RejectedExecutionException

/**
 * Long-lived Foreground Service owning the Rust `cc-core` runtime on Android.
 *
 * Runs blocking native/SQLite/Keystore/QUIC/mDNS startup and teardown on a dedicated
 * single-thread executor so the main thread never risks ANRs. Survives `MainActivity`
 * destruction, app-swipe, and screen-off events.
 */
class CrossConnectService : Service() {
    fun interface LifecycleListener {
        fun onCoreStopped()
    }

    private val localBinder = LocalBinder()
    private val mainHandler = Handler(Looper.getMainLooper())
    private val coreLock = Any()
    private val listeners = CopyOnWriteArraySet<LifecycleListener>()

    private var multicastLock: WifiManager.MulticastLock? = null
    private var networkMonitor: CcNetworkMonitor? = null
    private var clipboard: CcClipboard? = null
    @Volatile private var phase3Host: CcPhase3Host? = null
    @Volatile private var coreStarted = false
    @Volatile private var startQueued = false
    @Volatile private var stopping = false
    @Volatile private var foregroundActive = false

    inner class LocalBinder : Binder() {
        fun service(): CrossConnectService = this@CrossConnectService
    }

    fun addLifecycleListener(listener: LifecycleListener) {
        listeners.add(listener)
    }

    fun removeLifecycleListener(listener: LifecycleListener) {
        listeners.remove(listener)
    }

    override fun onCreate() {
        super.onCreate()
        serviceRef = WeakReference(this)
        CcServiceNotifications.createChannel(this)
    }

    override fun onBind(intent: Intent?): IBinder {
        if (!stopping && foregroundActive && CcServiceNotifications.hasConnectedDevicePrerequisites(this)) {
            scheduleBootstrap(isStickyRestart = false)
        }
        return localBinder
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_DISCONNECT) {
            stopping = true
            notifyCoreStoppedOnMain()
            shutdownCoreAndStop()
            return START_NOT_STICKY
        }

        val isStickyRestart = intent == null
        if (!CcServiceNotifications.hasConnectedDevicePrerequisites(this)) {
            Log.w(TAG, "Missing connectedDevice prerequisites; stopping service cleanly")
            stopping = true
            notifyCoreStoppedOnMain()
            shutdownCoreAndStop()
            return START_NOT_STICKY
        }

        // Fast-path check before FGS promotion or Rust startup on sticky restarts.
        if (isStickyRestart && !CcServiceHost.hasPersistedStoreFile(this)) {
            Log.i(TAG, "START_STICKY restart with no stored database; stopping cleanly")
            stopping = true
            stopSelf()
            return START_NOT_STICKY
        }

        stopping = false
        if (!promoteToForeground()) {
            Log.w(TAG, "Unable to promote Foreground Service; stopping cleanly")
            stopping = true
            foregroundActive = false
            notifyCoreStoppedOnMain()
            shutdownCoreAndStop()
            return START_NOT_STICKY
        }

        foregroundActive = true
        acquireMulticastLock()
        val monitor = networkMonitor ?: CcNetworkMonitor(this) {
            if (coreStarted && !stopping) runCatching { nativeOnNetworkChanged() }
        }.also { networkMonitor = it }
        monitor.start()
        val cb = clipboard ?: CcClipboard(applicationContext).also { clipboard = it }
        cb.startScreenshotObserver()
        runCatching { nativeRegisterClipboardBridge(cb) }
        val p3 = phase3Host ?: CcPhase3Host(this, applicationContext) { stopping }.also { phase3Host = it }
        p3.start()
        scheduleBootstrap(isStickyRestart = isStickyRestart)
        return START_STICKY
    }

    override fun onDestroy() {
        stopping = true
        foregroundActive = false
        if (serviceRef?.get() === this) {
            serviceRef = null
        }
        networkMonitor?.stop(); networkMonitor = null
        clipboard?.stopScreenshotObserver(); clipboard = null
        phase3Host?.stop(joinAudio = false); phase3Host = null
        releaseMulticastLock()
        try {
            lifecycleExecutor.execute { shutdownCore() }
        } catch (_: RejectedExecutionException) {
            shutdownCore()
        }
        super.onDestroy()
    }

    fun refreshNotification() {
        if (!coreStarted || stopping) {
            return
        }
        try {
            CcServiceNotifications.notify(this, safeStatusSummary())
        } catch (err: Exception) {
            Log.w(TAG, "Notification refresh failed: ${err.javaClass.simpleName}")
        }
    }

    private fun scheduleBootstrap(isStickyRestart: Boolean) {
        synchronized(coreLock) {
            if (stopping || coreStarted || startQueued) {
                if (coreStarted && !stopping) {
                    refreshNotification()
                }
                return
            }
            startQueued = true
        }
        try {
            lifecycleExecutor.execute {
                try {
                    bootstrapRustCore()
                    if (stopping) {
                        shutdownCore(onlyIfStopping = true)
                        return@execute
                    }
                    if (isStickyRestart && coreStarted && !safeHasActiveOrPairedPeers()) {
                        Log.i(TAG, "START_STICKY restart with no paired/active peers; stopping cleanly")
                        mainHandler.post {
                            if (!stopping) {
                                stopping = true
                                notifyCoreStoppedOnMain()
                                shutdownCoreAndStop()
                            }
                        }
                        return@execute
                    }
                    refreshNotification()
                } finally {
                    synchronized(coreLock) {
                        startQueued = false
                    }
                }
            }
        } catch (_: RejectedExecutionException) {
            synchronized(coreLock) {
                startQueued = false
            }
        }
    }

    private fun bootstrapRustCore() {
        if (coreStarted || stopping) return
        val started = CcServiceHost.startCore(applicationContext, ::nativeStartCore)
        synchronized(coreLock) { coreStarted = started }
    }

    private fun shutdownCore(onlyIfStopping: Boolean = false) {
        networkMonitor?.stop(); networkMonitor = null
        clipboard?.stopScreenshotObserver(); clipboard = null
        phase3Host?.stop(joinAudio = true); phase3Host = null
        releaseMulticastLock()
        val shouldStop = synchronized(coreLock) {
            if (!coreStarted || (onlyIfStopping && !stopping)) {
                false
            } else {
                coreStarted = false
                true
            }
        }
        if (shouldStop) {
            try {
                nativeStopCore()
            } catch (err: UnsatisfiedLinkError) {
                Log.w(TAG, "nativeStopCore unavailable: ${err.message}")
            }
        }
    }
    private fun shutdownCoreAndStop() {
        networkMonitor?.stop(); networkMonitor = null
        clipboard?.stopScreenshotObserver(); clipboard = null
        phase3Host?.stop(joinAudio = false); phase3Host = null
        releaseMulticastLock()
        try {
            lifecycleExecutor.execute {
                shutdownCore(onlyIfStopping = true)
                mainHandler.post {
                    if (stopping) {
                        stopForeground(STOP_FOREGROUND_REMOVE)
                        stopSelf()
                    }
                }
            }
        } catch (_: RejectedExecutionException) {
            shutdownCore(onlyIfStopping = true)
            if (stopping) {
                stopForeground(STOP_FOREGROUND_REMOVE)
                stopSelf()
            }
        }
    }

    private fun notifyCoreStoppedOnMain() {
        val dispatch = Runnable {
            for (listener in listeners) {
                listener.onCoreStopped()
            }
        }
        if (Looper.myLooper() == Looper.getMainLooper()) {
            dispatch.run()
        } else {
            mainHandler.post(dispatch)
        }
    }

    private fun promoteToForeground(): Boolean {
        val notification = CcServiceNotifications.build(this, safeStatusSummary())
        val fgsType = CcServiceNotifications.foregroundServiceTypeMask(this)
        return try {
            ServiceCompat.startForeground(
                this,
                CcServiceNotifications.NOTIFICATION_ID,
                notification,
                fgsType,
            )
            true
        } catch (err: Exception) {
            Log.e(TAG, "startForeground failed: ${err.javaClass.simpleName}: ${err.message}")
            false
        }
    }

    private fun safeStatusSummary(): String = if (!coreStarted) "CrossConnect · Starting" else runCatching { nativeGetStatusSummary() }.getOrDefault("CrossConnect · Ready")
    private fun safeHasActiveOrPairedPeers(): Boolean = runCatching { nativeHasActiveOrPairedPeers() }.getOrDefault(false)
    fun currentStatusSummary(): String = safeStatusSummary()
    fun handleGamepadKey(ev: android.view.KeyEvent): Boolean = phase3Host?.gamepadHub?.handleKeyEvent(ev) == true
    fun handleGamepadMotion(ev: android.view.MotionEvent): Boolean = phase3Host?.gamepadHub?.handleMotionEvent(ev) == true
    private fun acquireMulticastLock() { multicastLock = CcMulticastLock.acquire(this, multicastLock) }
    private fun releaseMulticastLock() { CcMulticastLock.release(multicastLock); multicastLock = null }
    fun triggerReadClipboardNow() { clipboard?.readAndPushOnFocus() }

    companion object {
        private const val TAG = "CrossConnectService"
        const val ACTION_DISCONNECT = "com.crossconnect.action.DISCONNECT"

        @Volatile
        private var hostPrepared: Boolean = false

        @Volatile
        private var serviceRef: WeakReference<CrossConnectService>? = null

        // Shared single-thread executor so an old instance's onDestroy teardown
        // cannot race a newly recreated instance's nativeStartCore.
        private val lifecycleExecutor = Executors.newSingleThreadExecutor { runnable ->
            Thread(runnable, "cc-core-lifecycle").apply { isDaemon = true }
        }

        /** JNI callback invoked by Rust `cc-core` when peer/session status changes. */
        @JvmStatic
        fun onNativeStatusChanged() {
            serviceRef?.get()?.refreshNotification()
        }

        @JvmStatic
        fun attachInputInjector(service: CrossConnectAccessibilityService?) {
            if (CrossConnectApplication.ensureNativeLibraryLoaded()) {
                runCatching { nativeRegisterInputInjectBridge(service) }
            }
        }

        @JvmStatic
        fun pushClipboardToNative(mime: String, data: ByteArray, concealed: Boolean, isScreenshot: Boolean) {
            if (!CrossConnectApplication.ensureNativeLibraryLoaded()) return
            runCatching { nativePushClipboardItem(mime, data, concealed, isScreenshot) }
                .onFailure { Log.w(TAG, "nativePushClipboardItem threw ${it.javaClass.simpleName}") }
        }
        fun registerPhase3Native(audioHub: CcAudioHub, gamepadHub: CcGamepadHub) {
            if (CrossConnectApplication.ensureNativeLibraryLoaded()) {
                runCatching { nativeRegisterPhase3Bridges(audioHub, gamepadHub) }
            }
        }
        fun unregisterPhase3Native() {
            if (CrossConnectApplication.ensureNativeLibraryLoaded()) {
                runCatching { nativeUnregisterPhase3Bridges() }
            }
        }
        fun pushGamepadStateNative(padId: Int, buttons: Int, lx: Int, ly: Int, rx: Int, ry: Int, lt: Int, rt: Int) {
            if (CrossConnectApplication.ensureNativeLibraryLoaded()) {
                runCatching { nativePushGamepadState(padId, buttons, lx, ly, rx, ry, lt, rt) }
            }
        }
        fun announceGamepadNative(padId: Int, connected: Boolean, name: String, hasRumble: Boolean) {
            if (CrossConnectApplication.ensureNativeLibraryLoaded()) {
                runCatching { nativeAnnounceGamepad(padId, connected, name, hasRumble) }
            }
        }
        fun sendMediaCommandNative(keyCode: Int) {
            if (CrossConnectApplication.ensureNativeLibraryLoaded()) {
                runCatching { nativeSendMediaCommand(keyCode) }
            }
        }
        fun setCallDuckingNative(active: Boolean, percent: Int) {
            if (CrossConnectApplication.ensureNativeLibraryLoaded()) {
                runCatching { nativeSetCallDucking(active, percent) }
            }
        }

        /**
         * Registers native Keystore/permission shims and bootstrap defaults once
         * per process without starting SQLite, QUIC, or mDNS.
         */
        fun prepareHost(context: Context): Boolean {
            if (hostPrepared) return true
            synchronized(this) {
                if (hostPrepared) return true
                hostPrepared = CcServiceHost.registerBridges(
                    context,
                    ::nativeRegisterBridges,
                    ::nativeSetHostBootstrap,
                )
                return hostPrepared
            }
        }

        @JvmStatic private external fun nativeRegisterBridges(keystore: CcKeystore, permissions: CcPermissions): Boolean
        @JvmStatic private external fun nativeSetHostBootstrap(dataDir: String, displayName: String): Boolean
        @JvmStatic private external fun nativeStartCore(dataDir: String, displayName: String): Boolean
        @JvmStatic private external fun nativeStopCore()
        @JvmStatic private external fun nativeHasActiveOrPairedPeers(): Boolean
        @JvmStatic private external fun nativeGetStatusSummary(): String
        @JvmStatic private external fun nativeRegisterClipboardBridge(clipboard: CcClipboard): Boolean
        @JvmStatic private external fun nativeRegisterInputInjectBridge(injector: Any?): Boolean
        @JvmStatic private external fun nativePushClipboardItem(mime: String, bytes: ByteArray, concealed: Boolean, isScreenshot: Boolean): Int
        @JvmStatic private external fun nativeTriggerLocalPanic()
        @JvmStatic private external fun nativeOnNetworkChanged()
        @JvmStatic private external fun nativeRegisterPhase3Bridges(audioHub: CcAudioHub, gamepadHub: CcGamepadHub): Boolean
        @JvmStatic private external fun nativeUnregisterPhase3Bridges()
        @JvmStatic private external fun nativePushGamepadState(padId: Int, buttons: Int, lx: Int, ly: Int, rx: Int, ry: Int, lt: Int, rt: Int)
        @JvmStatic private external fun nativeAnnounceGamepad(padId: Int, connected: Boolean, name: String, hasRumble: Boolean)
        @JvmStatic private external fun nativeSendMediaCommand(keyCode: Int)
        @JvmStatic private external fun nativeSetCallDucking(active: Boolean, percent: Int)
    }
}
