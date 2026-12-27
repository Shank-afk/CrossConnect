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
import java.io.File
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
        if (isStickyRestart && !hasPersistedStoreFile()) {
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
        scheduleBootstrap(isStickyRestart = isStickyRestart)
        return START_STICKY
    }

    override fun onDestroy() {
        stopping = true
        foregroundActive = false
        if (serviceRef?.get() === this) {
            serviceRef = null
        }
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
        if (coreStarted || stopping) {
            return
        }
        if (!CrossConnectApplication.ensureNativeLibraryLoaded()) {
            Log.e(TAG, "libcc_core.so not loaded; core remains stopped")
            return
        }
        try {
            if (!prepareHost(applicationContext)) {
                Log.w(TAG, "prepareHost returned false before nativeStartCore")
            }
            val started = nativeStartCore(filesDir.absolutePath, Build.MODEL ?: "Android Device")
            synchronized(coreLock) {
                coreStarted = started
            }
            if (!started) {
                Log.e(TAG, "nativeStartCore failed")
            }
        } catch (err: UnsatisfiedLinkError) {
            Log.e(TAG, "JNI bridge symbol missing: ${err.message}")
        }
    }

    private fun shutdownCore(onlyIfStopping: Boolean = false) {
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

    private fun hasPersistedStoreFile(): Boolean {
        val db = File(filesDir, DB_FILE_NAME)
        return db.exists() && db.length() > 0L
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

    private fun safeStatusSummary(): String {
        if (!coreStarted) {
            return "CrossConnect · Starting"
        }
        return try {
            nativeGetStatusSummary()
        } catch (_: UnsatisfiedLinkError) {
            "CrossConnect · Ready"
        }
    }

    private fun safeHasActiveOrPairedPeers(): Boolean {
        return try {
            nativeHasActiveOrPairedPeers()
        } catch (_: UnsatisfiedLinkError) {
            false
        }
    }

    private fun acquireMulticastLock() {
        if (multicastLock?.isHeld == true) return
        val wifi = applicationContext.getSystemService(Context.WIFI_SERVICE) as? WifiManager ?: return
        multicastLock = wifi.createMulticastLock("crossconnect_mdns").apply {
            setReferenceCounted(false)
            runCatching { acquire() }.onFailure { Log.w(TAG, "MulticastLock acquire failed: ${it.javaClass.simpleName}") }
        }
    }

    private fun releaseMulticastLock() {
        try {
            if (multicastLock?.isHeld == true) {
                multicastLock?.release()
            }
        } catch (_: Exception) {
        }
        multicastLock = null
    }

    companion object {
        private const val TAG = "CrossConnectService"
        private const val DB_FILE_NAME = "crossconnect.sqlite"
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

        /**
         * Registers native Keystore/permission shims and bootstrap defaults once
         * per process without starting SQLite, QUIC, or mDNS.
         */
        fun prepareHost(context: Context): Boolean {
            if (hostPrepared) {
                return true
            }
            synchronized(this) {
                if (hostPrepared) {
                    return true
                }
                if (!CrossConnectApplication.ensureNativeLibraryLoaded()) {
                    return false
                }
                val appCtx = context.applicationContext
                return try {
                    val registered = nativeRegisterBridges(
                        CcKeystore(appCtx),
                        CcPermissions(appCtx),
                    )
                    val bootstrapped = nativeSetHostBootstrap(
                        appCtx.filesDir.absolutePath,
                        Build.MODEL ?: "Android Device",
                    )
                    if (!registered) {
                        Log.w(TAG, "nativeRegisterBridges returned false")
                    }
                    if (!bootstrapped) {
                        Log.w(TAG, "nativeSetHostBootstrap returned false")
                    }
                    hostPrepared = registered && bootstrapped
                    hostPrepared
                } catch (err: UnsatisfiedLinkError) {
                    Log.e(TAG, "JNI bridge symbol missing during prepareHost: ${err.message}")
                    false
                }
            }
        }

        @JvmStatic
        private external fun nativeRegisterBridges(keystore: CcKeystore, permissions: CcPermissions): Boolean

        @JvmStatic
        private external fun nativeSetHostBootstrap(dataDir: String, displayName: String): Boolean

        @JvmStatic
        private external fun nativeStartCore(dataDir: String, displayName: String): Boolean

        @JvmStatic
        private external fun nativeStopCore()

        @JvmStatic
        private external fun nativeHasActiveOrPairedPeers(): Boolean

        @JvmStatic
        private external fun nativeGetStatusSummary(): String
    }
}
