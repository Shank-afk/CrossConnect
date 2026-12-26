package com.crossconnect.crossconnect_app.crossconnect

import android.app.Application
import android.util.Log

/**
 * Process entry point loading `libcc_core.so` once before either the
 * Foreground Service or ephemeral Flutter UI attaches.
 */
class CrossConnectApplication : Application() {
    override fun onCreate() {
        super.onCreate()
        if (ensureNativeLibraryLoaded()) {
            // Register Keystore/permission shims and writable data_dir before
            // MainActivity launches Dart (avoids cold-launch init race against
            // async Service binding). Heavy SQLite/QUIC/mDNS startup still lives
            // inside CrossConnectService.
            CrossConnectService.prepareHost(this)
        }
    }

    companion object {
        private const val TAG = "CrossConnectApp"

        @Volatile
        var nativeLoaded: Boolean = false
            private set

        fun ensureNativeLibraryLoaded(): Boolean {
            if (nativeLoaded) {
                return true
            }
            synchronized(this) {
                if (nativeLoaded) {
                    return true
                }
                return try {
                    System.loadLibrary("cc_core")
                    nativeLoaded = true
                    true
                } catch (err: UnsatisfiedLinkError) {
                    Log.e(TAG, "Failed to load libcc_core.so: ${err.message}")
                    false
                }
            }
        }
    }
}
