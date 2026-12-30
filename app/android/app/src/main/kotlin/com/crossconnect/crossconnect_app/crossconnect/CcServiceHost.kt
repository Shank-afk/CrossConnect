package com.crossconnect.crossconnect_app.crossconnect

import android.content.Context
import android.os.Build
import android.util.Log
import java.io.File

/** Small helper keeping host bootstrap and status fallback out of [CrossConnectService]. */
internal object CcServiceHost {
    private const val TAG = "CrossConnectService"
    private const val DB_FILE_NAME = "crossconnect.sqlite"

    fun hasPersistedStoreFile(context: Context): Boolean {
        val db = File(context.filesDir, DB_FILE_NAME)
        return db.exists() && db.length() > 0L
    }

    fun startCore(context: Context, starter: (String, String) -> Boolean): Boolean {
        if (!CrossConnectApplication.ensureNativeLibraryLoaded()) {
            Log.e(TAG, "libcc_core.so not loaded; core remains stopped")
            return false
        }
        return try {
            if (!CrossConnectService.prepareHost(context.applicationContext)) {
                Log.w(TAG, "prepareHost returned false before nativeStartCore")
            }
            starter(context.filesDir.absolutePath, Build.MODEL ?: "Android Device").also {
                if (!it) Log.e(TAG, "nativeStartCore failed")
            }
        } catch (err: UnsatisfiedLinkError) {
            Log.e(TAG, "JNI bridge symbol missing: ${err.message}")
            false
        }
    }

    fun registerBridges(
        context: Context,
        register: (CcKeystore, CcPermissions) -> Boolean,
        bootstrap: (String, String) -> Boolean,
    ): Boolean {
        if (!CrossConnectApplication.ensureNativeLibraryLoaded()) return false
        val appCtx = context.applicationContext
        return try {
            val reg = register(CcKeystore(appCtx), CcPermissions(appCtx))
            val boot = bootstrap(appCtx.filesDir.absolutePath, Build.MODEL ?: "Android Device")
            if (!reg) Log.w(TAG, "nativeRegisterBridges returned false")
            if (!boot) Log.w(TAG, "nativeSetHostBootstrap returned false")
            reg && boot
        } catch (err: UnsatisfiedLinkError) {
            Log.e(TAG, "JNI bridge symbol missing during prepareHost: ${err.message}")
            false
        }
    }
}
