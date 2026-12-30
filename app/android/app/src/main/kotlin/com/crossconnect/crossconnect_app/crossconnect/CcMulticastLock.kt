package com.crossconnect.crossconnect_app.crossconnect

import android.content.Context
import android.net.wifi.WifiManager
import android.util.Log

/** Small helper keeping multicast lock lifecycle out of [CrossConnectService]. */
object CcMulticastLock {
    private const val TAG = "CrossConnectService"

    fun acquire(context: Context, current: WifiManager.MulticastLock?): WifiManager.MulticastLock? {
        if (current?.isHeld == true) return current
        val wifi = context.applicationContext.getSystemService(Context.WIFI_SERVICE) as? WifiManager
            ?: return null
        return wifi.createMulticastLock("crossconnect_mdns").apply {
            setReferenceCounted(false)
            runCatching { acquire() }.onFailure {
                Log.w(TAG, "MulticastLock acquire failed: ${it.javaClass.simpleName}")
            }
        }
    }

    fun release(lock: WifiManager.MulticastLock?) {
        try {
            if (lock?.isHeld == true) {
                lock.release()
            }
        } catch (_: Exception) {
        }
    }
}
