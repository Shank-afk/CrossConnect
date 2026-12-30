package com.crossconnect.crossconnect_app.crossconnect

import android.content.Context
import android.net.wifi.WifiManager
import android.os.Build
import android.util.Log

/** Small helper keeping multicast & low-latency Wi-Fi lock lifecycles out of [CrossConnectService]. */
object CcMulticastLock {
    private const val TAG = "CrossConnectService"
    @Volatile private var wifiLock: WifiManager.WifiLock? = null

    fun acquire(context: Context, current: WifiManager.MulticastLock?): WifiManager.MulticastLock? {
        val wifi = context.applicationContext.getSystemService(Context.WIFI_SERVICE) as? WifiManager
            ?: return current
        if (wifiLock?.isHeld != true) {
            @Suppress("DEPRECATION")
            val mode = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                WifiManager.WIFI_MODE_FULL_LOW_LATENCY
            } else {
                WifiManager.WIFI_MODE_FULL_HIGH_PERF
            }
            wifiLock = wifi.createWifiLock(mode, "crossconnect_wifi_perf").apply {
                setReferenceCounted(false)
                runCatching { acquire() }.onFailure {
                    Log.w(TAG, "WifiLock acquire failed: ${it.javaClass.simpleName}")
                }
            }
        }
        if (current?.isHeld == true) return current
        return wifi.createMulticastLock("crossconnect_mdns").apply {
            setReferenceCounted(false)
            runCatching { acquire() }.onFailure {
                Log.w(TAG, "MulticastLock acquire failed: ${it.javaClass.simpleName}")
            }
        }
    }

    fun release(lock: WifiManager.MulticastLock?) {
        try {
            if (wifiLock?.isHeld == true) {
                wifiLock?.release()
            }
            wifiLock = null
        } catch (_: Exception) {
        }
        try {
            if (lock?.isHeld == true) {
                lock.release()
            }
        } catch (_: Exception) {
        }
    }
}
