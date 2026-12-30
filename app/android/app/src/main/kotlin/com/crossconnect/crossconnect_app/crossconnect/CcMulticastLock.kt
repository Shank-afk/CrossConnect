package com.crossconnect.crossconnect_app.crossconnect

import android.content.Context
import android.net.wifi.WifiManager
import android.os.Build
import android.util.Log

/**
 * Synchronized helper managing Android Wi-Fi locks for [CrossConnectService]:
 * the caller-owned mDNS `MulticastLock` and a singleton low-latency `WifiLock`
 * keeping `FILE_BULK`/KVM responsive while the service runs.
 */
object CcMulticastLock {
    private const val TAG = "CrossConnectService"
    private val lock = Any()
    private var wifiLock: WifiManager.WifiLock? = null

    fun acquire(context: Context, current: WifiManager.MulticastLock?): WifiManager.MulticastLock? {
        val wifi = context.applicationContext.getSystemService(Context.WIFI_SERVICE) as? WifiManager
            ?: return current
        synchronized(lock) {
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
        }
        if (current?.isHeld == true) return current
        return wifi.createMulticastLock("crossconnect_mdns").apply {
            setReferenceCounted(false)
            runCatching { acquire() }.onFailure {
                Log.w(TAG, "MulticastLock acquire failed: ${it.javaClass.simpleName}")
            }
        }
    }

    fun release(multicastLock: WifiManager.MulticastLock?) {
        synchronized(lock) {
            try {
                if (wifiLock?.isHeld == true) {
                    wifiLock?.release()
                }
            } catch (err: Exception) {
                Log.w(TAG, "WifiLock release failed: ${err.javaClass.simpleName}")
            } finally {
                wifiLock = null
            }
        }
        try {
            if (multicastLock?.isHeld == true) {
                multicastLock.release()
            }
        } catch (err: Exception) {
            Log.w(TAG, "MulticastLock release failed: ${err.javaClass.simpleName}")
        }
    }
}
