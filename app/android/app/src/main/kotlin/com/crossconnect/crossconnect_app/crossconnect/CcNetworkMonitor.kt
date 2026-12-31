package com.crossconnect.crossconnect_app.crossconnect

import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.os.SystemClock
import android.util.Log
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Watches non-VPN LAN transports (Wi-Fi / Ethernet) and wakes Rust auto-reconnect
 * immediately when connectivity returns after a radio toggle or roam.
 */
class CcNetworkMonitor(
    context: Context,
    private val onLanAvailable: () -> Unit,
) {
    private val manager =
        context.applicationContext.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
    private val registered = AtomicBoolean(false)
    @Volatile private var startedAtMs: Long = 0L

    private val callback = object : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(network: Network) {
            // Skip initial sticky callbacks fired immediately when registering on an active LAN.
            if (SystemClock.elapsedRealtime() - startedAtMs < INITIAL_GRACE_MS) {
                return
            }
            val caps = manager?.getNetworkCapabilities(network) ?: return
            val isLan = caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) ||
                caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)
            if (!isLan || !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)) {
                return
            }
            Log.i(TAG, "LAN network available; waking auto-reconnect")
            runCatching { onLanAvailable() }.onFailure { err ->
                Log.w(TAG, "onLanAvailable failed: ${err.javaClass.simpleName}")
            }
        }
    }

    fun start() {
        val cm = manager ?: return
        if (!registered.compareAndSet(false, true)) return
        startedAtMs = SystemClock.elapsedRealtime()
        val req = NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            .build()
        runCatching { cm.registerNetworkCallback(req, callback) }.onFailure { err ->
            registered.set(false)
            Log.w(TAG, "registerNetworkCallback failed: ${err.javaClass.simpleName}")
        }
    }

    fun stop() {
        val cm = manager ?: return
        if (!registered.compareAndSet(true, false)) return
        runCatching { cm.unregisterNetworkCallback(callback) }.onFailure { err ->
            Log.w(TAG, "unregisterNetworkCallback failed: ${err.javaClass.simpleName}")
        }
    }

    companion object {
        private const val TAG = "CrossConnectService"
        private const val INITIAL_GRACE_MS = 1_500L
    }
}
