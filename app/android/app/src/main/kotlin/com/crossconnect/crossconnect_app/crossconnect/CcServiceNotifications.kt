package com.crossconnect.crossconnect_app.crossconnect

import android.Manifest
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.os.Build
import androidx.core.app.NotificationCompat
import androidx.core.content.ContextCompat
import com.crossconnect.crossconnect_app.MainActivity

/**
 * Notification channel, persistent status notification builder, and
 * `connectedDevice` Foreground Service prerequisite checks for [CrossConnectService].
 */
internal object CcServiceNotifications {
    private const val CHANNEL_ID = "crossconnect_status"
    const val NOTIFICATION_ID = 4890

    fun createChannel(context: Context) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val channel = NotificationChannel(
                CHANNEL_ID,
                "CrossConnect Connection Status",
                NotificationManager.IMPORTANCE_LOW,
            ).apply {
                description = "Persistent status while CrossConnect stays connected on LAN."
                setShowBadge(false)
            }
            val nm = context.getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager
            nm?.createNotificationChannel(channel)
        }
    }

    fun build(context: Context, summary: String): Notification {
        val openIntent = Intent(context, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
        }
        val openPending = PendingIntent.getActivity(
            context,
            1,
            openIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
        val disconnectIntent = Intent(context, CrossConnectService::class.java).apply {
            action = CrossConnectService.ACTION_DISCONNECT
        }
        val disconnectPending = PendingIntent.getService(
            context,
            2,
            disconnectIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
        return NotificationCompat.Builder(context, CHANNEL_ID)
            .setSmallIcon(android.R.drawable.stat_sys_data_bluetooth)
            .setContentTitle("CrossConnect")
            .setContentText(summary)
            .setOngoing(true)
            .setSilent(true)
            .setPriority(NotificationCompat.PRIORITY_LOW)
            .setContentIntent(openPending)
            .addAction(0, "Disconnect", disconnectPending)
            .build()
    }

    fun notify(context: Context, summary: String) {
        val nm = context.getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager ?: return
        nm.notify(NOTIFICATION_ID, build(context, summary))
    }

    fun hasConnectedDevicePrerequisites(context: Context): Boolean {
        val required = arrayOf(
            Manifest.permission.ACCESS_NETWORK_STATE,
            Manifest.permission.CHANGE_NETWORK_STATE,
            Manifest.permission.ACCESS_WIFI_STATE,
            Manifest.permission.CHANGE_WIFI_STATE,
            Manifest.permission.CHANGE_WIFI_MULTICAST_STATE,
        )
        return required.all { perm ->
            ContextCompat.checkSelfPermission(context, perm) == PackageManager.PERMISSION_GRANTED
        }
    }

    fun foregroundServiceTypeMask(context: Context, mediaPlaybackActive: Boolean = false): Int {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) {
            return 0
        }
        var mask = 0
        if (hasConnectedDevicePrerequisites(context)) {
            mask = mask or ServiceInfo.FOREGROUND_SERVICE_TYPE_CONNECTED_DEVICE
        }
        if (mediaPlaybackActive && Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            mask = mask or ServiceInfo.FOREGROUND_SERVICE_TYPE_MEDIA_PLAYBACK
        }
        return mask
    }
}
