package com.crossconnect.crossconnect_app.crossconnect

import android.Manifest
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.os.Environment
import android.os.PowerManager
import android.provider.Settings
import androidx.core.content.ContextCompat

/**
 * Read-only Android permission probes and Settings deep links.
 *
 * Never prompts for runtime permissions prematurely on app launch.
 */
class CcPermissions(private val context: Context) {

    /** Returns compact `id=status;id=status` consumed by Rust `cc-core` via JNI. */
    fun snapshotCompact(): String {
        val notifications = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            if (isGranted(Manifest.permission.POST_NOTIFICATIONS)) "granted" else "denied"
        } else {
            "not_required"
        }
        val camera = if (isGranted(Manifest.permission.CAMERA)) "granted" else "denied"
        val pm = context.getSystemService(Context.POWER_SERVICE) as? PowerManager
        val battery = if (pm?.isIgnoringBatteryOptimizations(context.packageName) == true) {
            "granted"
        } else {
            "denied"
        }
        val mediaImages = when {
            Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE -> when {
                isGranted(Manifest.permission.READ_MEDIA_IMAGES) -> "granted"
                isGranted(Manifest.permission.READ_MEDIA_VISUAL_USER_SELECTED) -> "partial"
                else -> "denied"
            }
            Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU -> {
                if (isGranted(Manifest.permission.READ_MEDIA_IMAGES)) "granted" else "denied"
            }
            else -> {
                if (isGranted(Manifest.permission.READ_EXTERNAL_STORAGE)) "granted" else "denied"
            }
        }
        val a11y = if (isAccessibilityEnabled()) "granted" else "denied"
        val allFiles = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            if (Environment.isExternalStorageManager()) "granted" else "denied"
        } else {
            if (isGranted(Manifest.permission.WRITE_EXTERNAL_STORAGE)) "granted" else "denied"
        }

        return listOf(
            "notifications=$notifications",
            "camera=$camera",
            "battery_optimization=$battery",
            "media_images=$mediaImages",
            "all_files_storage=$allFiles",
            "android_accessibility=$a11y",
        ).joinToString(";")
    }

    /** Opens the relevant Android Settings screen for `targetId`. */
    fun openSettings(targetId: String): Boolean {
        val pkgUri = Uri.parse("package:${context.packageName}")
        val intent = when (targetId) {
            "notifications" -> {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                    Intent(Settings.ACTION_APP_NOTIFICATION_SETTINGS).apply {
                        putExtra(Settings.EXTRA_APP_PACKAGE, context.packageName)
                    }
                } else {
                    Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, pkgUri)
                }
            }
            "camera", "media_images" -> {
                Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, pkgUri)
            }
            "battery_optimization" -> {
                Intent(Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS, pkgUri)
            }
            "android_accessibility" -> {
                Intent(Settings.ACTION_ACCESSIBILITY_SETTINGS)
            }
            "all_files_storage" -> {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                    Intent(Settings.ACTION_MANAGE_APP_ALL_FILES_ACCESS_PERMISSION, pkgUri)
                } else {
                    Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, pkgUri)
                }
            }
            else -> return false
        }
        intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        return try {
            context.startActivity(intent)
            true
        } catch (_: Exception) {
            when (targetId) {
                "battery_optimization" -> runCatching {
                    context.startActivity(
                        Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS)
                            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK),
                    )
                }.isSuccess
                "all_files_storage" -> if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                    runCatching {
                        context.startActivity(
                            Intent(Settings.ACTION_MANAGE_ALL_FILES_ACCESS_PERMISSION)
                                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK),
                        )
                    }.isSuccess
                } else {
                    false
                }
                else -> false
            }
        }
    }

    private fun isGranted(permission: String): Boolean {
        return ContextCompat.checkSelfPermission(context, permission) ==
            PackageManager.PERMISSION_GRANTED
    }

    private fun isAccessibilityEnabled(): Boolean {
        val enabled = Settings.Secure.getString(
            context.contentResolver,
            Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES,
        ) ?: return false
        return enabled.split(':').any { entry ->
            ComponentName.unflattenFromString(entry)?.packageName == context.packageName
        }
    }
}
