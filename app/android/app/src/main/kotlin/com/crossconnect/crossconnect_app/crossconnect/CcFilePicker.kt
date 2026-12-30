package com.crossconnect.crossconnect_app.crossconnect

import android.app.Activity
import android.content.Intent
import android.net.Uri
import android.provider.OpenableColumns
import java.io.File
import java.io.FileOutputStream
import java.util.UUID

/**
 * Copies picked or shared `content://` URIs into an app-private staging cache so Rust
 * `start_upload` reads a standard POSIX path with zero JNI byte-array copies.
 */
object CcFilePicker {
    const val REQ_PICK_FILE = 4891
    const val REQ_PICK_DIR = 4892
    private const val STAGING_DIR = "upload_staging"
    private const val STAGING_MAX_AGE_MS = 24L * 60L * 60L * 1000L

    fun openFilePicker(activity: Activity) {
        val intent = Intent(Intent.ACTION_OPEN_DOCUMENT).apply {
            addCategory(Intent.CATEGORY_OPENABLE)
            type = "*/*"
        }
        activity.startActivityForResult(intent, REQ_PICK_FILE)
    }

    fun openDirPicker(activity: Activity) {
        val intent = Intent(Intent.ACTION_OPEN_DOCUMENT_TREE)
        activity.startActivityForResult(intent, REQ_PICK_DIR)
    }

    fun stageUriToCache(activity: Activity, uri: Uri): String? {
        if (uri.scheme != "content") return null
        if (uri.authority == "${activity.packageName}.fileprovider") return null
        val resolver = activity.contentResolver
        val displayName = sanitizeName(queryDisplayName(activity, uri) ?: "shared_file")
        val dir = File(activity.cacheDir, STAGING_DIR).apply { mkdirs() }
        pruneOldStagingFiles(dir)
        val prefix = UUID.randomUUID().toString().take(8)
        val target = File(dir, "${prefix}_$displayName")
        val stagingRoot = dir.canonicalFile
        return try {
            if (!target.canonicalPath.startsWith(stagingRoot.path + File.separator)) return null
            resolver.openInputStream(uri)?.use { input ->
                FileOutputStream(target).use { output -> input.copyTo(output, bufferSize = 64 * 1024) }
            } ?: return null
            target.absolutePath
        } catch (_: Exception) {
            target.delete()
            null
        }
    }

    private fun pruneOldStagingFiles(dir: File) {
        val cutoff = System.currentTimeMillis() - STAGING_MAX_AGE_MS
        dir.listFiles()?.forEach { f ->
            if (f.isFile && f.lastModified() < cutoff) {
                runCatching { f.delete() }
            }
        }
    }

    private fun queryDisplayName(activity: Activity, uri: Uri): String? {
        activity.contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use { c ->
            if (c.moveToFirst()) {
                val idx = c.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                if (idx >= 0) return c.getString(idx)
            }
        }
        return uri.lastPathSegment
    }

    private fun sanitizeName(raw: String): String {
        val cleaned = raw.replace(Regex("""[\\/\x00-\x1f\u202A-\u202E\u2066-\u2069]"""), "_").trim()
        return if (cleaned.isEmpty() || cleaned == "." || cleaned == "..") "shared_file" else cleaned.take(200)
    }
}
