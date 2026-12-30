package com.crossconnect.crossconnect_app.crossconnect

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.database.ContentObserver
import android.net.Uri
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.provider.MediaStore
import android.util.Log
import androidx.core.content.FileProvider
import java.io.File
import java.io.FileOutputStream
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

/**
 * Android clipboard & `MediaStore` screenshot observer bridge.
 *
 * Respects Android 10+ background text restrictions (`supports_background_text_read == false`
 * in App-only mode). Never logs or persists raw clipboard payloads.
 */
class CcClipboard(private val context: Context) {
    private val clipboardManager =
        context.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
    private val ioExecutor = Executors.newSingleThreadExecutor { r ->
        Thread(r, "cc-clipboard-io").apply { isDaemon = true }
    }
    private val mainHandler = Handler(Looper.getMainLooper())
    @Volatile private var screenshotObserver: ContentObserver? = null
    @Volatile private var lastScreenshotId: Long = -1L

    fun startScreenshotObserver() {
        if (screenshotObserver != null) return
        ioExecutor.execute { lastScreenshotId = queryLatestImageId() }
        val observer = object : ContentObserver(mainHandler) {
            override fun onChange(selfChange: Boolean, uri: Uri?) {
                // ColorOS/OxygenOS writes screenshots as IS_PENDING=1 and flips to 0 asynchronously;
                // retry shortly so we catch the finalized row without missing it.
                ioExecutor.execute { checkLatestScreenshot() }
                mainHandler.postDelayed({ ioExecutor.execute { checkLatestScreenshot() } }, 500L)
                mainHandler.postDelayed({ ioExecutor.execute { checkLatestScreenshot() } }, 1500L)
            }
        }
        try {
            context.contentResolver.registerContentObserver(
                MediaStore.Images.Media.EXTERNAL_CONTENT_URI,
                true,
                observer,
            )
            screenshotObserver = observer
        } catch (_: SecurityException) {
            // Permission not granted yet; UI prompts honestly.
        }
    }

    fun stopScreenshotObserver() {
        screenshotObserver?.let {
            runCatching { context.contentResolver.unregisterContentObserver(it) }
        }
        screenshotObserver = null
    }

    /** Called by Rust JNI and Quick Settings tile / focus hook. */
    fun readAndPushNow(): Boolean = readAndPushInternal(blockForImage = Looper.myLooper() != Looper.getMainLooper())

    /** Non-blocking variant for `MainActivity.onWindowFocusChanged(true)`. */
    fun readAndPushOnFocus() {
        readAndPushInternal(blockForImage = false)
    }

    private fun readAndPushInternal(blockForImage: Boolean): Boolean {
        val mgr = clipboardManager ?: return false
        val clip = try {
            mgr.primaryClip
        } catch (_: SecurityException) {
            return false
        } ?: return false
        if (clip.itemCount == 0) return false
        val isConcealed = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            clip.description.extras?.getBoolean("android.content.extra.IS_SENSITIVE", false) == true
        } else {
            false
        }
        if (isConcealed) {
            CrossConnectService.pushClipboardToNative("text/plain;charset=utf-8", ByteArray(0), true, false)
            return true
        }
        val item = clip.getItemAt(0)
        val text = item.coerceToText(context)?.toString()
        if (!text.isNullOrEmpty()) {
            val bytes = text.toByteArray(Charsets.UTF_8)
            if (bytes.size <= MAX_CLIP_BYTES) {
                CrossConnectService.pushClipboardToNative("text/plain;charset=utf-8", bytes, false, false)
                return true
            }
        }
        val uri = item.uri ?: return false
        val mimeRaw = context.contentResolver.getType(uri) ?: return false
        val mime = if (mimeRaw == "image/jpg") "image/jpeg" else mimeRaw
        if (mime == "image/png" || mime == "image/jpeg") {
            val task = ioExecutor.submit<Boolean> {
                val bytes = readBoundedBytes(uri) ?: return@submit false
                CrossConnectService.pushClipboardToNative(mime, bytes, false, false)
                true
            }
            return if (blockForImage) {
                runCatching { task.get(3, TimeUnit.SECONDS) }.getOrDefault(false)
            } else {
                true
            }
        }
        return false
    }

    /** Called by Rust JNI when receiving a remote clipboard item. */
    fun writeRemoteItem(mime: String, data: ByteArray): Boolean {
        if (data.size > MAX_CLIP_BYTES) return false
        val mgr = clipboardManager ?: return false
        var ok = false
        val work = Runnable {
            ok = try {
                when {
                    mime.startsWith("text/") -> {
                        mgr.setPrimaryClip(ClipData.newPlainText("CrossConnect", String(data, Charsets.UTF_8)))
                        true
                    }
                    mime == "image/png" || mime == "image/jpeg" -> {
                        val ext = if (mime == "image/png") "png" else "jpg"
                        val dir = File(context.cacheDir, "clipboard").apply { mkdirs() }
                        val file = File(dir, "remote_clip.$ext")
                        FileOutputStream(file).use { it.write(data) }
                        val authority = "${context.packageName}.fileprovider"
                        val uri = FileProvider.getUriForFile(context, authority, file)
                        mgr.setPrimaryClip(ClipData.newUri(context.contentResolver, "CrossConnect Image", uri))
                        true
                    }
                    else -> false
                }
            } catch (_: Exception) {
                false
            }
        }
        if (Looper.myLooper() == Looper.getMainLooper()) {
            work.run()
        } else {
            val latch = java.util.concurrent.CountDownLatch(1)
            Handler(Looper.getMainLooper()).post {
                work.run()
                latch.countDown()
            }
            if (!latch.await(3, TimeUnit.SECONDS)) return false
        }
        return ok
    }

    private fun queryLatestImageId(): Long {
        return try {
            context.contentResolver.query(
                MediaStore.Images.Media.EXTERNAL_CONTENT_URI,
                arrayOf(MediaStore.Images.Media._ID),
                null,
                null,
                "${MediaStore.Images.Media._ID} DESC",
            )?.use { cursor ->
                if (cursor.moveToFirst()) cursor.getLong(0) else -1L
            } ?: -1L
        } catch (_: SecurityException) {
            -1L
        }
    }

    private fun checkLatestScreenshot() {
        val projection = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            arrayOf(
                MediaStore.Images.Media._ID,
                MediaStore.Images.Media.DISPLAY_NAME,
                MediaStore.Images.Media.MIME_TYPE,
                MediaStore.Images.Media.RELATIVE_PATH,
                MediaStore.Images.Media.IS_PENDING,
            )
        } else {
            arrayOf(
                MediaStore.Images.Media._ID,
                MediaStore.Images.Media.DISPLAY_NAME,
                MediaStore.Images.Media.MIME_TYPE,
            )
        }
        val selection = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            "${MediaStore.Images.Media.IS_PENDING} = 0"
        } else {
            null
        }
        try {
            context.contentResolver.query(
                MediaStore.Images.Media.EXTERNAL_CONTENT_URI,
                projection,
                selection,
                null,
                "${MediaStore.Images.Media._ID} DESC",
            )?.use { cursor ->
                if (!cursor.moveToFirst()) return
                val id = cursor.getLong(0)
                if (id <= lastScreenshotId) return
                val name = cursor.getString(1) ?: ""
                val mimeRaw = cursor.getString(2) ?: "image/png"
                val mime = if (mimeRaw == "image/jpg") "image/jpeg" else mimeRaw
                val rel = if (cursor.columnCount > 3) cursor.getString(3) ?: "" else ""
                if (!name.contains("Screenshot", ignoreCase = true) &&
                    !rel.contains("Screenshot", ignoreCase = true)
                ) {
                    return
                }
                lastScreenshotId = id
                val uri = Uri.withAppendedPath(MediaStore.Images.Media.EXTERNAL_CONTENT_URI, id.toString())
                val bytes = readBoundedBytes(uri) ?: return
                Log.i("CcClipboard", "screenshot detected id=$id mime=$mime bytes=${bytes.size}")
                CrossConnectService.pushClipboardToNative(mime, bytes, false, true)
            }
        } catch (_: SecurityException) {
            // User chose partial access or denied READ_MEDIA_IMAGES.
        }
    }

    private fun readBoundedBytes(uri: Uri): ByteArray? {
        return try {
            context.contentResolver.openInputStream(uri)?.use { input ->
                val out = java.io.ByteArrayOutputStream()
                val buf = ByteArray(32 * 1024)
                var total = 0
                while (true) {
                    val n = input.read(buf)
                    if (n <= 0) break
                    total += n
                    if (total > MAX_CLIP_BYTES) return null
                    out.write(buf, 0, n)
                }
                out.toByteArray()
            }
        } catch (_: Exception) {
            null
        }
    }

    companion object {
        private const val MAX_CLIP_BYTES = 16 * 1024 * 1024
    }
}
