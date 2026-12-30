package com.crossconnect.crossconnect_app.crossconnect

import android.accessibilityservice.AccessibilityService
import android.content.res.Configuration
import android.graphics.Color
import android.graphics.PixelFormat
import android.graphics.drawable.GradientDrawable
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.util.DisplayMetrics
import android.view.Gravity
import android.view.View
import android.view.WindowManager
import android.widget.FrameLayout
import android.view.accessibility.AccessibilityEvent
import android.view.accessibility.AccessibilityNodeInfo
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

/**
 * App-only Android KVM backend (`ADR-003`) delegating touch gestures to [CcGestureEngine]
 * and supporting full US keyboard ASCII, arrows, `Shift+Arrow`, `Home`/`End`, `PageUp`/`PageDown`,
 * and `Ctrl+A/C/V/X` inside focused inputs.
 */
class CrossConnectAccessibilityService : AccessibilityService() {
    private val mainHandler = Handler(Looper.getMainLooper())
    private val stateLock = Any()
    private val cursorPending = AtomicBoolean(false)
    private lateinit var gestures: CcGestureEngine

    private var wm: WindowManager? = null
    private var overlayRoot: FrameLayout? = null
    private var cursorDot: View? = null
    private var cursorX = 300f
    private var cursorY = 300f
    private var screenW = 1080f
    private var screenH = 2400f
    private var lastAbsButtons = 0
    @Volatile private var capsLockOn = false
    private val cursorEpoch = AtomicInteger(0)

    override fun onServiceConnected() {
        super.onServiceConnected()
        gestures = CcGestureEngine(this, mainHandler)
        wm = getSystemService(WINDOW_SERVICE) as? WindowManager
        updateBounds()
        CrossConnectService.attachInputInjector(this)
    }

    override fun onConfigurationChanged(newConfig: Configuration) {
        super.onConfigurationChanged(newConfig)
        updateBounds()
    }

    override fun onDestroy() {
        releaseAll()
        CrossConnectService.attachInputInjector(null)
        super.onDestroy()
    }

    override fun onAccessibilityEvent(event: AccessibilityEvent?) {}
    override fun onInterrupt() = releaseAll()

    fun injectHidKey(page: Int, usageId: Int, pressed: Boolean, mask: Int): Boolean {
        if (!pressed || page != 0x07) return true
        val ctrl = (mask and ((1 shl 0) or (1 shl 4))) != 0
        val shift = (mask and ((1 shl 1) or (1 shl 5))) != 0
        if (usageId == 0x39) {
            capsLockOn = !capsLockOn
            return true
        }
        if (usageId == 0x29) return performGlobalAction(GLOBAL_ACTION_BACK)
        if (ctrl) return handleCtrlShortcut(usageId)
        val effShift = if (usageId in 0x04..0x1D) shift xor capsLockOn else shift
        return when (usageId) {
            0x4F -> moveCaret(1, shift)
            0x50 -> moveCaret(-1, shift)
            0x51 -> moveCaret(24, shift)
            0x52 -> moveCaret(-24, shift)
            0x4A -> moveCaretEdge(toEnd = false, extend = shift)
            0x4D -> moveCaretEdge(toEnd = true, extend = shift)
            0x4B -> { gestures.quickSwipe(screenW / 2f, screenH * 0.35f, screenW / 2f, screenH * 0.78f); true }
            0x4E -> { gestures.quickSwipe(screenW / 2f, screenH * 0.78f, screenW / 2f, screenH * 0.35f); true }
            0x2A -> deleteChar(backward = true)
            0x4C -> deleteChar(backward = false)
            0x28, 0x58 -> submitOrInsertNewline()
            else -> CcHidKeyMap.hidToAscii(usageId, effShift)?.let { insertText(it.toString()) } ?: true
        }
    }

    fun injectMouseDelta(dx: Int, dy: Int, sx: Int, sy: Int, buttons: Int): Boolean {
        val (x, y) = synchronized(stateLock) {
            cursorX = (cursorX + dx.toFloat()).coerceIn(0f, screenW)
            cursorY = (cursorY + dy.toFloat()).coerceIn(0f, screenH)
            cursorX to cursorY
        }
        scheduleCursorUpdate()
        if (dx != 0 || dy != 0) gestures.onMove(x, y)
        if (sx != 0 || sy != 0) gestures.onScroll(sx, sy, x, y)
        if (buttons < 0) return false
        return true
    }

    fun injectMouseAbs(xNorm: Int, yNorm: Int, displayIdx: Int, buttons: Int): Boolean {
        if (displayIdx < 0) return false
        val transition: Boolean?
        val (x, y) = synchronized(stateLock) {
            cursorX = (xNorm / 65535f) * screenW
            cursorY = (yNorm / 65535f) * screenH
            val wasDown = (lastAbsButtons and 1) != 0
            val isDown = (buttons and 1) != 0
            lastAbsButtons = buttons
            transition = when {
                !wasDown && isDown -> true
                wasDown && !isDown -> false
                else -> null
            }
            cursorX to cursorY
        }
        scheduleCursorUpdate()
        when (transition) {
            true -> gestures.onButton(true, x, y)
            false -> gestures.onButton(false, x, y)
            null -> gestures.onMove(x, y)
        }
        return true
    }

    fun injectMouseButton(button: Int, pressed: Boolean): Boolean {
        if (button == 2 && !pressed) return performGlobalAction(GLOBAL_ACTION_BACK)
        if (button == 3 && !pressed) return performGlobalAction(GLOBAL_ACTION_HOME)
        if (button != 1) return true
        val (x, y) = synchronized(stateLock) { cursorX to cursorY }
        gestures.onButton(pressed, x, y)
        return true
    }

    fun releaseAll() {
        cursorEpoch.incrementAndGet()
        synchronized(stateLock) { lastAbsButtons = 0 }
        if (::gestures.isInitialized) gestures.reset()
        mainHandler.post {
            overlayRoot?.let { v -> runCatching { wm?.removeView(v) } }
            overlayRoot = null
            cursorDot = null
        }
    }

    private fun scheduleCursorUpdate() {
        if (!cursorPending.compareAndSet(false, true)) return
        val epoch = cursorEpoch.get()
        mainHandler.post {
            cursorPending.set(false)
            if (epoch != cursorEpoch.get()) return@post
            val (x, y) = synchronized(stateLock) { cursorX to cursorY }
            showOrMoveCursor(x, y)
        }
    }

    private fun handleCtrlShortcut(usageId: Int): Boolean {
        val node = findFocus(AccessibilityNodeInfo.FOCUS_INPUT) ?: return false
        return when (usageId) {
            0x06 -> node.performAction(AccessibilityNodeInfo.ACTION_COPY)
            0x19 -> node.performAction(AccessibilityNodeInfo.ACTION_PASTE)
            0x1B -> node.performAction(AccessibilityNodeInfo.ACTION_CUT)
            0x04 -> {
                val len = if (node.isShowingHintText) 0 else (node.text?.length ?: 0)
                setSelection(node, 0, len)
            }
            else -> true
        }
    }

    private fun moveCaret(delta: Int, extend: Boolean): Boolean {
        val node = findFocus(AccessibilityNodeInfo.FOCUS_INPUT) ?: return false
        val len = if (node.isShowingHintText) 0 else (node.text?.length ?: 0)
        val curStart = node.textSelectionStart.coerceIn(0, len)
        val curEnd = node.textSelectionEnd.coerceIn(0, len)
        val nextEnd = (curEnd + delta).coerceIn(0, len)
        return setSelection(node, if (extend) curStart else nextEnd, nextEnd)
    }

    private fun moveCaretEdge(toEnd: Boolean, extend: Boolean): Boolean {
        val node = findFocus(AccessibilityNodeInfo.FOCUS_INPUT) ?: return false
        val len = if (node.isShowingHintText) 0 else (node.text?.length ?: 0)
        val target = if (toEnd) len else 0
        val anchor = node.textSelectionStart.coerceIn(0, len)
        return setSelection(node, if (extend) anchor else target, target)
    }

    private fun setSelection(node: AccessibilityNodeInfo, start: Int, end: Int): Boolean =
        node.performAction(AccessibilityNodeInfo.ACTION_SET_SELECTION, Bundle().apply {
            putInt(AccessibilityNodeInfo.ACTION_ARGUMENT_SELECTION_START_INT, start)
            putInt(AccessibilityNodeInfo.ACTION_ARGUMENT_SELECTION_END_INT, end)
        })

    private fun insertText(text: String): Boolean {
        val node = findFocus(AccessibilityNodeInfo.FOCUS_INPUT) ?: return false
        val current = if (node.isShowingHintText) "" else (node.text?.toString() ?: "")
        val s = node.textSelectionStart.takeIf { it in 0..current.length } ?: current.length
        val e = node.textSelectionEnd.takeIf { it in s..current.length } ?: s
        val updated = current.substring(0, s) + text + current.substring(e)
        val ok = node.performAction(
            AccessibilityNodeInfo.ACTION_SET_TEXT,
            Bundle().apply { putCharSequence(AccessibilityNodeInfo.ACTION_ARGUMENT_SET_TEXT_CHARSEQUENCE, updated) },
        )
        if (ok) setSelection(node, s + text.length, s + text.length)
        return ok
    }

    private fun deleteChar(backward: Boolean): Boolean {
        val node = findFocus(AccessibilityNodeInfo.FOCUS_INPUT) ?: return false
        if (node.isShowingHintText) return true
        val current = node.text?.toString() ?: return false
        val s = node.textSelectionStart.takeIf { it in 0..current.length } ?: current.length
        val e = node.textSelectionEnd.takeIf { it in s..current.length } ?: s
        val (from, to) = when {
            s != e -> s to e
            backward && s > 0 -> (s - 1) to s
            !backward && s < current.length -> s to (s + 1)
            else -> return true
        }
        val ok = node.performAction(
            AccessibilityNodeInfo.ACTION_SET_TEXT,
            Bundle().apply {
                putCharSequence(
                    AccessibilityNodeInfo.ACTION_ARGUMENT_SET_TEXT_CHARSEQUENCE,
                    current.removeRange(from, to),
                )
            },
        )
        if (ok) setSelection(node, from, from)
        return ok
    }

    private fun submitOrInsertNewline(): Boolean {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            val node = findFocus(AccessibilityNodeInfo.FOCUS_INPUT) ?: return false
            if (!node.isMultiLine) {
                return node.performAction(AccessibilityNodeInfo.AccessibilityAction.ACTION_IME_ENTER.id)
            }
        }
        return insertText("\n")
    }

    private fun showOrMoveCursor(x: Float, y: Float) {
        val windowManager = wm ?: return
        var dot = cursorDot
        if (overlayRoot == null || dot == null) {
            val container = FrameLayout(this)
            dot = View(this).apply {
                setLayerType(View.LAYER_TYPE_HARDWARE, null)
                background = GradientDrawable().apply {
                    shape = GradientDrawable.OVAL
                    setColor(Color.argb(225, 47, 117, 195))
                    setStroke(3, Color.WHITE)
                }
            }
            container.addView(dot, FrameLayout.LayoutParams(34, 34))
            val params = WindowManager.LayoutParams(
                WindowManager.LayoutParams.MATCH_PARENT,
                WindowManager.LayoutParams.MATCH_PARENT,
                WindowManager.LayoutParams.TYPE_ACCESSIBILITY_OVERLAY,
                WindowManager.LayoutParams.FLAG_NOT_FOCUSABLE or
                    WindowManager.LayoutParams.FLAG_NOT_TOUCHABLE or
                    WindowManager.LayoutParams.FLAG_LAYOUT_IN_SCREEN or
                    WindowManager.LayoutParams.FLAG_LAYOUT_NO_LIMITS or
                    WindowManager.LayoutParams.FLAG_HARDWARE_ACCELERATED,
                PixelFormat.TRANSLUCENT,
            ).apply { gravity = Gravity.TOP or Gravity.START }
            runCatching { windowManager.addView(container, params) }
            overlayRoot = container
            cursorDot = dot
        }
        // Pure GPU translation — zero WindowManager IPC / relayout per frame.
        dot.translationX = x - 17f
        dot.translationY = y - 17f
    }

    private fun updateBounds() {
        val windowManager = wm ?: return
        var w = screenW
        var h = screenH
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            val bounds = windowManager.maximumWindowMetrics.bounds
            if (bounds.width() > 0 && bounds.height() > 0) {
                w = bounds.width().toFloat()
                h = bounds.height().toFloat()
            }
        } else {
            val dm = DisplayMetrics()
            @Suppress("DEPRECATION")
            windowManager.defaultDisplay?.getRealMetrics(dm)
            if (dm.widthPixels > 0 && dm.heightPixels > 0) {
                w = dm.widthPixels.toFloat()
                h = dm.heightPixels.toFloat()
            }
        }
        synchronized(stateLock) { screenW = w; screenH = h }
        if (::gestures.isInitialized) gestures.setBounds(w, h)
    }
}
