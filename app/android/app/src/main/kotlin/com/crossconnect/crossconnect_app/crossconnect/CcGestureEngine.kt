package com.crossconnect.crossconnect_app.crossconnect

import android.accessibilityservice.AccessibilityService
import android.accessibilityservice.GestureDescription
import android.graphics.Path
import android.os.Handler
import kotlin.math.abs
import kotlin.math.hypot

/**
 * Reliable, non-overlapping gesture state machine for App-only `AccessibilityService`:
 * - Atomic single click (zero `continueStroke` cancellation on quick taps).
 * - Stationary long-press / hold (`>= 320 ms`).
 * - Exact-endpoint chained `willContinue` drag / hold-and-scroll (never overlaps).
 * - Continuous high-resolution scrolling confined inside safe inner bounds (never
 *   triggers Android status-bar/home-pill/back edge gestures), with burst draining,
 *   dominant-axis re-anchoring, and velocity-matched fling tails.
 */
class CcGestureEngine(
    private val service: AccessibilityService,
    private val mainHandler: Handler,
) {
    private val lock = Any()
    private var inFlight = false
    private var strokeGen = 0
    private var leftDown = false
    private var downX = 0f; private var downY = 0f
    private var curX = 300f; private var curY = 300f
    private var downTimeMs = 0L
    private var lastEndX = 0f; private var lastEndY = 0f
    private var activeStroke: GestureDescription.StrokeDescription? = null
    private var pendingRelease = false
    private var mode = Mode.IDLE

    private var scrollX = 0f; private var scrollY = 0f
    private var scrollVelX = 0f; private var scrollVelY = 0f
    private var lastScrollNs = 0L; private var scrollIdleToken = 0
    private var pendingScrollEnd = false; private var pendingScrollEndToken = -1
    private var reanchorPending = false
    private var reanchorAnchorX = 540f; private var reanchorAnchorY = 1200f
    private var screenW = 1080f; private var screenH = 2400f

    private enum class Mode { IDLE, DRAG, SCROLL }

    fun setBounds(w: Float, h: Float) {
        synchronized(lock) { screenW = w; screenH = h }
    }

    fun onButton(pressed: Boolean, x: Float, y: Float) {
        var dispatchTap: Pair<Path, Long>? = null
        var startHoldCheck = false
        synchronized(lock) {
            curX = x; curY = y
            if (pressed) {
                if (mode == Mode.SCROLL && activeStroke != null && !inFlight) {
                    finishStrokeLocked(lastEndX, lastEndY, 16L)
                }
                pendingScrollEnd = false; reanchorPending = false
                leftDown = true; downX = x; downY = y
                downTimeMs = System.currentTimeMillis(); pendingRelease = false
                if (mode == Mode.IDLE) startHoldCheck = true
            } else {
                leftDown = false
                val heldMs = (System.currentTimeMillis() - downTimeMs).coerceAtLeast(0L)
                val dist = hypot((curX - downX).toDouble(), (curY - downY).toDouble()).toFloat()
                if (mode == Mode.DRAG) {
                    if (inFlight) pendingRelease = true
                    else if (activeStroke != null) finishStrokeLocked(curX, curY, 20L)
                    else mode = Mode.IDLE
                } else if (dist < 14f) {
                    val dur = if (heldMs >= 320L) heldMs.coerceIn(480L, 1200L) else 45L
                    dispatchTap = (Path().apply { moveTo(downX, downY) }) to dur
                } else {
                    dispatchTap = (Path().apply { moveTo(downX, downY); lineTo(curX, curY) }) to
                        (dist / 2.2f).toLong().coerceIn(180L, 500L)
                }
            }
        }
        if (startHoldCheck) mainHandler.postDelayed({ maybeStartHoldDrag() }, 320L)
        dispatchTap?.let { (p, dur) -> dispatch(GestureDescription.StrokeDescription(p, 0L, dur, false)) }
    }

    fun onMove(x: Float, y: Float) {
        var kickDrag = false
        var contStroke: GestureDescription.StrokeDescription? = null
        synchronized(lock) {
            curX = x; curY = y
            if (leftDown && mode == Mode.IDLE) {
                val dist = hypot((curX - downX).toDouble(), (curY - downY).toDouble()).toFloat()
                if (dist >= 12f && !inFlight) kickDrag = true
            } else if (leftDown && mode == Mode.DRAG && !inFlight) {
                val prev = activeStroke
                if (prev != null && (lastEndX != curX || lastEndY != curY)) {
                    val p = Path().apply { moveTo(lastEndX, lastEndY); lineTo(curX, curY) }
                    lastEndX = curX; lastEndY = curY
                    contStroke = runCatching { prev.continueStroke(p, 0L, 16L, true) }.getOrNull()
                    activeStroke = contStroke
                    if (contStroke == null) mode = Mode.IDLE
                }
            }
        }
        if (kickDrag) beginDragStroke()
        contStroke?.let { dispatch(it) }
    }

    fun onScroll(sx: Int, sy: Int, x: Float, y: Float) {
        var token = -1
        var kickScroll = false
        val nowNs = System.nanoTime()
        synchronized(lock) {
            if (leftDown) return
            curX = x; curY = y
            val dx = sx * SCROLL_SCALE
            val dy = sy * SCROLL_SCALE
            val prevNs = lastScrollNs
            lastScrollNs = nowNs
            // Floor dtSec at 12 ms so Wi-Fi micro-bursts never spike fling velocity.
            if (prevNs != 0L && (nowNs - prevNs) <= 120_000_000L) {
                val dtSec = ((nowNs - prevNs) / 1e9f).coerceIn(0.012f, 0.12f)
                scrollVelX = (scrollVelX * 0.45f + (dx / dtSec) * 0.55f)
                    .coerceIn(-MAX_FLING_PX_PER_SEC, MAX_FLING_PX_PER_SEC)
                scrollVelY = (scrollVelY * 0.45f + (dy / dtSec) * 0.55f)
                    .coerceIn(-MAX_FLING_PX_PER_SEC, MAX_FLING_PX_PER_SEC)
            } else {
                scrollVelX = (dx / 0.016f).coerceIn(-MAX_FLING_PX_PER_SEC, MAX_FLING_PX_PER_SEC)
                scrollVelY = (dy / 0.016f).coerceIn(-MAX_FLING_PX_PER_SEC, MAX_FLING_PX_PER_SEC)
            }
            scrollX = (scrollX + dx).coerceIn(-MAX_QUEUE_PX, MAX_QUEUE_PX)
            scrollY = (scrollY + dy).coerceIn(-MAX_QUEUE_PX, MAX_QUEUE_PX)
            scrollIdleToken += 1
            pendingScrollEnd = false
            token = scrollIdleToken
            if (!inFlight && (mode == Mode.IDLE || mode == Mode.SCROLL) &&
                (abs(scrollX) >= 1f || abs(scrollY) >= 1f)
            ) {
                kickScroll = true
            }
        }
        if (kickScroll) stepScrollStroke()
        if (token >= 0) mainHandler.postDelayed({ maybeEndScroll(token) }, SCROLL_IDLE_MS)
    }

    fun quickSwipe(x0: Float, y0: Float, x1: Float, y1: Float, durMs: Long = 160L) {
        synchronized(lock) { if (inFlight || mode != Mode.IDLE) return }
        val p = Path().apply { moveTo(x0, y0); lineTo(x1, y1) }
        dispatch(GestureDescription.StrokeDescription(p, 0L, durMs, false))
    }

    fun reset() {
        synchronized(lock) {
            strokeGen += 1
            leftDown = false; pendingRelease = false; pendingScrollEnd = false; reanchorPending = false
            activeStroke = null; mode = Mode.IDLE; inFlight = false
            clearScrollStateLocked()
        }
    }

    private fun clearScrollStateLocked() {
        scrollX = 0f; scrollY = 0f; scrollVelX = 0f; scrollVelY = 0f; lastScrollNs = 0L
    }

    private fun maybeStartHoldDrag() {
        val shouldStart = synchronized(lock) { leftDown && mode == Mode.IDLE && !inFlight }
        if (shouldStart) beginDragStroke()
    }

    private fun beginDragStroke() {
        val stroke = synchronized(lock) {
            if (!leftDown || mode != Mode.IDLE || inFlight) return
            mode = Mode.DRAG; lastEndX = curX; lastEndY = curY
            GestureDescription.StrokeDescription(Path().apply { moveTo(downX, downY); lineTo(curX, curY) }, 0L, 48L, true)
        }
        synchronized(lock) { activeStroke = stroke }
        dispatch(stroke)
    }

    private fun stepScrollStroke() {
        val stroke = synchronized(lock) {
            if (inFlight || leftDown) return
            val dx = scrollX.coerceIn(-MAX_STEP_PX, MAX_STEP_PX)
            val dy = scrollY.coerceIn(-MAX_STEP_PX, MAX_STEP_PX)
            if (abs(dx) < 0.5f && abs(dy) < 0.5f) return
            scrollX -= dx
            scrollY -= dy

            val minX = screenW * SAFE_SIDE_FRAC
            val maxX = screenW * (1f - SAFE_SIDE_FRAC)
            val minY = screenH * SAFE_TOP_FRAC
            val maxY = screenH * SAFE_BOT_FRAC
            val prev = activeStroke
            if (mode == Mode.SCROLL && prev != null) {
                val verticalDominant = abs(dy) >= abs(dx)
                val needReanchor = if (verticalDominant) {
                    (dy < 0f && lastEndY <= minY + REANCHOR_PAD) || (dy > 0f && lastEndY >= maxY - REANCHOR_PAD)
                } else {
                    (dx < 0f && lastEndX <= minX + REANCHOR_PAD) || (dx > 0f && lastEndX >= maxX - REANCHOR_PAD)
                }
                if (needReanchor) {
                    reanchorPending = true
                    reanchorAnchorX = if (!verticalDominant) {
                        if (dx < 0f) screenW * 0.72f else screenW * 0.28f
                    } else curX.coerceIn(minX + REANCHOR_PAD, maxX - REANCHOR_PAD)
                    reanchorAnchorY = if (verticalDominant) {
                        if (dy < 0f) screenH * 0.72f else screenH * 0.28f
                    } else curY.coerceIn(minY + REANCHOR_PAD, maxY - REANCHOR_PAD)
                    scrollX += dx; scrollY += dy
                    buildFlingEndStrokeLocked(prev, forceFinish = true, minX, maxX, minY, maxY)
                } else {
                    val nextX = (lastEndX + dx).coerceIn(minX, maxX)
                    val nextY = (lastEndY + dy).coerceIn(minY, maxY)
                    val p = Path().apply { moveTo(lastEndX, lastEndY); lineTo(nextX, nextY) }
                    lastEndX = nextX; lastEndY = nextY
                    runCatching { prev.continueStroke(p, 0L, SCROLL_STEP_MS, true) }.getOrNull()
                        ?: run { mode = Mode.IDLE; activeStroke = null; return }
                }
            } else {
                mode = Mode.SCROLL
                val (sx0, sy0) = if (reanchorPending) {
                    reanchorPending = false
                    reanchorAnchorX to reanchorAnchorY
                } else {
                    val ax = if (dx < 0f && curX < screenW * 0.35f) screenW * 0.72f
                        else if (dx > 0f && curX > screenW * 0.65f) screenW * 0.28f
                        else curX.coerceIn(minX + REANCHOR_PAD, maxX - REANCHOR_PAD)
                    val ay = if (dy < 0f && curY < screenH * 0.38f) screenH * 0.72f
                        else if (dy > 0f && curY > screenH * 0.62f) screenH * 0.28f
                        else curY.coerceIn(minY + REANCHOR_PAD, maxY - REANCHOR_PAD)
                    ax to ay
                }
                val nextX = (sx0 + dx).coerceIn(minX, maxX)
                val nextY = (sy0 + dy).coerceIn(minY, maxY)
                lastEndX = nextX; lastEndY = nextY
                val p = Path().apply { moveTo(sx0, sy0); lineTo(nextX, nextY) }
                GestureDescription.StrokeDescription(p, 0L, SCROLL_STEP_MS, true)
            }
        }
        synchronized(lock) { if (mode == Mode.SCROLL) activeStroke = stroke }
        stroke?.let { dispatch(it) }
    }

    private fun maybeEndScroll(token: Int) {
        val toFinish = synchronized(lock) {
            if (token != scrollIdleToken || mode != Mode.SCROLL) return
            if (inFlight) { pendingScrollEnd = true; pendingScrollEndToken = token; return }
            val prev = activeStroke ?: run { mode = Mode.IDLE; return }
            buildFlingEndStrokeLocked(
                prev, forceFinish = false,
                screenW * SAFE_SIDE_FRAC, screenW * (1f - SAFE_SIDE_FRAC),
                screenH * SAFE_TOP_FRAC, screenH * SAFE_BOT_FRAC,
            )
        }
        toFinish?.let { dispatch(it) }
    }

    private fun buildFlingEndStrokeLocked(
        prev: GestureDescription.StrokeDescription,
        forceFinish: Boolean,
        minX: Float, maxX: Float, minY: Float, maxY: Float,
    ): GestureDescription.StrokeDescription? {
        activeStroke = null; mode = Mode.IDLE; pendingScrollEnd = false
        val ageNs = System.nanoTime() - lastScrollNs
        val speed = hypot(scrollVelX.toDouble(), scrollVelY.toDouble()).toFloat()
        val shouldFling = speed >= FLING_MIN_PX_PER_SEC && (forceFinish || ageNs <= FLING_MAX_IDLE_NS)
        if (!shouldFling) {
            scrollVelX = 0f; scrollVelY = 0f
            return runCatching { prev.continueStroke(Path().apply { moveTo(lastEndX, lastEndY) }, 0L, 16L, false) }.getOrNull()
        }
        val rawTx = (scrollVelX * FLING_TAIL_SEC).coerceIn(-MAX_FLING_TAIL_PX, MAX_FLING_TAIL_PX)
        val rawTy = (scrollVelY * FLING_TAIL_SEC).coerceIn(-MAX_FLING_TAIL_PX, MAX_FLING_TAIL_PX)
        val endX = (lastEndX + rawTx).coerceIn(minX, maxX)
        val endY = (lastEndY + rawTy).coerceIn(minY, maxY)
        val actualDist = hypot((endX - lastEndX).toDouble(), (endY - lastEndY).toDouble()).toFloat()
        val rawDist = hypot(rawTx.toDouble(), rawTy.toDouble()).toFloat().coerceAtLeast(1f)
        val dur = ((actualDist / rawDist) * (FLING_TAIL_SEC * 1000f)).toLong().coerceIn(12L, 28L)
        if (!forceFinish) { scrollVelX = 0f; scrollVelY = 0f }
        val p = if (actualDist >= 4f) Path().apply { moveTo(lastEndX, lastEndY); lineTo(endX, endY) }
            else Path().apply { moveTo(lastEndX, lastEndY) }
        return runCatching { prev.continueStroke(p, 0L, dur, false) }.getOrNull()
    }

    private fun finishStrokeLocked(endX: Float, endY: Float, dur: Long) {
        val prev = activeStroke ?: run { mode = Mode.IDLE; return }
        val gen = strokeGen
        val p = Path().apply { moveTo(lastEndX, lastEndY); lineTo(endX, endY) }
        activeStroke = null; mode = Mode.IDLE; pendingRelease = false
        runCatching { prev.continueStroke(p, 0L, dur, false) }.getOrNull()?.let { s ->
            mainHandler.post {
                val stillValid = synchronized(lock) { gen == strokeGen }
                if (stillValid) dispatch(s)
            }
        }
    }

    private fun dispatch(stroke: GestureDescription.StrokeDescription) {
        val gen = synchronized(lock) { inFlight = true; strokeGen }
        val gesture = GestureDescription.Builder().addStroke(stroke).build()
        val cb = object : AccessibilityService.GestureResultCallback() {
            override fun onCompleted(gestureDescription: GestureDescription?) = onDone(false, gen)
            override fun onCancelled(gestureDescription: GestureDescription?) = onDone(true, gen)
        }
        if (!service.dispatchGesture(gesture, cb, mainHandler)) onDone(true, gen)
    }

    private fun onDone(cancelled: Boolean, gen: Int) {
        var nextStroke: GestureDescription.StrokeDescription? = null
        var needScrollStep = false
        synchronized(lock) {
            if (gen != strokeGen) return
            inFlight = false
            if (cancelled) {
                activeStroke = null; mode = Mode.IDLE; pendingRelease = false
                pendingScrollEnd = false; reanchorPending = false
                clearScrollStateLocked()
                return
            }
            if (mode == Mode.DRAG) {
                val prev = activeStroke
                if (pendingRelease || !leftDown) {
                    if (prev != null) nextStroke = runCatching {
                        prev.continueStroke(Path().apply { moveTo(lastEndX, lastEndY); lineTo(curX, curY) }, 0L, 20L, false)
                    }.getOrNull()
                    activeStroke = null; mode = Mode.IDLE; pendingRelease = false
                } else if (prev != null && (lastEndX != curX || lastEndY != curY)) {
                    val p = Path().apply { moveTo(lastEndX, lastEndY); lineTo(curX, curY) }
                    lastEndX = curX; lastEndY = curY
                    nextStroke = runCatching { prev.continueStroke(p, 0L, 16L, true) }.getOrNull()
                    activeStroke = nextStroke
                    if (nextStroke == null) mode = Mode.IDLE
                }
            } else if ((reanchorPending || mode == Mode.SCROLL) && (abs(scrollX) >= 0.5f || abs(scrollY) >= 0.5f)) {
                needScrollStep = true
            } else if (mode == Mode.SCROLL && pendingScrollEnd && pendingScrollEndToken == scrollIdleToken) {
                nextStroke = activeStroke?.let {
                    buildFlingEndStrokeLocked(
                        it, forceFinish = false,
                        screenW * SAFE_SIDE_FRAC, screenW * (1f - SAFE_SIDE_FRAC),
                        screenH * SAFE_TOP_FRAC, screenH * SAFE_BOT_FRAC,
                    )
                } ?: run { mode = Mode.IDLE; pendingScrollEnd = false; null }
            }
        }
        nextStroke?.let { dispatch(it) }
        if (needScrollStep) stepScrollStroke()
    }

    private companion object {
        const val SCROLL_SCALE = 2.0f
        const val SCROLL_STEP_MS = 16L
        const val SCROLL_IDLE_MS = 65L
        const val SAFE_SIDE_FRAC = 0.08f
        const val SAFE_TOP_FRAC = 0.12f
        const val SAFE_BOT_FRAC = 0.86f
        const val REANCHOR_PAD = 48f
        const val MAX_STEP_PX = 220f
        const val MAX_QUEUE_PX = 640f
        const val FLING_MIN_PX_PER_SEC = 350f
        const val MAX_FLING_PX_PER_SEC = 5500f
        const val FLING_TAIL_SEC = 0.024f
        const val MAX_FLING_TAIL_PX = 200f
        const val FLING_MAX_IDLE_NS = 130_000_000L
    }
}
