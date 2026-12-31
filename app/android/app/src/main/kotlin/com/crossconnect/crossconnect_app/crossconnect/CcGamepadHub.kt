package com.crossconnect.crossconnect_app.crossconnect

import android.content.Context
import android.hardware.input.InputManager
import android.os.Build
import android.os.VibrationEffect
import android.os.Vibrator
import android.util.Log
import android.view.InputDevice
import android.view.KeyEvent
import android.view.MotionEvent
import kotlin.math.roundToInt

/**
 * Low-latency edge-triggered Android gamepad reader (`InputDevice`) with thread-safe
 * per-device `padId` allocation, separate key vs. hat D-pad masks, and controller-only rumble.
 */
class CcGamepadHub(
    context: Context,
    private val onStateChanged: (Int, Int, Int, Int, Int, Int, Int, Int) -> Unit,
    private val onPresenceChanged: (Int, Boolean, String, Boolean) -> Unit,
) : InputManager.InputDeviceListener {
    private data class PadSnapshot(
        val buttons: Int,
        val lx: Int,
        val ly: Int,
        val rx: Int,
        val ry: Int,
        val lt: Int,
        val rt: Int,
    )

    private data class PadState(
        val padId: Int,
        var keyButtons: Int = 0,
        var hatButtons: Int = 0,
        var lastSnap: PadSnapshot? = null,
    )

    private val inputManager = context.getSystemService(Context.INPUT_SERVICE) as? InputManager
    private val stateLock = Any()
    private val deviceStates = HashMap<Int, PadState>()
    private val usedPadIds = HashSet<Int>()
    private var started = false

    fun start() {
        val toScan = synchronized(stateLock) {
            if (started) return
            started = true
            inputManager?.registerInputDeviceListener(this, null)
            InputDevice.getDeviceIds()
        }
        for (id in toScan) {
            InputDevice.getDevice(id)?.let { if (isGamepad(it)) ensureAnnounced(it) }
        }
    }

    fun stop() {
        synchronized(stateLock) {
            if (!started) return
            started = false
            inputManager?.unregisterInputDeviceListener(this)
            deviceStates.clear()
            usedPadIds.clear()
        }
    }

    fun handleKeyEvent(ev: KeyEvent): Boolean {
        val src = ev.source
        val isPad = (src and InputDevice.SOURCE_GAMEPAD) == InputDevice.SOURCE_GAMEPAD ||
            (src and InputDevice.SOURCE_JOYSTICK) == InputDevice.SOURCE_JOYSTICK
        if (!isPad) return false
        val bit = mapButtonBit(ev.keyCode) ?: return false
        if (ev.repeatCount > 0) return true
        val dev = ev.device ?: return false
        val (padId, next) = synchronized(stateLock) {
            val (st, announced) = getOrCreateStateLocked(dev)
            st.keyButtons = if (ev.action == KeyEvent.ACTION_DOWN) st.keyButtons or bit else st.keyButtons and bit.inv()
            val prev = st.lastSnap ?: PadSnapshot(0, 0, 0, 0, 0, 0, 0)
            val snap = PadSnapshot(st.keyButtons or st.hatButtons, prev.lx, prev.ly, prev.rx, prev.ry, prev.lt, prev.rt)
            val emit = if (snap != st.lastSnap) { st.lastSnap = snap; snap } else null
            Triple(st.padId, emit, announced)
        }.let { (padId, emit, announced) ->
            if (announced != null) {
                onPresenceChanged(padId, true, announced.first, announced.second)
            }
            padId to emit
        }
        if (next != null) {
            onStateChanged(padId, next.buttons, next.lx, next.ly, next.rx, next.ry, next.lt, next.rt)
        }
        return true
    }

    fun handleMotionEvent(ev: MotionEvent): Boolean {
        if ((ev.source and InputDevice.SOURCE_JOYSTICK) != InputDevice.SOURCE_JOYSTICK) return false
        if (ev.action != MotionEvent.ACTION_MOVE) return false
        val dev = ev.device ?: return false
        val lx = axisToI16(ev.getAxisValue(MotionEvent.AXIS_X))
        val ly = axisToI16(ev.getAxisValue(MotionEvent.AXIS_Y))
        val rx = axisToI16(ev.getAxisValue(MotionEvent.AXIS_Z))
        val ry = axisToI16(ev.getAxisValue(MotionEvent.AXIS_RZ))
        val lt = trigToU8(maxOf(ev.getAxisValue(MotionEvent.AXIS_LTRIGGER), ev.getAxisValue(MotionEvent.AXIS_BRAKE)))
        val rt = trigToU8(maxOf(ev.getAxisValue(MotionEvent.AXIS_RTRIGGER), ev.getAxisValue(MotionEvent.AXIS_GAS)))
        val hatX = ev.getAxisValue(MotionEvent.AXIS_HAT_X)
        val hatY = ev.getAxisValue(MotionEvent.AXIS_HAT_Y)
        var hat = 0
        if (hatY < -0.5f) hat = hat or (1 shl 11)
        if (hatY > 0.5f) hat = hat or (1 shl 12)
        if (hatX < -0.5f) hat = hat or (1 shl 13)
        if (hatX > 0.5f) hat = hat or (1 shl 14)

        val (padId, next, announced) = synchronized(stateLock) {
            val (st, ann) = getOrCreateStateLocked(dev)
            // Keep discrete KEYCODE_DPAD_* bits untouched when joystick updates AXIS_HAT.
            st.hatButtons = hat
            val snap = PadSnapshot(st.keyButtons or st.hatButtons, lx, ly, rx, ry, lt, rt)
            val emit = if (snap != st.lastSnap) { st.lastSnap = snap; snap } else null
            Triple(st.padId, emit, ann)
        }
        if (announced != null) {
            onPresenceChanged(padId, true, announced.first, announced.second)
        }
        if (next != null) {
            onStateChanged(padId, next.buttons, next.lx, next.ly, next.rx, next.ry, next.lt, next.rt)
        }
        return true
    }

    /** Called from Rust JNI (`PERIPHERAL_CTRL` `GamepadRumble`). */
    fun setRumble(padId: Int, lowFreq: Int, highFreq: Int, durationMs: Int): Boolean {
        val deviceId = synchronized(stateLock) {
            deviceStates.entries.firstOrNull { it.value.padId == padId }?.key
        } ?: return false
        val dev = InputDevice.getDevice(deviceId) ?: return false
        val vib = controllerVibrator(dev) ?: return false
        if (!vib.hasVibrator()) return false
        val amp = ((maxOf(lowFreq, highFreq) / 65535.0) * 255.0).roundToInt().coerceIn(0, 255)
        val dur = durationMs.coerceIn(1, 2000).toLong()
        return try {
            if (amp == 0) {
                vib.cancel()
            } else if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                vib.vibrate(VibrationEffect.createOneShot(dur, amp))
            } else {
                @Suppress("DEPRECATION")
                vib.vibrate(dur)
            }
            true
        } catch (err: Exception) {
            Log.w(TAG, "rumble failed: ${err.javaClass.simpleName}")
            false
        }
    }

    override fun onInputDeviceAdded(deviceId: Int) {
        InputDevice.getDevice(deviceId)?.let { if (isGamepad(it)) ensureAnnounced(it) }
    }

    override fun onInputDeviceRemoved(deviceId: Int) {
        val removed = synchronized(stateLock) {
            val st = deviceStates.remove(deviceId) ?: return
            usedPadIds.remove(st.padId)
            st
        }
        onPresenceChanged(removed.padId, false, "", false)
    }

    override fun onInputDeviceChanged(deviceId: Int) = Unit

    private fun ensureAnnounced(dev: InputDevice) {
        val (padId, announced) = synchronized(stateLock) {
            val (st, ann) = getOrCreateStateLocked(dev)
            st.padId to ann
        }
        if (announced != null) {
            onPresenceChanged(padId, true, announced.first, announced.second)
        }
    }

    private fun getOrCreateStateLocked(dev: InputDevice): Pair<PadState, Pair<String, Boolean>?> {
        deviceStates[dev.id]?.let { return it to null }
        var slot = 0
        while (usedPadIds.contains(slot) && slot < 255) slot++
        usedPadIds.add(slot)
        val st = PadState(padId = slot)
        deviceStates[dev.id] = st
        val hasRumble = controllerVibrator(dev)?.hasVibrator() == true
        val label = dev.name.ifBlank { "Bluetooth Gamepad" }
        return st to (label to hasRumble)
    }

    private fun controllerVibrator(dev: InputDevice): Vibrator? {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            return dev.vibratorManager.defaultVibrator.takeIf { it.hasVibrator() }
        }
        @Suppress("DEPRECATION")
        return dev.vibrator.takeIf { it.hasVibrator() }
    }

    private fun isGamepad(dev: InputDevice): Boolean {
        val src = dev.sources
        return (src and InputDevice.SOURCE_GAMEPAD) == InputDevice.SOURCE_GAMEPAD ||
            (src and InputDevice.SOURCE_JOYSTICK) == InputDevice.SOURCE_JOYSTICK
    }

    private fun axisToI16(v: Float): Int = (v.coerceIn(-1f, 1f) * 32767f).roundToInt()
    private fun trigToU8(v: Float): Int = (v.coerceIn(0f, 1f) * 255f).roundToInt()

    private fun mapButtonBit(keyCode: Int): Int? = when (keyCode) {
        KeyEvent.KEYCODE_BUTTON_A -> 1 shl 0
        KeyEvent.KEYCODE_BUTTON_B -> 1 shl 1
        KeyEvent.KEYCODE_BUTTON_X -> 1 shl 2
        KeyEvent.KEYCODE_BUTTON_Y -> 1 shl 3
        KeyEvent.KEYCODE_BUTTON_L1 -> 1 shl 4
        KeyEvent.KEYCODE_BUTTON_R1 -> 1 shl 5
        KeyEvent.KEYCODE_BUTTON_SELECT -> 1 shl 6
        KeyEvent.KEYCODE_BUTTON_START -> 1 shl 7
        KeyEvent.KEYCODE_BUTTON_MODE -> 1 shl 8
        KeyEvent.KEYCODE_BUTTON_THUMBL -> 1 shl 9
        KeyEvent.KEYCODE_BUTTON_THUMBR -> 1 shl 10
        KeyEvent.KEYCODE_DPAD_UP -> 1 shl 11
        KeyEvent.KEYCODE_DPAD_DOWN -> 1 shl 12
        KeyEvent.KEYCODE_DPAD_LEFT -> 1 shl 13
        KeyEvent.KEYCODE_DPAD_RIGHT -> 1 shl 14
        else -> null
    }

    companion object {
        private const val TAG = "CcGamepadHub"
    }
}
