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
 * Low-latency edge-triggered Android gamepad reader (`InputDevice`) with per-device
 * `padId` allocation and controller-only rumble (`VibratorManager`, API 31+).
 *
 * Note: Unrooted Android delivers controller events only while CrossConnect's Activity is focused.
 */
class CcGamepadHub(
    private val context: Context,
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
        var buttons: Int = 0,
        var lastSnap: PadSnapshot? = null,
    )

    private val inputManager = context.getSystemService(Context.INPUT_SERVICE) as? InputManager
    private val deviceStates = HashMap<Int, PadState>()
    private val usedPadIds = HashSet<Int>()
    private var started = false

    fun start() {
        if (started) return
        started = true
        inputManager?.registerInputDeviceListener(this, null)
        scanExistingDevices()
    }

    fun stop() {
        if (!started) return
        started = false
        inputManager?.unregisterInputDeviceListener(this)
        deviceStates.clear()
        usedPadIds.clear()
    }

    fun handleKeyEvent(ev: KeyEvent): Boolean {
        val src = ev.source
        val isPad = (src and InputDevice.SOURCE_GAMEPAD) == InputDevice.SOURCE_GAMEPAD ||
            (src and InputDevice.SOURCE_JOYSTICK) == InputDevice.SOURCE_JOYSTICK
        if (!isPad) return false
        val bit = mapButtonBit(ev.keyCode) ?: return false
        if (ev.repeatCount > 0) return true
        val dev = ev.device ?: return false
        val st = ensureAnnounced(dev)
        st.buttons = if (ev.action == KeyEvent.ACTION_DOWN) st.buttons or bit else st.buttons and bit.inv()
        val prev = st.lastSnap ?: PadSnapshot(0, 0, 0, 0, 0, 0, 0)
        emitIfChanged(st, PadSnapshot(st.buttons, prev.lx, prev.ly, prev.rx, prev.ry, prev.lt, prev.rt))
        return true
    }

    fun handleMotionEvent(ev: MotionEvent): Boolean {
        if ((ev.source and InputDevice.SOURCE_JOYSTICK) != InputDevice.SOURCE_JOYSTICK) return false
        if (ev.action != MotionEvent.ACTION_MOVE) return false
        val dev = ev.device ?: return false
        val st = ensureAnnounced(dev)
        val lx = axisToI16(ev.getAxisValue(MotionEvent.AXIS_X))
        val ly = axisToI16(ev.getAxisValue(MotionEvent.AXIS_Y))
        val rx = axisToI16(ev.getAxisValue(MotionEvent.AXIS_Z))
        val ry = axisToI16(ev.getAxisValue(MotionEvent.AXIS_RZ))
        val lt = trigToU8(maxOf(ev.getAxisValue(MotionEvent.AXIS_LTRIGGER), ev.getAxisValue(MotionEvent.AXIS_BRAKE)))
        val rt = trigToU8(maxOf(ev.getAxisValue(MotionEvent.AXIS_RTRIGGER), ev.getAxisValue(MotionEvent.AXIS_GAS)))
        val hatX = ev.getAxisValue(MotionEvent.AXIS_HAT_X)
        val hatY = ev.getAxisValue(MotionEvent.AXIS_HAT_Y)
        var buttons = st.buttons and ((0x0F shl 11).inv())
        if (hatY < -0.5f) buttons = buttons or (1 shl 11)
        if (hatY > 0.5f) buttons = buttons or (1 shl 12)
        if (hatX < -0.5f) buttons = buttons or (1 shl 13)
        if (hatX > 0.5f) buttons = buttons or (1 shl 14)
        st.buttons = buttons
        emitIfChanged(st, PadSnapshot(buttons, lx, ly, rx, ry, lt, rt))
        return true
    }

    /** Called from Rust JNI (`PERIPHERAL_CTRL` `GamepadRumble`). */
    fun setRumble(padId: Int, lowFreq: Int, highFreq: Int, durationMs: Int): Boolean {
        val deviceId = deviceStates.entries.firstOrNull { it.value.padId == padId }?.key ?: return false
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
        val removed = deviceStates.remove(deviceId) ?: return
        usedPadIds.remove(removed.padId)
        onPresenceChanged(removed.padId, false, "", false)
    }

    override fun onInputDeviceChanged(deviceId: Int) = Unit

    private fun scanExistingDevices() {
        for (id in InputDevice.getDeviceIds()) {
            InputDevice.getDevice(id)?.let { if (isGamepad(it)) ensureAnnounced(it) }
        }
    }

    private fun ensureAnnounced(dev: InputDevice): PadState {
        deviceStates[dev.id]?.let { return it }
        var slot = 0
        while (usedPadIds.contains(slot) && slot < 255) slot++
        usedPadIds.add(slot)
        val st = PadState(padId = slot)
        deviceStates[dev.id] = st
        val hasRumble = controllerVibrator(dev)?.hasVibrator() == true
        onPresenceChanged(slot, true, dev.name.ifBlank { "Bluetooth Gamepad" }, hasRumble)
        return st
    }

    private fun emitIfChanged(st: PadState, next: PadSnapshot) {
        if (next == st.lastSnap) return
        st.lastSnap = next
        onStateChanged(st.padId, next.buttons, next.lx, next.ly, next.rx, next.ry, next.lt, next.rt)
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
