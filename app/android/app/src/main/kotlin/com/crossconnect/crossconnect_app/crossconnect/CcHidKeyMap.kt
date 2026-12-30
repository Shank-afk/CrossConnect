package com.crossconnect.crossconnect_app.crossconnect

/** USB HID Usage Page 0x07 -> printable ASCII mapper (full US keyboard layout). */
object CcHidKeyMap {
    fun hidToAscii(usageId: Int, shift: Boolean): Char? {
        if (usageId in 0x04..0x1D) {
            val base = ('a'.code + (usageId - 0x04)).toChar()
            return if (shift) base.uppercaseChar() else base
        }
        if (usageId in 0x1E..0x26) {
            val shifted = ")!@#$%^&*("[usageId - 0x1D]
            return if (shift) shifted else ('1'.code + (usageId - 0x1E)).toChar()
        }
        return when (usageId) {
            0x27 -> if (shift) ')' else '0'
            0x2B -> '\t'
            0x2C -> ' '
            0x2D -> if (shift) '_' else '-'
            0x2E -> if (shift) '+' else '='
            0x2F -> if (shift) '{' else '['
            0x30 -> if (shift) '}' else ']'
            0x31, 0x32 -> if (shift) '|' else '\\'
            0x33 -> if (shift) ':' else ';'
            0x34 -> if (shift) '"' else '\''
            0x35 -> if (shift) '~' else '`'
            0x36 -> if (shift) '<' else ','
            0x37 -> if (shift) '>' else '.'
            0x38 -> if (shift) '?' else '/'
            // Numpad digits & operators
            in 0x59..0x61 -> ('1'.code + (usageId - 0x59)).toChar()
            0x62 -> '0'
            0x63 -> '.'
            0x54 -> '/'
            0x55 -> '*'
            0x56 -> '-'
            0x57 -> '+'
            else -> null
        }
    }
}
