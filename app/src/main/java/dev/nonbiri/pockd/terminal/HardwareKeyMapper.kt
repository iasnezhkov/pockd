// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0
package dev.nonbiri.pockd.terminal

object AndroidKeyCodes {
    const val COMBINING_ACCENT: Int = -0x80000000
    const val UNKNOWN: Int = 0
    const val DIGIT_0: Int = 7
    const val DIGIT_1: Int = 8
    const val DIGIT_2: Int = 9
    const val DIGIT_6: Int = 13
    const val DIGIT_9: Int = 16
    const val DPAD_UP: Int = 19
    const val DPAD_DOWN: Int = 20
    const val DPAD_LEFT: Int = 21
    const val DPAD_RIGHT: Int = 22
    const val DPAD_CENTER: Int = 23
    const val LETTER_A: Int = 29
    const val LETTER_N: Int = 42
    const val LETTER_V: Int = 50
    const val LETTER_Z: Int = 54
    const val COMMA: Int = 55
    const val PERIOD: Int = 56
    const val ALT_LEFT: Int = 57
    const val ALT_RIGHT: Int = 58
    const val SHIFT_LEFT: Int = 59
    const val SHIFT_RIGHT: Int = 60
    const val TAB: Int = 61
    const val SPACE: Int = 62
    const val ENTER: Int = 66
    const val BACKSPACE: Int = 67
    const val GRAVE: Int = 68
    const val MINUS: Int = 69
    const val EQUALS: Int = 70
    const val LEFT_BRACKET: Int = 71
    const val RIGHT_BRACKET: Int = 72
    const val BACKSLASH: Int = 73
    const val SEMICOLON: Int = 74
    const val APOSTROPHE: Int = 75
    const val SLASH: Int = 76
    const val AT: Int = 77
    const val PAGE_UP: Int = 92
    const val PAGE_DOWN: Int = 93
    const val ESCAPE: Int = 111
    const val FORWARD_DEL: Int = 112
    const val CTRL_LEFT: Int = 113
    const val CTRL_RIGHT: Int = 114
    const val CAPS_LOCK: Int = 115
    const val SCROLL_LOCK: Int = 116
    const val META_LEFT: Int = 117
    const val META_RIGHT: Int = 118
    const val FUNCTION: Int = 119
    const val MOVE_HOME: Int = 122
    const val MOVE_END: Int = 123
    const val INSERT: Int = 124
    const val F1: Int = 131
    const val F12: Int = 142
    const val NUM_LOCK: Int = 143
    const val NUMPAD_ENTER: Int = 160
}

data class KeyStroke(
    val keyCode: Int,
    val unicodeChar: Int = 0,
    val ctrl: Boolean = false,
    val alt: Boolean = false,
    val shift: Boolean = false,
)

sealed class TabShortcut {
    data class SelectIndex(val index: Int) : TabShortcut()
    data object NewTab : TabShortcut()
    data object PreviousTab : TabShortcut()
    data object NextTab : TabShortcut()
}

object HardwareKeyMapper {
    const val ESC: Byte = 0x1B
    private const val ESC_STRING = "\u001b"
    private const val CSI = "\u001b["
    private const val SS3 = "\u001bO"

    private val IGNORED = intArrayOf(
        AndroidKeyCodes.UNKNOWN,
        AndroidKeyCodes.ALT_LEFT,
        AndroidKeyCodes.ALT_RIGHT,
        AndroidKeyCodes.SHIFT_LEFT,
        AndroidKeyCodes.SHIFT_RIGHT,
        AndroidKeyCodes.CTRL_LEFT,
        AndroidKeyCodes.CTRL_RIGHT,
        AndroidKeyCodes.CAPS_LOCK,
        AndroidKeyCodes.SCROLL_LOCK,
        AndroidKeyCodes.META_LEFT,
        AndroidKeyCodes.META_RIGHT,
        AndroidKeyCodes.FUNCTION,
        AndroidKeyCodes.NUM_LOCK,
    )

    private val TILDE_F_KEYS = intArrayOf(15, 17, 18, 19, 20, 21, 23, 24)

    fun mapTabShortcut(stroke: KeyStroke): TabShortcut? {
        if (stroke.alt && !stroke.ctrl && !stroke.shift) {
            if (stroke.keyCode in AndroidKeyCodes.DIGIT_1..AndroidKeyCodes.DIGIT_9) {
                return TabShortcut.SelectIndex(stroke.keyCode - AndroidKeyCodes.DIGIT_1)
            }
            return when (stroke.keyCode) {
                AndroidKeyCodes.LETTER_N -> TabShortcut.NewTab
                AndroidKeyCodes.LEFT_BRACKET -> TabShortcut.PreviousTab
                AndroidKeyCodes.RIGHT_BRACKET -> TabShortcut.NextTab
                else -> null
            }
        }
        if (stroke.ctrl && !stroke.alt && stroke.keyCode == AndroidKeyCodes.TAB) {
            return if (stroke.shift) TabShortcut.PreviousTab else TabShortcut.NextTab
        }
        return null
    }

    fun map(stroke: KeyStroke, applicationCursorKeys: Boolean): ByteArray? {
        if (IGNORED.contains(stroke.keyCode)) {
            return null
        }
        navigation(stroke, applicationCursorKeys)?.let { return it }
        functionKey(stroke)?.let { return it }
        if (stroke.ctrl && stroke.keyCode == AndroidKeyCodes.BACKSPACE) {
            return if (stroke.alt) byteArrayOf(ESC, 0x08) else byteArrayOf(0x08)
        }
        editing(stroke)?.let { return it }
        if (stroke.ctrl) {
            controlByte(stroke)?.let { value ->
                return if (stroke.alt) byteArrayOf(ESC, value) else byteArrayOf(value)
            }
        }
        val printable = printable(stroke) ?: return null
        return if (stroke.alt) ESC_STRING.toByteArray(Charsets.UTF_8) + printable else printable
    }

    fun literal(code: Int, alt: Boolean): ByteArray {
        val symbol = code.toChar().toString().toByteArray(Charsets.UTF_8)
        return if (alt) byteArrayOf(ESC) + symbol else symbol
    }

    fun modifierParameter(stroke: KeyStroke): Int {
        var value = 1
        if (stroke.shift) {
            value += 1
        }
        if (stroke.alt) {
            value += 2
        }
        if (stroke.ctrl) {
            value += 4
        }
        return value
    }

    private fun navigation(stroke: KeyStroke, applicationCursorKeys: Boolean): ByteArray? {
        val modifier = modifierParameter(stroke)
        val plain = modifier == 1
        val letter = when (stroke.keyCode) {
            AndroidKeyCodes.DPAD_UP -> 'A'
            AndroidKeyCodes.DPAD_DOWN -> 'B'
            AndroidKeyCodes.DPAD_RIGHT -> 'C'
            AndroidKeyCodes.DPAD_LEFT -> 'D'
            AndroidKeyCodes.MOVE_HOME -> 'H'
            AndroidKeyCodes.MOVE_END -> 'F'
            else -> return null
        }
        return when {
            !plain -> bytes("${CSI}1;$modifier$letter")
            applicationCursorKeys -> bytes("$SS3$letter")
            else -> bytes("$CSI$letter")
        }
    }

    private fun functionKey(stroke: KeyStroke): ByteArray? {
        if (stroke.keyCode < AndroidKeyCodes.F1 || stroke.keyCode > AndroidKeyCodes.F12) {
            return null
        }
        val ordinal = stroke.keyCode - AndroidKeyCodes.F1
        val modifier = modifierParameter(stroke)
        if (ordinal < 4) {
            val letter = 'P' + ordinal
            return if (modifier == 1) bytes("$SS3$letter") else bytes("${CSI}1;$modifier$letter")
        }
        val code = TILDE_F_KEYS[ordinal - 4]
        return if (modifier == 1) bytes("$CSI$code~") else bytes("$CSI$code;$modifier~")
    }

    private fun editing(stroke: KeyStroke): ByteArray? {
        val modifier = modifierParameter(stroke)
        val tilde = when (stroke.keyCode) {
            AndroidKeyCodes.INSERT -> 2
            AndroidKeyCodes.FORWARD_DEL -> 3
            AndroidKeyCodes.PAGE_UP -> 5
            AndroidKeyCodes.PAGE_DOWN -> 6
            else -> 0
        }
        if (tilde > 0) {
            return if (modifier == 1) bytes("$CSI$tilde~") else bytes("$CSI$tilde;$modifier~")
        }
        return when (stroke.keyCode) {
            AndroidKeyCodes.ESCAPE -> byteArrayOf(ESC)
            AndroidKeyCodes.TAB -> if (stroke.shift) bytes("${CSI}Z") else byteArrayOf(0x09)
            AndroidKeyCodes.ENTER, AndroidKeyCodes.NUMPAD_ENTER, AndroidKeyCodes.DPAD_CENTER ->
                if (stroke.alt) byteArrayOf(ESC, 0x0D) else byteArrayOf(0x0D)

            AndroidKeyCodes.BACKSPACE ->
                if (stroke.alt) byteArrayOf(ESC, 0x7F) else byteArrayOf(0x7F)

            else -> null
        }
    }

    private fun controlByte(stroke: KeyStroke): Byte? {
        val symbol = effectiveChar(stroke)
        if (symbol in 'a'..'z') {
            return (symbol - 'a' + 1).toByte()
        }
        if (symbol in 'A'..'Z') {
            return (symbol - 'A' + 1).toByte()
        }
        when (symbol) {
            ' ', '@' -> return 0x00.toByte()
            '[' -> return 0x1B.toByte()
            '\\' -> return 0x1C.toByte()
            ']' -> return 0x1D.toByte()
            '^' -> return 0x1E.toByte()
            '_' -> return 0x1F.toByte()
            '?' -> return 0x7F.toByte()
        }
        return when (stroke.keyCode) {
            AndroidKeyCodes.SPACE -> 0x00.toByte()
            AndroidKeyCodes.LEFT_BRACKET -> 0x1B.toByte()
            AndroidKeyCodes.BACKSLASH -> 0x1C.toByte()
            AndroidKeyCodes.RIGHT_BRACKET -> 0x1D.toByte()
            AndroidKeyCodes.DIGIT_2 -> 0x00.toByte()
            AndroidKeyCodes.DIGIT_6 -> if (stroke.shift) 0x1E.toByte() else null
            AndroidKeyCodes.MINUS -> 0x1F.toByte()
            AndroidKeyCodes.SLASH -> if (stroke.shift) 0x7F.toByte() else null
            else -> null
        }
    }

    private fun printable(stroke: KeyStroke): ByteArray? {
        val symbol = effectiveChar(stroke)
        if (symbol.code == 0) {
            return null
        }
        if (symbol.code < 0x20) {
            return null
        }
        return symbol.toString().toByteArray(Charsets.UTF_8)
    }

    private fun effectiveChar(stroke: KeyStroke): Char {
        val deadKey = stroke.unicodeChar and AndroidKeyCodes.COMBINING_ACCENT != 0
        if (!deadKey && stroke.unicodeChar > 0) {
            return stroke.unicodeChar.toChar()
        }
        if (stroke.keyCode in AndroidKeyCodes.LETTER_A..AndroidKeyCodes.LETTER_Z) {
            val base = 'a' + (stroke.keyCode - AndroidKeyCodes.LETTER_A)
            return if (stroke.shift) base.uppercaseChar() else base
        }
        if (stroke.keyCode in AndroidKeyCodes.DIGIT_0..AndroidKeyCodes.DIGIT_9 && !stroke.shift) {
            return '0' + (stroke.keyCode - AndroidKeyCodes.DIGIT_0)
        }
        return when (stroke.keyCode) {
            AndroidKeyCodes.SPACE -> ' '
            AndroidKeyCodes.COMMA -> if (stroke.shift) '<' else ','
            AndroidKeyCodes.PERIOD -> if (stroke.shift) '>' else '.'
            AndroidKeyCodes.GRAVE -> if (stroke.shift) '~' else '`'
            AndroidKeyCodes.MINUS -> if (stroke.shift) '_' else '-'
            AndroidKeyCodes.EQUALS -> if (stroke.shift) '+' else '='
            AndroidKeyCodes.LEFT_BRACKET -> if (stroke.shift) '{' else '['
            AndroidKeyCodes.RIGHT_BRACKET -> if (stroke.shift) '}' else ']'
            AndroidKeyCodes.BACKSLASH -> if (stroke.shift) '|' else '\\'
            AndroidKeyCodes.SEMICOLON -> if (stroke.shift) ':' else ';'
            AndroidKeyCodes.APOSTROPHE -> if (stroke.shift) '"' else '\''
            AndroidKeyCodes.SLASH -> if (stroke.shift) '?' else '/'
            AndroidKeyCodes.AT -> '@'
            else -> '\u0000'
        }
    }

    private fun bytes(value: String): ByteArray = value.toByteArray(Charsets.UTF_8)
}
