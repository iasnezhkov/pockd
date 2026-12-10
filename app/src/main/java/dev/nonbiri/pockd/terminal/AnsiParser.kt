// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0
package dev.nonbiri.pockd.terminal

import java.nio.ByteBuffer
import java.nio.charset.CodingErrorAction
import java.util.Base64

class AnsiParser(
    private val buffer: TerminalBuffer,
    private val onClipboardWrite: ((String) -> Unit)? = null,
    private val responder: ((ByteArray) -> Unit)? = null,
) {
    private enum class State {
        GROUND,
        ESCAPE,
        CSI,
        OSC,
        OSC_ESCAPE,
        STRING_IGNORE,
        STRING_IGNORE_ESCAPE,
        CHARSET,
    }

    private var state = State.GROUND
    private val params = ArrayList<Int>(8)
    private val subParameter = ArrayList<Boolean>(8)
    private var paramValue = -1
    private var privateMarker = ' '
    private var intermediateChar = ' '
    private val stringPayload = StringBuilder()
    private var oscOverflow = false
    private var utf8Pending = 0
    private var utf8Code = 0
    private var mouseModeFlags = 0
    private var responsesInFeed = 0
    private var clipboardWritesInFeed = 0

    val mouseReporting: Boolean
        get() = mouseModeFlags != 0
    var sgrMouseMode: Boolean = false
        private set
    var focusReporting: Boolean = false
        private set

    fun reset() {
        state = State.GROUND
        params.clear()
        subParameter.clear()
        paramValue = -1
        privateMarker = ' '
        intermediateChar = ' '
        stringPayload.setLength(0)
        oscOverflow = false
        utf8Pending = 0
        utf8Code = 0
        mouseModeFlags = 0
        sgrMouseMode = false
        focusReporting = false
    }

    fun beginFrame() {
        responsesInFeed = 0
        clipboardWritesInFeed = 0
    }

    fun feed(text: String) {
        feed(text.toByteArray(Charsets.UTF_8))
    }

    fun feed(bytes: ByteArray, offset: Int = 0, length: Int = bytes.size) {
        beginFrame()
        feedSlice(bytes, offset, length)
    }

    fun feedSlice(bytes: ByteArray, offset: Int, length: Int) {
        var index = offset
        val end = offset + length
        while (index < end) {
            step(bytes[index].toInt() and 0xFF)
            index += 1
        }
    }

    private fun step(byte: Int) {
        if ((byte == CAN || byte == SUB) && state != State.GROUND) {
            params.clear()
            subParameter.clear()
            paramValue = -1
            stringPayload.setLength(0)
            oscOverflow = false
            state = State.GROUND
            return
        }
        when (state) {
            State.GROUND -> ground(byte)
            State.ESCAPE -> escape(byte)
            State.CSI -> csi(byte)
            State.OSC -> osc(byte)
            State.OSC_ESCAPE -> oscEscape(byte)
            State.STRING_IGNORE -> stringIgnore(byte)
            State.STRING_IGNORE_ESCAPE -> stringIgnoreEscape(byte)
            State.CHARSET -> state = State.GROUND
        }
    }

    private fun ground(byte: Int) {
        if (utf8Pending > 0) {
            if (byte in 0x80..0xBF) {
                utf8Code = (utf8Code shl 6) or (byte and 0x3F)
                utf8Pending -= 1
                if (utf8Pending == 0) {
                    buffer.putCodePoint(sanitizeCodePoint(utf8Code))
                    utf8Code = 0
                }
                return
            }
            utf8Pending = 0
            utf8Code = 0
            buffer.putCodePoint(REPLACEMENT)
        }
        when {
            byte == ESC -> state = State.ESCAPE
            byte < 0x20 -> control(byte)
            byte == 0x7F -> Unit
            byte < 0x80 -> buffer.putCodePoint(byte)
            byte in 0xC2..0xDF -> {
                utf8Code = byte and 0x1F
                utf8Pending = 1
            }

            byte in 0xE0..0xEF -> {
                utf8Code = byte and 0x0F
                utf8Pending = 2
            }

            byte in 0xF0..0xF4 -> {
                utf8Code = byte and 0x07
                utf8Pending = 3
            }

            else -> buffer.putCodePoint(REPLACEMENT)
        }
    }

    private fun control(byte: Int) {
        when (byte) {
            0x08 -> buffer.backspace()
            0x09 -> buffer.tab()
            0x0A, 0x0B, 0x0C -> buffer.lineFeed()
            0x0D -> buffer.carriageReturn()
        }
    }

    private fun escape(byte: Int) {
        when (byte.toChar()) {
            '[' -> {
                params.clear()
                subParameter.clear()
                paramValue = -1
                privateMarker = ' '
                intermediateChar = ' '
                state = State.CSI
            }

            ']' -> {
                stringPayload.setLength(0)
                oscOverflow = false
                state = State.OSC
            }

            'P', 'X', '^', '_' -> {
                stringPayload.setLength(0)
                state = State.STRING_IGNORE
            }

            '(', ')', '*', '+', '-', '.', '/' -> state = State.CHARSET
            '7' -> {
                buffer.saveCursor()
                state = State.GROUND
            }

            '8' -> {
                buffer.restoreCursor()
                state = State.GROUND
            }

            'D' -> {
                buffer.lineFeed()
                state = State.GROUND
            }

            'E' -> {
                buffer.nextLine()
                state = State.GROUND
            }

            'M' -> {
                buffer.reverseIndex()
                state = State.GROUND
            }

            'H' -> {
                buffer.setTabStop()
                state = State.GROUND
            }

            'c' -> {
                buffer.reset()
                reset()
            }

            else -> state = State.GROUND
        }
    }

    private fun csi(byte: Int) {
        val symbol = byte.toChar()
        when {
            byte == ESC -> {
                params.clear()
                subParameter.clear()
                paramValue = -1
                privateMarker = ' '
                intermediateChar = ' '
                state = State.ESCAPE
            }

            symbol in '0'..'9' -> {
                if (paramValue < 0) {
                    paramValue = 0
                }
                paramValue = (paramValue * 10 + (byte - 0x30)).coerceAtMost(MAX_PARAM)
            }

            symbol == ';' || symbol == ':' -> {
                if (params.size < MAX_CSI_PARAMS) {
                    params.add(paramValue)
                    subParameter.add(symbol == ':')
                }
                paramValue = -1
            }

            symbol == '?' || symbol == '<' || symbol == '>' || symbol == '=' -> {
                if (params.isEmpty() && paramValue < 0) {
                    privateMarker = symbol
                }
            }

            byte in 0x20..0x2F -> {
                if (intermediateChar == ' ') {
                    intermediateChar = symbol
                }
            }

            byte in 0x40..0x7E -> {
                if (params.size < MAX_CSI_PARAMS) {
                    params.add(paramValue)
                    subParameter.add(false)
                }
                paramValue = -1
                dispatch(symbol)
                state = State.GROUND
            }

            else -> Unit
        }
    }

    private fun sgrParameters(): List<Int> {
        val out = ArrayList<Int>(params.size)
        var index = 0
        while (index < params.size) {
            var end = index
            while (end < params.size - 1 && subParameter.getOrElse(end) { false }) {
                end += 1
            }
            val group = ArrayList<Int>(end - index + 1)
            for (position in index..end) {
                val raw = params[position]
                group.add(if (raw < 0) 0 else raw)
            }
            if (group.size > 1 && (group[0] == 38 || group[0] == 48 || group[0] == 58)) {
                if (group[1] == 2 && group.size >= 6) {
                    out.add(group[0])
                    out.add(2)
                    out.add(group[group.size - 3])
                    out.add(group[group.size - 2])
                    out.add(group[group.size - 1])
                } else if (group[1] == 5 && group.size >= 3) {
                    out.add(group[0])
                    out.add(5)
                    out.add(group[2])
                } else {
                    out.addAll(group)
                }
            } else if (group.size > 1 && group[0] == 4) {
                out.add(if (group[1] == 0) 24 else 4)
            } else {
                out.addAll(group)
            }
            index = end + 1
        }
        return out
    }

    private fun dispatch(final: Char) {
        when (final) {
            'A' -> buffer.moveUp(param(0, 1))
            'B', 'e' -> buffer.moveDown(param(0, 1))
            'C', 'a' -> buffer.moveRight(param(0, 1))
            'D' -> buffer.moveLeft(param(0, 1))
            'E' -> {
                buffer.moveDown(param(0, 1))
                buffer.setColumn(0)
            }

            'F' -> {
                buffer.moveUp(param(0, 1))
                buffer.setColumn(0)
            }

            'G', '`' -> buffer.setColumn(param(0, 1) - 1)
            'H', 'f' -> buffer.moveTo(param(0, 1) - 1, param(1, 1) - 1)
            'I' -> buffer.tab(param(0, 1))
            'Z' -> buffer.backTab(param(0, 1))
            'J' -> buffer.eraseInDisplay(param(0, 0))
            'K' -> buffer.eraseInLine(param(0, 0))
            'L' -> buffer.insertLines(param(0, 1))
            'M' -> buffer.deleteLines(param(0, 1))
            'P' -> buffer.deleteChars(param(0, 1))
            'X' -> buffer.eraseChars(param(0, 1))
            '@' -> buffer.insertChars(param(0, 1))
            'S' -> buffer.scrollUp(param(0, 1))
            'T' -> buffer.scrollDown(param(0, 1))
            'd' -> buffer.setRow(param(0, 1) - 1)
            'g' -> buffer.clearTabStop(param(0, 0) == 3)
            'h' -> if (intermediateChar == ' ') setMode(true)
            'l' -> if (intermediateChar == ' ') setMode(false)
            'm' -> if (privateMarker == ' ' && intermediateChar == ' ') buffer.applySgr(sgrParameters())
            'r' -> if (privateMarker == ' ' && intermediateChar == ' ') {
                if (params.size <= 1 && param(0, 0) == 0) {
                    buffer.resetScrollRegion()
                    buffer.moveTo(0, 0)
                } else {
                    buffer.setScrollRegion(param(0, 1) - 1, param(1, buffer.rows) - 1)
                }
            }

            's' -> if (privateMarker == ' ' && intermediateChar == ' ') buffer.saveCursor()
            'u' -> if (privateMarker == ' ' && intermediateChar == ' ') buffer.restoreCursor()
            'n' -> deviceStatus()
            'c' -> deviceAttributes()
            else -> Unit
        }
    }

    private fun updateMouseModeBit(bit: Int, enabled: Boolean) {
        mouseModeFlags = if (enabled) {
            mouseModeFlags or bit
        } else {
            mouseModeFlags and bit.inv()
        }
    }

    private fun setMode(enabled: Boolean) {
        for (raw in params) {
            val mode = if (raw < 0) 0 else raw
            if (privateMarker == '?') {
                when (mode) {
                    1 -> buffer.setApplicationCursorKeys(enabled)
                    7 -> buffer.setAutoWrap(enabled)
                    25 -> buffer.setCursorVisible(enabled)
                    47, 1047, 1049 -> buffer.setAlternateScreen(enabled)
                    1000 -> updateMouseModeBit(MOUSE_MODE_NORMAL, enabled)
                    1002 -> updateMouseModeBit(MOUSE_MODE_BUTTON, enabled)
                    1003 -> updateMouseModeBit(MOUSE_MODE_ANY, enabled)
                    1006 -> sgrMouseMode = enabled
                    1004 -> focusReporting = enabled
                    2004 -> buffer.setBracketedPaste(enabled)
                }
            } else if (privateMarker == ' ' && mode == 4) {
                buffer.setInsertMode(enabled)
            }
        }
    }

    private fun deviceStatus() {
        if (privateMarker != ' ' || intermediateChar != ' ' || params.size > 1) {
            return
        }
        when (param(0, 0)) {
            5 -> respond("${CSI_PREFIX}0n")
            6 -> respond("$CSI_PREFIX${buffer.cursorRow + 1};${buffer.cursorCol + 1}R")
        }
    }

    private fun deviceAttributes() {
        if (intermediateChar != ' ' || params.size > 1 || param(0, 0) != 0) {
            return
        }
        when (privateMarker) {
            ' ' -> respond("$CSI_PREFIX?1;2c")
            '>' -> respond("$CSI_PREFIX>0;10;0c")
            else -> Unit
        }
    }

    private fun osc(byte: Int) {
        when (byte) {
            BEL -> {
                finishOsc()
                state = State.GROUND
            }

            ESC -> state = State.OSC_ESCAPE

            else -> appendOscByte(byte)
        }
    }

    private fun oscEscape(byte: Int) {
        if (byte.toChar() == '\\') {
            finishOsc()
            state = State.GROUND
            return
        }
        if (byte == ESC) {
            appendOscByte(ESC)
            return
        }
        appendOscByte(ESC)
        appendOscByte(byte)
        state = State.OSC
    }

    private fun appendOscByte(byte: Int) {
        if (stringPayload.length < MAX_OSC_STRING) {
            stringPayload.append(byte.toChar())
        } else {
            oscOverflow = true
        }
    }

    private fun stringIgnore(byte: Int) {
        when (byte) {
            BEL -> state = State.GROUND
            ESC -> state = State.STRING_IGNORE_ESCAPE
        }
    }

    private fun stringIgnoreEscape(byte: Int) {
        state = when {
            byte.toChar() == '\\' -> State.GROUND
            byte == ESC -> State.STRING_IGNORE_ESCAPE
            else -> State.STRING_IGNORE
        }
    }

    private fun finishOsc() {
        val overflowed = oscOverflow
        oscOverflow = false
        val payload = stringPayload.toString()
        stringPayload.setLength(0)
        if (stringPayload.capacity() > MAX_TITLE_STRING) {
            stringPayload.trimToSize()
        }
        val separator = payload.indexOf(';')
        if (separator <= 0) {
            return
        }
        val command = payload.substring(0, separator).toIntOrNull() ?: return
        val value = payload.substring(separator + 1)
        when (command) {
            0, 2 -> buffer.setTitle(decodeUtf8Latin(value.take(MAX_TITLE_STRING)))
            52 -> if (!overflowed) handleOsc52(value)
        }
    }

    private fun handleOsc52(value: String) {
        if (clipboardWritesInFeed >= MAX_CLIPBOARD_WRITES_PER_FEED) {
            return
        }
        val callback = onClipboardWrite ?: return
        val separator = value.indexOf(';')
        if (separator < 0) {
            return
        }
        val selection = value.substring(0, separator)
        if (!selection.all { it in OSC52_SELECTIONS }) {
            return
        }
        val encoded = value.substring(separator + 1).replace("\r", "").replace("\n", "")
        if (encoded.isEmpty() || encoded == "?" || encoded.length > MAX_CLIPBOARD_BASE64) {
            return
        }
        val decoded = runCatching { Base64.getDecoder().decode(encoded) }.getOrNull() ?: return
        if (decoded.size > MAX_CLIPBOARD_BYTES) {
            return
        }
        val text = runCatching {
            Charsets.UTF_8.newDecoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT)
                .decode(ByteBuffer.wrap(decoded))
                .toString()
        }.getOrNull() ?: return
        clipboardWritesInFeed += 1
        callback(text)
    }

    private fun decodeUtf8Latin(value: String): String {
        val raw = ByteArray(value.length) { value[it].code.toByte() }
        return String(raw, Charsets.UTF_8)
    }

    private fun respond(payload: String) {
        if (responsesInFeed >= MAX_RESPONSES_PER_FEED) {
            return
        }
        responsesInFeed += 1
        responder?.invoke(payload.toByteArray(Charsets.UTF_8))
    }

    private fun param(index: Int, fallback: Int): Int {
        val value = params.getOrNull(index) ?: return fallback
        return if (value < 0) fallback else value
    }

    private fun sanitizeCodePoint(code: Int): Int = when {
        code in 0xD800..0xDFFF -> REPLACEMENT
        code > 0x10FFFF -> REPLACEMENT
        code < 0x20 -> REPLACEMENT
        else -> code
    }

    companion object {
        const val MAX_CLIPBOARD_BYTES: Int = 65_536
        private const val MAX_CLIPBOARD_BASE64 = ((MAX_CLIPBOARD_BYTES + 2) / 3) * 4
        private const val MAX_OSC_STRING = MAX_CLIPBOARD_BASE64 + 2048
        private const val MAX_TITLE_STRING = 1024
        private const val OSC52_SELECTIONS = "cpsq01234567"
        private const val ESC = 0x1B
        private const val BEL = 0x07
        private const val CAN = 0x18
        private const val SUB = 0x1A
        private const val REPLACEMENT = 0xFFFD
        private const val MAX_PARAM = 65535
        private const val MAX_CSI_PARAMS = 32
        private const val MAX_RESPONSES_PER_FEED = 16
        private const val MAX_CLIPBOARD_WRITES_PER_FEED = 4
        private const val CSI_PREFIX = "\u001b["
        private const val MOUSE_MODE_NORMAL = 1 shl 0
        private const val MOUSE_MODE_BUTTON = 1 shl 1
        private const val MOUSE_MODE_ANY = 1 shl 2
    }
}
