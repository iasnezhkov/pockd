// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0
package dev.nonbiri.pockd.terminal

object TerminalInputLogic {
    private const val BRACKETED_PASTE_START = "\u001B[200~"
    private const val BRACKETED_PASTE_END = "\u001B[201~"
    const val MAX_VOICE_CHARS: Int = 4096

    fun formatPastePayload(text: String, bracketedPaste: Boolean): ByteArray? {
        if (text.isEmpty()) {
            return null
        }
        val normalized = normalizeLineEndings(text).replace("\u0000", "")
        if (normalized.isEmpty()) {
            return null
        }
        val finalString = if (bracketedPaste) {
            val cleaned = normalized
                .replace(BRACKETED_PASTE_START, "")
                .replace(BRACKETED_PASTE_END, "")
            if (cleaned.isEmpty()) {
                return null
            }
            "$BRACKETED_PASTE_START$cleaned$BRACKETED_PASTE_END"
        } else {
            normalized
        }
        return finalString.toByteArray(Charsets.UTF_8)
    }

    fun formatCommittedText(
        text: String,
        stickyCtrl: Boolean,
        stickyAlt: Boolean,
    ): Pair<ByteArray?, Boolean> {
        if (text.isEmpty()) {
            return null to false
        }
        if ((stickyCtrl || stickyAlt) && text.length == 1) {
            val ch = text[0]
            if (stickyCtrl) {
                val mapped = mapCtrlByte(ch)
                if (mapped != null) {
                    val bytes = if (stickyAlt) byteArrayOf(0x1B, mapped) else byteArrayOf(mapped)
                    return bytes to true
                }
            } else if (stickyAlt) {
                val bytes = byteArrayOf(0x1B) + ch.toString().toByteArray(Charsets.UTF_8)
                return bytes to true
            }
        }
        val normalized = normalizeLineEndings(text)
        return normalized.toByteArray(Charsets.UTF_8) to false
    }

    fun backspaceBytes(count: Int): ByteArray {
        val safe = count.coerceIn(0, 64)
        return ByteArray(safe) { 0x7F.toByte() }
    }

    fun diffComposing(previous: String, next: String): ByteArray {
        val limit = minOf(previous.length, next.length)
        var common = 0
        while (common < limit && previous[common] == next[common]) {
            common += 1
        }
        val deletes = backspaceBytes(previous.length - common)
        val suffix = normalizeLineEndings(next.substring(common)).toByteArray(Charsets.UTF_8)
        return deletes + suffix
    }

    fun isPasteShortcut(keyCode: Int, ctrl: Boolean, shift: Boolean, meta: Boolean): Boolean =
        (ctrl && shift && keyCode == AndroidKeyCodes.LETTER_V) ||
            (meta && keyCode == AndroidKeyCodes.LETTER_V)

    fun sanitizeVoiceText(text: String?): String? {
        if (text.isNullOrEmpty()) {
            return null
        }
        val builder = StringBuilder(minOf(text.length, MAX_VOICE_CHARS))
        var lastSpace = true
        var index = 0
        while (index < text.length && builder.length < MAX_VOICE_CHARS) {
            val ch = text[index]
            val code = ch.code
            when {
                ch == '\r' || ch == '\n' || ch == '\t' || ch == ' ' -> {
                    if (!lastSpace) {
                        builder.append(' ')
                        lastSpace = true
                    }
                }

                code < 0x20 || code == 0x7F || code in 0x80..0x9F -> Unit

                else -> {
                    if (Character.isHighSurrogate(ch)) {
                        if (builder.length + 2 > MAX_VOICE_CHARS || index + 1 >= text.length) {
                            break
                        }
                        val low = text[index + 1]
                        if (Character.isLowSurrogate(low)) {
                            builder.append(ch)
                            builder.append(low)
                            lastSpace = false
                            index += 2
                            continue
                        }
                        index += 1
                        continue
                    }
                    if (!Character.isLowSurrogate(ch)) {
                        builder.append(ch)
                        lastSpace = false
                    }
                }
            }
            index += 1
        }
        val trimmed = builder.toString().trim()
        return trimmed.ifEmpty { null }
    }

    fun formatVoicePayload(text: String?): ByteArray? =
        sanitizeVoiceText(text)?.toByteArray(Charsets.UTF_8)

    fun selectVoicePayload(results: List<String>?): ByteArray? {
        if (results.isNullOrEmpty()) {
            return null
        }
        for (candidate in results) {
            val payload = formatVoicePayload(candidate)
            if (payload != null) {
                return payload
            }
        }
        return null
    }

    fun extractCurrentLine(buffer: TerminalBuffer, visibleRow: Int, visibleRows: Int): String {
        val count = minOf(visibleRows, buffer.rows)
        if (count <= 0) {
            return extractLogicalLine(buffer, buffer.cursorRow)
        }
        val startRow = visibleRowStart(buffer.rows, count, buffer.viewOffset)
        val clampedVisible = visibleRow.coerceIn(0, count - 1)
        val targetRow = (startRow + clampedVisible).coerceIn(0, buffer.rows - 1)
        val direct = extractLogicalLine(buffer, targetRow)
        if (direct.isNotEmpty()) {
            return direct
        }
        if (buffer.viewOffset == 0 && buffer.cursorRow != targetRow) {
            return extractLogicalLine(buffer, buffer.cursorRow)
        }
        return ""
    }

    fun extractVisibleScreen(buffer: TerminalBuffer, visibleRows: Int): String {
        val count = minOf(visibleRows, buffer.rows)
        if (count <= 0) {
            return ""
        }
        val startRow = visibleRowStart(buffer.rows, count, buffer.viewOffset)
        val endRow = (startRow + count - 1).coerceAtMost(buffer.rows - 1)
        val logicalLines = ArrayList<String>(count)
        val current = StringBuilder()
        for (row in startRow..endRow) {
            val line = buffer.lineAt(row)
            if (line.wrapped && row < endRow) {
                current.append(line.text())
            } else {
                current.append(line.trimmedText())
                logicalLines.add(current.toString().trimEnd(' '))
                current.setLength(0)
            }
        }
        while (logicalLines.isNotEmpty() && logicalLines.last().isEmpty()) {
            logicalLines.removeAt(logicalLines.lastIndex)
        }
        return logicalLines.joinToString("\n")
    }

    private fun extractLogicalLine(buffer: TerminalBuffer, row: Int): String {
        if (row < 0 || row >= buffer.rows) {
            return ""
        }
        var first = row
        while (first > 0 && buffer.lineAt(first - 1).wrapped) {
            first -= 1
        }
        var last = row
        while (last + 1 < buffer.rows && buffer.lineAt(last).wrapped) {
            last += 1
        }
        val builder = StringBuilder()
        for (index in first..last) {
            val line = buffer.lineAt(index)
            builder.append(if (index < last) line.text() else line.trimmedText())
        }
        return builder.toString().trimEnd(' ')
    }

    private fun normalizeLineEndings(text: String): String =
        text.replace("\r\n", "\r").replace('\n', '\r')

    private fun mapCtrlByte(ch: Char): Byte? = when (ch) {
        in 'a'..'z' -> (ch - 'a' + 1).toByte()
        in 'A'..'Z' -> (ch - 'A' + 1).toByte()
        ' ', '@' -> 0x00.toByte()
        '[' -> 0x1B.toByte()
        '\\' -> 0x1C.toByte()
        ']' -> 0x1D.toByte()
        '^' -> 0x1E.toByte()
        '_' -> 0x1F.toByte()
        '?' -> 0x7F.toByte()
        else -> null
    }
}
