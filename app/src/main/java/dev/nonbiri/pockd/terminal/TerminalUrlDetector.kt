// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0
package dev.nonbiri.pockd.terminal

import dev.nonbiri.pockd.protocol.UrlPolicy

object TerminalUrlDetector {
    private val URL_PATTERN = Regex("https?://[^\\s<>\"{}|\\\\^`]+")
    private const val TRAILING_PUNCTUATION = ".,;:!?'\"])}"
    private const val MAX_JOIN_LINES = 16

    fun findUrlAt(buffer: TerminalBuffer, visibleRow: Int, col: Int, visibleRows: Int): String? {
        val count = minOf(visibleRows, buffer.rows)
        if (visibleRow < 0 || visibleRow >= count || col < 0 || col >= buffer.cols) {
            return null
        }
        val startRow = visibleRowStart(buffer.rows, count, buffer.viewOffset)
        val targetRow = startRow + visibleRow
        if (targetRow < 0 || targetRow >= buffer.rows) {
            return null
        }

        var firstRow = targetRow
        while (firstRow > 0 && targetRow - firstRow < MAX_JOIN_LINES &&
            rowsContinue(buffer, firstRow - 1)
        ) {
            firstRow -= 1
        }

        var lastRow = targetRow
        while (lastRow + 1 < buffer.rows && lastRow - targetRow < MAX_JOIN_LINES &&
            rowsContinue(buffer, lastRow)
        ) {
            lastRow += 1
        }

        val joined = StringBuilder()
        var tapOffset = -1
        for (row in firstRow..lastRow) {
            val text = buffer.lineAt(row).trimmedText()
            if (row == targetRow) {
                if (col >= text.length) {
                    return null
                }
                tapOffset = joined.length + col
            }
            joined.append(text)
        }
        if (tapOffset < 0) {
            return null
        }
        val full = joined.toString()
        for (match in URL_PATTERN.findAll(full)) {
            if (tapOffset < match.range.first || tapOffset > match.range.last) {
                continue
            }
            var end = match.range.last + 1
            while (end > match.range.first && TRAILING_PUNCTUATION.indexOf(full[end - 1]) >= 0) {
                end -= 1
            }
            if (tapOffset >= end) {
                continue
            }
            val candidate = full.substring(match.range.first, end)
            if (UrlPolicy.isAllowed(candidate)) {
                return candidate
            }
        }
        return null
    }

    private fun rowsContinue(buffer: TerminalBuffer, row: Int): Boolean {
        val current = buffer.lineAt(row)
        if (current.wrapped) {
            return true
        }
        if (buffer.cols < 20) {
            return false
        }
        val nextRow = row + 1
        if (nextRow >= buffer.rows) {
            return false
        }
        val currentLen = current.trimmedText().length
        if (currentLen < buffer.cols - 1) {
            return false
        }
        val nextText = buffer.lineAt(nextRow).trimmedText()
        return nextText.isNotEmpty() && !nextText[0].isWhitespace()
    }
}
