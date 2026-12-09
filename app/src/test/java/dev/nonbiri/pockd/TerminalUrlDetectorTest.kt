// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0
package dev.nonbiri.pockd

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test
import dev.nonbiri.pockd.terminal.AnsiParser
import dev.nonbiri.pockd.terminal.TerminalBuffer
import dev.nonbiri.pockd.terminal.TerminalUrlDetector
import dev.nonbiri.pockd.terminal.visibleRowStart

class TerminalUrlDetectorTest {
    @Test
    fun detectsSingleLineAndTrimsTrailingPunctuation() {
        val buffer = TerminalBuffer(cols = 80, rows = 10)
        AnsiParser(buffer).feed("Open (https://example.org/auth?x=1&y=2).\r\n")
        val url = TerminalUrlDetector.findUrlAt(buffer, visibleRow = 0, col = 15, visibleRows = 10)
        assertEquals("https://example.org/auth?x=1&y=2", url)
        assertNull(TerminalUrlDetector.findUrlAt(buffer, visibleRow = 0, col = 2, visibleRows = 10))
        assertNull(TerminalUrlDetector.findUrlAt(buffer, visibleRow = 0, col = 39, visibleRows = 10))
        assertNull(TerminalUrlDetector.findUrlAt(buffer, visibleRow = 0, col = 50, visibleRows = 10))
    }

    @Test
    fun detectsTmuxHardWrappedMultiLineUrl() {
        val buffer = TerminalBuffer(cols = 30, rows = 10)
        val longUrl =
            "https://claude.ai/oauth/authorize?code=true&redirect_uri=http%3A%2F%2Flocalhost%3A40989%2Fcallback"
        val line1 = longUrl.substring(0, 30)
        val line2 = longUrl.substring(30, 60)
        val line3 = longUrl.substring(60)
        AnsiParser(buffer).feed("$line1\r\n$line2\r\n$line3\r\n")
        assertEquals(longUrl, TerminalUrlDetector.findUrlAt(buffer, visibleRow = 1, col = 10, visibleRows = 10))
        assertEquals(longUrl, TerminalUrlDetector.findUrlAt(buffer, visibleRow = 2, col = 5, visibleRows = 10))
    }

    @Test
    fun mapsVisibleRowWhenSoftKeyboardShrinksViewport() {
        val buffer = TerminalBuffer(cols = 60, rows = 10)
        val parser = AnsiParser(buffer)
        for (i in 0 until 7) {
            parser.feed("line $i\r\n")
        }
        parser.feed("visit https://nonbiri.dev/pockd\r\n")
        assertEquals(6, visibleRowStart(bufferRows = 10, visibleRows = 4, viewOffset = 0))
        val detected = TerminalUrlDetector.findUrlAt(buffer, visibleRow = 1, col = 10, visibleRows = 4)
        assertEquals("https://nonbiri.dev/pockd", detected)
    }

    @Test
    fun rejectsDisallowedSchemes() {
        val buffer = TerminalBuffer(cols = 80, rows = 5)
        AnsiParser(buffer).feed("file:///etc/passwd javascript:alert(1)\r\n")
        assertNull(TerminalUrlDetector.findUrlAt(buffer, visibleRow = 0, col = 5, visibleRows = 5))
        assertNull(TerminalUrlDetector.findUrlAt(buffer, visibleRow = 0, col = 24, visibleRows = 5))
    }
}
