// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0
package dev.nonbiri.pockd

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import dev.nonbiri.pockd.service.PtySessionController
import dev.nonbiri.pockd.service.TapAction
import dev.nonbiri.pockd.terminal.AnsiParser
import dev.nonbiri.pockd.terminal.TerminalBuffer

class PtySessionScrollTest {
    @Test
    fun encodesSgrMouseWheelEventsInMouseReportingMode() {
        val up = PtySessionController.encodeScrollInput(
            lines = 2,
            col = 12,
            row = 5,
            cols = 40,
            rows = 20,
            mouseReporting = true,
            sgrMouseMode = true,
            alternateScreen = true,
            applicationCursorKeys = false,
        )
        assertEquals("\u001b[<64;12;5M\u001b[<64;12;5M", String(up!!, Charsets.UTF_8))

        val down = PtySessionController.encodeScrollInput(
            lines = -1,
            col = 99,
            row = 99,
            cols = 40,
            rows = 20,
            mouseReporting = true,
            sgrMouseMode = true,
            alternateScreen = true,
            applicationCursorKeys = false,
        )
        assertEquals("\u001b[<65;40;20M", String(down!!, Charsets.UTF_8))
    }

    @Test
    fun encodesX10MouseWheelFallbackAndClampsBurst() {
        val up = PtySessionController.encodeScrollInput(
            lines = 20,
            col = 3,
            row = 4,
            cols = 40,
            rows = 20,
            mouseReporting = true,
            sgrMouseMode = false,
            alternateScreen = true,
            applicationCursorKeys = false,
        )!!
        val expected = byteArrayOf(0x1B, '['.code.toByte(), 'M'.code.toByte(), 96, 35, 36)
        assertEquals(6 * PtySessionController.MAX_SCROLL_EVENTS_PER_GESTURE, up.size)
        assertArrayEquals(expected, up.copyOfRange(0, 6))
    }

    @Test
    fun encodesCursorKeysOnAlternateScreenWithoutMouseMode() {
        val up = PtySessionController.encodeScrollInput(
            lines = 2,
            col = 1,
            row = 1,
            cols = 40,
            rows = 20,
            mouseReporting = false,
            sgrMouseMode = false,
            alternateScreen = true,
            applicationCursorKeys = true,
        )
        assertEquals("\u001bOA\u001bOA", String(up!!, Charsets.UTF_8))

        val down = PtySessionController.encodeScrollInput(
            lines = -1,
            col = 1,
            row = 1,
            cols = 40,
            rows = 20,
            mouseReporting = false,
            sgrMouseMode = false,
            alternateScreen = true,
            applicationCursorKeys = false,
        )
        assertEquals("\u001b[B", String(down!!, Charsets.UTF_8))
    }

    @Test
    fun returnsNullForPrimaryScreenLocalScrollback() {
        assertNull(
            PtySessionController.encodeScrollInput(
                lines = 3,
                col = 1,
                row = 1,
                cols = 40,
                rows = 20,
                mouseReporting = false,
                sgrMouseMode = false,
                alternateScreen = false,
                applicationCursorKeys = false,
            ),
        )
    }

    @Test
    fun encodesSgrAndX10MouseClicksAndIgnoresWhenMouseReportingOff() {
        val sgr = PtySessionController.encodeTapInput(
            col = 14,
            row = 7,
            cols = 40,
            rows = 20,
            mouseReporting = true,
            sgrMouseMode = true,
        )
        assertEquals("\u001b[<0;14;7M\u001b[<0;14;7m", String(sgr!!, Charsets.UTF_8))

        val clamped = PtySessionController.encodeTapInput(
            col = 120,
            row = 90,
            cols = 40,
            rows = 20,
            mouseReporting = true,
            sgrMouseMode = true,
        )
        assertEquals("\u001b[<0;40;20M\u001b[<0;40;20m", String(clamped!!, Charsets.UTF_8))

        val x10 = PtySessionController.encodeTapInput(
            col = 3,
            row = 5,
            cols = 40,
            rows = 20,
            mouseReporting = true,
            sgrMouseMode = false,
        )
        assertArrayEquals(
            byteArrayOf(
                0x1B, '['.code.toByte(), 'M'.code.toByte(), 32, 35, 37,
                0x1B, '['.code.toByte(), 'M'.code.toByte(), 35, 35, 37,
            ),
            x10,
        )

        assertNull(
            PtySessionController.encodeTapInput(
                col = 5,
                row = 5,
                cols = 40,
                rows = 20,
                mouseReporting = false,
                sgrMouseMode = true,
            ),
        )
    }

    @Test
    fun singleTapPrefersUrlHitTestingBeforeSgrMouseClick() {
        val buffer = TerminalBuffer(cols = 40, rows = 6)
        val parser = AnsiParser(buffer)
        parser.feed("\u001b[?1000h\u001b[?1006h")
        parser.feed("open https://nonbiri.dev/pockd now\r\nplain status row")
        assertTrue(parser.mouseReporting)
        assertTrue(parser.sgrMouseMode)

        val onUrl = PtySessionController.resolveSingleTap(
            buffer = buffer,
            visibleRow = 0,
            col = 12,
            visibleRows = 6,
            mouseReporting = parser.mouseReporting,
            sgrMouseMode = parser.sgrMouseMode,
        )
        assertEquals(TapAction.OpenUrl("https://nonbiri.dev/pockd"), onUrl)

        val onPlainCell = PtySessionController.resolveSingleTap(
            buffer = buffer,
            visibleRow = 1,
            col = 4,
            visibleRows = 6,
            mouseReporting = parser.mouseReporting,
            sgrMouseMode = parser.sgrMouseMode,
        )
        assertTrue(onPlainCell is TapAction.MouseClick)
        assertEquals(
            "\u001b[<0;5;2M\u001b[<0;5;2m",
            String((onPlainCell as TapAction.MouseClick).payload, Charsets.UTF_8),
        )

        val withoutMouse = PtySessionController.resolveSingleTap(
            buffer = buffer,
            visibleRow = 1,
            col = 4,
            visibleRows = 6,
            mouseReporting = false,
            sgrMouseMode = false,
        )
        assertEquals(TapAction.FocusOnly, withoutMouse)
    }

    @Test
    fun singleTapSuppressesMouseClickWhileViewingScrollback() {
        val buffer = TerminalBuffer(cols = 20, rows = 3, scrollbackLimit = 20)
        val parser = AnsiParser(buffer)
        parser.feed("line1\r\nline2\r\nline3\r\nline4\r\n")
        buffer.setViewOffset(1)

        val action = PtySessionController.resolveSingleTap(
            buffer = buffer,
            visibleRow = 1,
            col = 2,
            visibleRows = 3,
            mouseReporting = true,
            sgrMouseMode = true,
        )
        assertEquals(TapAction.FocusOnly, action)
    }
}
