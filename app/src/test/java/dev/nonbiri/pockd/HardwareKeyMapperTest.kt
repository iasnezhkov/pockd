// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0
package dev.nonbiri.pockd

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test
import dev.nonbiri.pockd.terminal.AndroidKeyCodes
import dev.nonbiri.pockd.terminal.HardwareKeyMapper
import dev.nonbiri.pockd.terminal.KeyStroke
import dev.nonbiri.pockd.terminal.TabShortcut

class HardwareKeyMapperTest {
    private fun map(
        keyCode: Int,
        unicodeChar: Int = 0,
        ctrl: Boolean = false,
        alt: Boolean = false,
        shift: Boolean = false,
        appCursor: Boolean = false,
    ): ByteArray? = HardwareKeyMapper.map(
        KeyStroke(keyCode, unicodeChar, ctrl, alt, shift),
        appCursor,
    )

    private fun text(payload: ByteArray?): String = String(payload ?: ByteArray(0), Charsets.UTF_8)

    @Test
    fun mapsControlLettersToTheirControlCodes() {
        assertArrayEquals(byteArrayOf(0x03), map(AndroidKeyCodes.LETTER_A + 2, 'c'.code, ctrl = true))
        assertArrayEquals(byteArrayOf(0x02), map(AndroidKeyCodes.LETTER_A + 1, 'b'.code, ctrl = true))
        assertArrayEquals(byteArrayOf(0x01), map(AndroidKeyCodes.LETTER_A, 'a'.code, ctrl = true))
        assertArrayEquals(byteArrayOf(0x1A), map(AndroidKeyCodes.LETTER_Z, 'z'.code, ctrl = true))
        assertArrayEquals(byteArrayOf(0x04), map(AndroidKeyCodes.LETTER_A + 3, 'D'.code, ctrl = true))
    }

    @Test
    fun mapsControlLettersWhenTheDriverReportsNoUnicode() {
        assertArrayEquals(byteArrayOf(0x03), map(AndroidKeyCodes.LETTER_A + 2, ctrl = true))
        assertArrayEquals(byteArrayOf(0x12), map(AndroidKeyCodes.LETTER_A + 17, ctrl = true))
    }

    @Test
    fun mapsControlPunctuationAndSpace() {
        assertArrayEquals(byteArrayOf(0x1B), map(AndroidKeyCodes.LEFT_BRACKET, '['.code, ctrl = true))
        assertArrayEquals(byteArrayOf(0x1C), map(AndroidKeyCodes.BACKSLASH, '\\'.code, ctrl = true))
        assertArrayEquals(byteArrayOf(0x1D), map(AndroidKeyCodes.RIGHT_BRACKET, ']'.code, ctrl = true))
        assertArrayEquals(byteArrayOf(0x1E), map(AndroidKeyCodes.DIGIT_6, '^'.code, ctrl = true, shift = true))
        assertArrayEquals(byteArrayOf(0x1F), map(AndroidKeyCodes.MINUS, '_'.code, ctrl = true, shift = true))
        assertArrayEquals(byteArrayOf(0x00), map(AndroidKeyCodes.SPACE, ' '.code, ctrl = true))
        assertArrayEquals(byteArrayOf(0x00), map(AndroidKeyCodes.DIGIT_2, ctrl = true))
    }

    @Test
    fun altPrefixesEscapeForCharacterKeys() {
        assertArrayEquals(byteArrayOf(0x1B, 'f'.code.toByte()), map(AndroidKeyCodes.LETTER_A + 5, 'f'.code, alt = true))
        assertArrayEquals(byteArrayOf(0x1B, 0x02), map(AndroidKeyCodes.LETTER_A + 1, 'b'.code, ctrl = true, alt = true))
        assertArrayEquals(byteArrayOf(0x1B, 0x0D), map(AndroidKeyCodes.ENTER, alt = true))
        assertArrayEquals(byteArrayOf(0x1B, 0x7F), map(AndroidKeyCodes.BACKSPACE, alt = true))
    }

    @Test
    fun mapsEscapeTabAndShiftTab() {
        assertArrayEquals(byteArrayOf(0x1B), map(AndroidKeyCodes.ESCAPE))
        assertArrayEquals(byteArrayOf(0x09), map(AndroidKeyCodes.TAB))
        assertEquals("\u001b[Z", text(map(AndroidKeyCodes.TAB, shift = true)))
    }

    @Test
    fun mapsEnterBackspaceAndDelete() {
        assertArrayEquals(byteArrayOf(0x0D), map(AndroidKeyCodes.ENTER))
        assertArrayEquals(byteArrayOf(0x0D), map(AndroidKeyCodes.NUMPAD_ENTER))
        assertArrayEquals(byteArrayOf(0x7F), map(AndroidKeyCodes.BACKSPACE))
        assertEquals("\u001b[3~", text(map(AndroidKeyCodes.FORWARD_DEL)))
        assertEquals("\u001b[2~", text(map(AndroidKeyCodes.INSERT)))
    }

    @Test
    fun mapsArrowsInNormalAndApplicationCursorMode() {
        assertEquals("\u001b[A", text(map(AndroidKeyCodes.DPAD_UP)))
        assertEquals("\u001b[B", text(map(AndroidKeyCodes.DPAD_DOWN)))
        assertEquals("\u001b[C", text(map(AndroidKeyCodes.DPAD_RIGHT)))
        assertEquals("\u001b[D", text(map(AndroidKeyCodes.DPAD_LEFT)))
        assertEquals("\u001bOA", text(map(AndroidKeyCodes.DPAD_UP, appCursor = true)))
        assertEquals("\u001bOB", text(map(AndroidKeyCodes.DPAD_DOWN, appCursor = true)))
        assertEquals("\u001bOC", text(map(AndroidKeyCodes.DPAD_RIGHT, appCursor = true)))
        assertEquals("\u001bOD", text(map(AndroidKeyCodes.DPAD_LEFT, appCursor = true)))
    }

    @Test
    fun arrowsCarryModifierParametersRegardlessOfCursorMode() {
        assertEquals("\u001b[1;5A", text(map(AndroidKeyCodes.DPAD_UP, ctrl = true)))
        assertEquals("\u001b[1;5A", text(map(AndroidKeyCodes.DPAD_UP, ctrl = true, appCursor = true)))
        assertEquals("\u001b[1;3C", text(map(AndroidKeyCodes.DPAD_RIGHT, alt = true)))
        assertEquals("\u001b[1;2D", text(map(AndroidKeyCodes.DPAD_LEFT, shift = true)))
        assertEquals("\u001b[1;6B", text(map(AndroidKeyCodes.DPAD_DOWN, ctrl = true, shift = true)))
    }

    @Test
    fun mapsHomeEndPageUpAndPageDown() {
        assertEquals("\u001b[H", text(map(AndroidKeyCodes.MOVE_HOME)))
        assertEquals("\u001b[F", text(map(AndroidKeyCodes.MOVE_END)))
        assertEquals("\u001bOH", text(map(AndroidKeyCodes.MOVE_HOME, appCursor = true)))
        assertEquals("\u001bOF", text(map(AndroidKeyCodes.MOVE_END, appCursor = true)))
        assertEquals("\u001b[5~", text(map(AndroidKeyCodes.PAGE_UP)))
        assertEquals("\u001b[6~", text(map(AndroidKeyCodes.PAGE_DOWN)))
        assertEquals("\u001b[5;5~", text(map(AndroidKeyCodes.PAGE_UP, ctrl = true)))
    }

    @Test
    fun mapsEveryFunctionKey() {
        val expected = listOf(
            "\u001bOP",
            "\u001bOQ",
            "\u001bOR",
            "\u001bOS",
            "\u001b[15~",
            "\u001b[17~",
            "\u001b[18~",
            "\u001b[19~",
            "\u001b[20~",
            "\u001b[21~",
            "\u001b[23~",
            "\u001b[24~",
        )
        for (index in expected.indices) {
            assertEquals(expected[index], text(map(AndroidKeyCodes.F1 + index)))
        }
        assertEquals("\u001b[1;5P", text(map(AndroidKeyCodes.F1, ctrl = true)))
        assertEquals("\u001b[24;5~", text(map(AndroidKeyCodes.F12, ctrl = true)))
    }

    @Test
    fun mapsPrintableCharactersIncludingUtf8() {
        assertEquals("q", text(map(AndroidKeyCodes.LETTER_A + 16, 'q'.code)))
        assertEquals("Q", text(map(AndroidKeyCodes.LETTER_A + 16, 'Q'.code, shift = true)))
        assertEquals("7", text(map(AndroidKeyCodes.DIGIT_0 + 7)))
        assertEquals("|", text(map(AndroidKeyCodes.BACKSLASH, shift = true)))
        assertEquals("~", text(map(AndroidKeyCodes.GRAVE, shift = true)))
        assertEquals("/", text(map(AndroidKeyCodes.SLASH)))
        assertEquals("ж", text(map(AndroidKeyCodes.SEMICOLON, 'ж'.code)))
        assertArrayEquals("ж".toByteArray(Charsets.UTF_8), map(AndroidKeyCodes.SEMICOLON, 'ж'.code))
    }

    @Test
    fun ignoresPureModifierAndUnmappedKeys() {
        assertNull(map(AndroidKeyCodes.SHIFT_LEFT))
        assertNull(map(AndroidKeyCodes.CTRL_LEFT))
        assertNull(map(AndroidKeyCodes.ALT_RIGHT))
        assertNull(map(AndroidKeyCodes.META_LEFT))
        assertNull(map(AndroidKeyCodes.CAPS_LOCK))
        assertNull(map(AndroidKeyCodes.UNKNOWN))
        assertNull(map(KEYCODE_BACK))
        assertNull(map(KEYCODE_VOLUME_UP))
    }

    @Test
    fun controlBackspaceSendsBackspaceRatherThanDelete() {
        assertArrayEquals(byteArrayOf(0x08), map(AndroidKeyCodes.BACKSPACE, ctrl = true))
        assertArrayEquals(byteArrayOf(0x1B, 0x08), map(AndroidKeyCodes.BACKSPACE, ctrl = true, alt = true))
        assertArrayEquals(byteArrayOf(0x7F), map(AndroidKeyCodes.BACKSPACE))
        assertArrayEquals(byteArrayOf(0x1B, 0x7F), map(AndroidKeyCodes.BACKSPACE, alt = true))
    }

    @Test
    fun deadKeyPrefixesAreIgnoredInsteadOfEmittingGarbage() {
        val accent = AndroidKeyCodes.COMBINING_ACCENT or '`'.code
        assertNull(map(AndroidKeyCodes.GRAVE + 100, unicodeChar = accent))
        assertEquals("`", text(map(AndroidKeyCodes.GRAVE, unicodeChar = '`'.code)))
        assertArrayEquals(
            byteArrayOf(0x01),
            map(AndroidKeyCodes.LETTER_A, unicodeChar = AndroidKeyCodes.COMBINING_ACCENT or 'a'.code, ctrl = true),
        )
    }

    @Test
    fun capsLockAndSymLayersReachTheTerminalThroughTheReportedUnicode() {
        assertEquals("Q", text(map(AndroidKeyCodes.LETTER_A + 16, 'Q'.code)))
        assertEquals("1", text(map(AndroidKeyCodes.LETTER_A + 16, '1'.code)))
        assertEquals("#", text(map(AndroidKeyCodes.LETTER_A + 2, '#'.code)))
        assertEquals("€", text(map(AndroidKeyCodes.LETTER_A + 4, '€'.code)))
    }

    @Test
    fun literalQuickKeysHonourStickyAlt() {
        assertArrayEquals(byteArrayOf(0x7C), HardwareKeyMapper.literal(0x7C, false))
        assertArrayEquals(byteArrayOf(0x1B, 0x7E), HardwareKeyMapper.literal(0x7E, true))
    }

    @Test
    fun quickStripArrowsFollowCursorModeAndStickyModifiers() {
        assertEquals("\u001b[A", text(map(AndroidKeyCodes.DPAD_UP)))
        assertEquals("\u001bOA", text(map(AndroidKeyCodes.DPAD_UP, appCursor = true)))
        assertEquals("\u001b[1;5A", text(map(AndroidKeyCodes.DPAD_UP, ctrl = true, appCursor = true)))
        assertEquals("\u001b[1;3D", text(map(AndroidKeyCodes.DPAD_LEFT, alt = true)))
        assertArrayEquals(byteArrayOf(0x1B), map(AndroidKeyCodes.ESCAPE, ctrl = true, alt = true))
        assertArrayEquals(byteArrayOf(0x09), map(AndroidKeyCodes.TAB, ctrl = true))
    }

    @Test
    fun modifierParameterFollowsTheXtermTable() {
        assertEquals(1, HardwareKeyMapper.modifierParameter(KeyStroke(AndroidKeyCodes.DPAD_UP)))
        assertEquals(2, HardwareKeyMapper.modifierParameter(KeyStroke(AndroidKeyCodes.DPAD_UP, shift = true)))
        assertEquals(3, HardwareKeyMapper.modifierParameter(KeyStroke(AndroidKeyCodes.DPAD_UP, alt = true)))
        assertEquals(5, HardwareKeyMapper.modifierParameter(KeyStroke(AndroidKeyCodes.DPAD_UP, ctrl = true)))
        assertEquals(
            8,
            HardwareKeyMapper.modifierParameter(
                KeyStroke(AndroidKeyCodes.DPAD_UP, ctrl = true, alt = true, shift = true),
            ),
        )
    }

    @Test
    fun hardwareTabShortcutsMapCleanlyAndDoNotHijackPlainKeys() {
        assertEquals(
            TabShortcut.SelectIndex(0),
            HardwareKeyMapper.mapTabShortcut(KeyStroke(AndroidKeyCodes.DIGIT_1, alt = true)),
        )
        assertEquals(
            TabShortcut.SelectIndex(8),
            HardwareKeyMapper.mapTabShortcut(KeyStroke(AndroidKeyCodes.DIGIT_9, alt = true)),
        )
        assertEquals(
            TabShortcut.NewTab,
            HardwareKeyMapper.mapTabShortcut(KeyStroke(AndroidKeyCodes.LETTER_N, alt = true)),
        )
        assertEquals(
            TabShortcut.PreviousTab,
            HardwareKeyMapper.mapTabShortcut(KeyStroke(AndroidKeyCodes.LEFT_BRACKET, alt = true)),
        )
        assertEquals(
            TabShortcut.NextTab,
            HardwareKeyMapper.mapTabShortcut(KeyStroke(AndroidKeyCodes.RIGHT_BRACKET, alt = true)),
        )
        assertEquals(
            TabShortcut.NextTab,
            HardwareKeyMapper.mapTabShortcut(KeyStroke(AndroidKeyCodes.TAB, ctrl = true)),
        )
        assertEquals(
            TabShortcut.PreviousTab,
            HardwareKeyMapper.mapTabShortcut(KeyStroke(AndroidKeyCodes.TAB, ctrl = true, shift = true)),
        )
        assertNull(HardwareKeyMapper.mapTabShortcut(KeyStroke(AndroidKeyCodes.DIGIT_1)))
        assertNull(HardwareKeyMapper.mapTabShortcut(KeyStroke(AndroidKeyCodes.LETTER_N, ctrl = true)))
        assertNull(HardwareKeyMapper.mapTabShortcut(KeyStroke(AndroidKeyCodes.DIGIT_1, ctrl = true, alt = true)))
    }

    private companion object {
        const val KEYCODE_BACK = 4
        const val KEYCODE_VOLUME_UP = 24
    }
}
