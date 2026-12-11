// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0
package dev.nonbiri.pockd

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Test
import dev.nonbiri.pockd.terminal.TerminalColor
import dev.nonbiri.pockd.terminal.TerminalCursorStyle
import dev.nonbiri.pockd.terminal.TerminalFont
import dev.nonbiri.pockd.terminal.TerminalPalette
import dev.nonbiri.pockd.terminal.TerminalTheme

class TerminalAppearanceTest {

    @Test
    fun themesHaveFull16ColorPalettesAndDistinctBackgrounds() {
        assertEquals(
            listOf(
                TerminalTheme.OLED,
                TerminalTheme.ONE_DARK,
                TerminalTheme.GRUVBOX,
                TerminalTheme.CATPPUCCIN,
                TerminalTheme.NORD,
                TerminalTheme.SOLARIZED_LIGHT,
            ),
            TerminalTheme.entries,
        )
        val wires = HashSet<String>()
        val backgrounds = HashSet<Int>()
        val cursors = HashSet<Int>()
        val accents = HashSet<Int>()
        for (theme in TerminalTheme.entries) {
            assertEquals(16, theme.ansiColorCount)
            assertEquals(theme, TerminalTheme.fromWire(theme.wire))
            assertEquals(true, wires.add(theme.wire))
            assertEquals(true, backgrounds.add(theme.background))
            assertEquals(true, cursors.add(theme.cursor))
            assertEquals(true, accents.add(theme.accent))
            assertNotEquals(theme.background, theme.foreground)
            assertNotEquals(theme.background, theme.cursor)
            assertNotEquals(theme.foreground, theme.cursor)
            for (index in 0 until theme.ansiColorCount) {
                assertNotEquals(theme.cursor, theme.ansiColor(index))
            }
            assertEquals(theme.ansiColor(1), TerminalPalette.resolve(TerminalColor.palette(1), theme.foreground, theme))
            assertEquals(theme.foreground, TerminalPalette.resolve(TerminalColor.DEFAULT, theme.foreground, theme))
        }
        assertEquals(true, TerminalTheme.SOLARIZED_LIGHT.isLight)
        assertEquals(false, TerminalTheme.OLED.isLight)
        assertNotEquals(TerminalTheme.SOLARIZED_LIGHT.ansiColor(0), TerminalTheme.SOLARIZED_LIGHT.ansiColor(15))
        assertEquals(0xFFFFFFFF.toInt(), TerminalTheme.SOLARIZED_LIGHT.ansiColor(15))
        assertEquals(TerminalTheme.OLED, TerminalTheme.fromWire(null))
        assertEquals(TerminalTheme.OLED, TerminalTheme.fromWire("unknown"))
        assertEquals(TerminalPalette.DEFAULT_BACKGROUND, TerminalTheme.OLED.background)
        assertEquals(TerminalPalette.DEFAULT_FOREGROUND, TerminalTheme.OLED.foreground)
        assertEquals(TerminalPalette.CURSOR, TerminalTheme.OLED.cursor)
    }

    @Test
    fun trueColorAnd256ColorCubeResolveConsistentlyAcrossThemes() {
        val rgb = TerminalColor.trueColor(0x12, 0x34, 0x56)
        val expected = 0xFF123456.toInt()
        for (theme in TerminalTheme.entries) {
            assertEquals(expected, TerminalPalette.resolve(rgb, theme.foreground, theme))
            assertEquals(
                TerminalPalette.resolve(TerminalColor.palette(196), theme.foreground, TerminalTheme.OLED),
                TerminalPalette.resolve(TerminalColor.palette(196), theme.foreground, theme),
            )
            assertEquals(
                TerminalPalette.resolve(TerminalColor.palette(244), theme.foreground, TerminalTheme.OLED),
                TerminalPalette.resolve(TerminalColor.palette(244), theme.foreground, theme),
            )
        }
    }

    @Test
    fun cursorStyleAndFontWireRoundTripWithSafeFallback() {
        for (style in TerminalCursorStyle.entries) {
            assertEquals(style, TerminalCursorStyle.fromWire(style.wire))
        }
        assertEquals(TerminalCursorStyle.BLOCK, TerminalCursorStyle.fromWire(null))
        assertEquals(TerminalCursorStyle.BLOCK, TerminalCursorStyle.fromWire("bogus"))

        for (font in TerminalFont.entries) {
            assertEquals(font, TerminalFont.fromWire(font.wire))
        }
        assertEquals(TerminalFont.NERD, TerminalFont.fromWire(null))
        assertEquals(TerminalFont.NERD, TerminalFont.fromWire("bogus"))
    }
}
