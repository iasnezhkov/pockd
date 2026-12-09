// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0
package dev.nonbiri.pockd

import java.util.Base64
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import dev.nonbiri.pockd.terminal.AnsiParser
import dev.nonbiri.pockd.terminal.CellAttr
import dev.nonbiri.pockd.terminal.TerminalBuffer
import dev.nonbiri.pockd.terminal.TerminalColor

class AnsiParserTest {
    private fun fixture(cols: Int = 20, rows: Int = 6, scrollback: Int = 2000): Pair<TerminalBuffer, AnsiParser> {
        val buffer = TerminalBuffer(cols, rows, scrollback)
        return buffer to AnsiParser(buffer)
    }

    private fun row(buffer: TerminalBuffer, index: Int): String = buffer.activeLine(index).trimmedText()

    @Test
    fun writesPlainTextAndHandlesCarriageReturnAndLineFeed() {
        val (buffer, parser) = fixture()
        parser.feed("hello\r\nworld")
        assertEquals("hello", row(buffer, 0))
        assertEquals("world", row(buffer, 1))
        assertEquals(1, buffer.cursorRow)
        assertEquals(5, buffer.cursorCol)
    }

    @Test
    fun wrapsAtTheRightMarginAndMarksTheLine() {
        val (buffer, parser) = fixture(cols = 5, rows = 3)
        parser.feed("abcdefgh")
        assertEquals("abcde", row(buffer, 0))
        assertEquals("fgh", row(buffer, 1))
        assertTrue(buffer.activeLine(0).wrapped)
    }

    @Test
    fun decodesIncrementalUtf8AcrossChunkBoundaries() {
        val (buffer, parser) = fixture()
        val bytes = "ПРИВЕТ✓🚀".toByteArray(Charsets.UTF_8)
        for (index in bytes.indices) {
            parser.feed(bytes, index, 1)
        }
        assertTrue(row(buffer, 0).startsWith("ПРИВЕТ✓"))
        assertTrue(row(buffer, 0).contains("🚀"))
    }

    @Test
    fun replacesInvalidUtf8WithTheReplacementCharacter() {
        val (buffer, parser) = fixture()
        parser.feed(byteArrayOf(0xC3.toByte(), 0x28, 0x41))
        assertTrue(row(buffer, 0).contains('�'))
        assertTrue(row(buffer, 0).endsWith("A"))
    }

    @Test
    fun appliesAnsiSixteenColorAttributes() {
        val (buffer, parser) = fixture()
        parser.feed("\u001b[1;4;31;44mX\u001b[0mY")
        val line = buffer.activeLine(0)
        assertEquals(TerminalColor.palette(1), line.foreground[0])
        assertEquals(TerminalColor.palette(4), line.background[0])
        assertEquals(CellAttr.BOLD or CellAttr.UNDERLINE, line.attributes[0])
        assertEquals(TerminalColor.DEFAULT, line.foreground[1])
        assertEquals(CellAttr.NONE, line.attributes[1])
    }

    @Test
    fun appliesBrightAnsiColors() {
        val (buffer, parser) = fixture()
        parser.feed("\u001b[92;101mG")
        val line = buffer.activeLine(0)
        assertEquals(TerminalColor.palette(10), line.foreground[0])
        assertEquals(TerminalColor.palette(9), line.background[0])
    }

    @Test
    fun appliesTwoHundredFiftySixColorPalette() {
        val (buffer, parser) = fixture()
        parser.feed("\u001b[38;5;208;48;5;236mP")
        val line = buffer.activeLine(0)
        assertEquals(TerminalColor.palette(208), line.foreground[0])
        assertEquals(TerminalColor.palette(236), line.background[0])
    }

    @Test
    fun appliesTrueColorForegroundAndBackground() {
        val (buffer, parser) = fixture()
        parser.feed("\u001b[38;2;18;52;86;48;2;240;16;32mT")
        val line = buffer.activeLine(0)
        assertEquals(TerminalColor.trueColor(18, 52, 86), line.foreground[0])
        assertEquals(TerminalColor.trueColor(240, 16, 32), line.background[0])
        assertTrue(TerminalColor.isTrueColor(line.foreground[0]))
        assertEquals(18, TerminalColor.red(line.foreground[0]))
        assertEquals(52, TerminalColor.green(line.foreground[0]))
        assertEquals(86, TerminalColor.blue(line.foreground[0]))
    }

    @Test
    fun appliesItalicDimInverseAndStrike() {
        val (buffer, parser) = fixture()
        parser.feed("\u001b[2;3;7;9mZ")
        val attrs = buffer.activeLine(0).attributes[0]
        assertTrue(attrs and CellAttr.DIM != 0)
        assertTrue(attrs and CellAttr.ITALIC != 0)
        assertTrue(attrs and CellAttr.INVERSE != 0)
        assertTrue(attrs and CellAttr.STRIKE != 0)
        parser.feed("\u001b[23;27m!")
        val second = buffer.activeLine(0).attributes[1]
        assertTrue(second and CellAttr.ITALIC == 0)
        assertTrue(second and CellAttr.INVERSE == 0)
        assertTrue(second and CellAttr.DIM != 0)
    }

    @Test
    fun movesCursorWithCupCuuCufAndChaAndVpa() {
        val (buffer, parser) = fixture(cols = 20, rows = 6)
        parser.feed("\u001b[3;7H")
        assertEquals(2, buffer.cursorRow)
        assertEquals(6, buffer.cursorCol)
        parser.feed("\u001b[2A\u001b[3C")
        assertEquals(0, buffer.cursorRow)
        assertEquals(9, buffer.cursorCol)
        parser.feed("\u001b[5G")
        assertEquals(4, buffer.cursorCol)
        parser.feed("\u001b[4d")
        assertEquals(3, buffer.cursorRow)
        parser.feed("\u001b[2B\u001b[2D")
        assertEquals(5, buffer.cursorRow)
        assertEquals(2, buffer.cursorCol)
        parser.feed("\u001b[H")
        assertEquals(0, buffer.cursorRow)
        assertEquals(0, buffer.cursorCol)
    }

    @Test
    fun savesAndRestoresTheCursorWithEscSevenAndEscEight() {
        val (buffer, parser) = fixture()
        parser.feed("\u001b[2;5H\u001b7\u001b[6;10H\u001b8")
        assertEquals(1, buffer.cursorRow)
        assertEquals(4, buffer.cursorCol)
        parser.feed("\u001b[3;3H\u001b[s\u001b[1;1H\u001b[u")
        assertEquals(2, buffer.cursorRow)
        assertEquals(2, buffer.cursorCol)
    }

    @Test
    fun erasesInLineAndInDisplay() {
        val (buffer, parser) = fixture(cols = 10, rows = 4)
        parser.feed("abcdefghij\u001b[1;4H\u001b[K")
        assertEquals("abc", row(buffer, 0))
        parser.feed("\u001b[1;1Hxyzw\u001b[1;3H\u001b[1K")
        assertEquals("   w", row(buffer, 0))
        parser.feed("\u001b[2;1Hline2\u001b[3;1Hline3\u001b[2;3H\u001b[J")
        assertEquals("li", row(buffer, 1))
        assertEquals("", row(buffer, 2))
        parser.feed("\u001b[2J")
        assertEquals("", row(buffer, 0))
    }

    @Test
    fun insertsAndDeletesLinesAndCharacters() {
        val (buffer, parser) = fixture(cols = 10, rows = 4)
        parser.feed("one\r\ntwo\r\nthree")
        parser.feed("\u001b[2;1H\u001b[L")
        assertEquals("one", row(buffer, 0))
        assertEquals("", row(buffer, 1))
        assertEquals("two", row(buffer, 2))
        parser.feed("\u001b[2;1H\u001b[M")
        assertEquals("two", row(buffer, 1))
        parser.feed("\u001b[1;1H\u001b[2@")
        assertEquals("  one", row(buffer, 0))
        parser.feed("\u001b[1;1H\u001b[2P")
        assertEquals("one", row(buffer, 0))
        parser.feed("\u001b[1;2H\u001b[1X")
        assertEquals("o e", row(buffer, 0))
    }

    @Test
    fun honoursDecstbmScrollRegion() {
        val (buffer, parser) = fixture(cols = 10, rows = 5)
        parser.feed("r1\r\nr2\r\nr3\r\nr4\r\nr5")
        parser.feed("\u001b[2;4r")
        assertEquals(1, buffer.scrollTop)
        assertEquals(3, buffer.scrollBottom)
        assertEquals(1, buffer.cursorRow)
        parser.feed("\u001b[4;1H\u001bD")
        assertEquals("r1", row(buffer, 0))
        assertEquals("r3", row(buffer, 1))
        assertEquals("r4", row(buffer, 2))
        assertEquals("", row(buffer, 3))
        assertEquals("r5", row(buffer, 4))
        parser.feed("\u001b[r")
        assertEquals(0, buffer.scrollTop)
        assertEquals(4, buffer.scrollBottom)
    }

    @Test
    fun scrollsIntoScrollbackAndKeepsTheLimit() {
        val (buffer, parser) = fixture(cols = 8, rows = 3, scrollback = 4)
        for (index in 1..10) {
            parser.feed("L$index\r\n")
        }
        assertEquals(4, buffer.scrollbackSize)
        assertEquals("L10", row(buffer, 1))
        assertTrue(buffer.scrollbackText().contains("L7"))
        assertFalse(buffer.scrollbackText().contains("L4"))
        buffer.setViewOffset(2)
        assertEquals("L7", buffer.lineAt(0).trimmedText())
        buffer.setViewOffset(0)
        assertEquals("L9", buffer.lineAt(0).trimmedText())
    }

    @Test
    fun switchesToTheAlternateScreenAndBack() {
        val (buffer, parser) = fixture(cols = 10, rows = 3)
        parser.feed("primary\r\nsecond")
        parser.feed("\u001b[?1049h")
        assertTrue(buffer.alternateScreen)
        assertEquals("", row(buffer, 0))
        parser.feed("tmux pane")
        assertEquals("tmux pane", row(buffer, 0))
        assertEquals(0, buffer.maxViewOffset)
        parser.feed("\u001b[?1049l")
        assertFalse(buffer.alternateScreen)
        assertEquals("primary", row(buffer, 0))
        assertEquals("second", row(buffer, 1))
    }

    @Test
    fun tracksCursorVisibilityAndApplicationCursorKeys() {
        val (buffer, parser) = fixture()
        assertTrue(buffer.cursorVisible)
        assertFalse(buffer.applicationCursorKeys)
        parser.feed("\u001b[?25l\u001b[?1h\u001b[?2004h")
        assertFalse(buffer.cursorVisible)
        assertTrue(buffer.applicationCursorKeys)
        assertTrue(buffer.bracketedPaste)
        parser.feed("\u001b[?25h\u001b[?1l\u001b[?2004l")
        assertTrue(buffer.cursorVisible)
        assertFalse(buffer.applicationCursorKeys)
        assertFalse(buffer.bracketedPaste)
    }

    @Test
    fun readsOscZeroAndTwoWindowTitles() {
        val (buffer, parser) = fixture()
        parser.feed("\u001b]0;first title\u0007")
        assertEquals("first title", buffer.title)
        parser.feed("\u001b]2;second title\u001b\\")
        assertEquals("second title", buffer.title)
        parser.feed("\u001b]1;icon only\u0007")
        assertEquals("second title", buffer.title)
    }

    @Test
    fun ignoresDeviceControlStringsAndUnknownSequences() {
        val (buffer, parser) = fixture()
        parser.feed("\u001bPtmux;payload\u001b\\ok")
        assertEquals("ok", row(buffer, 0))
        parser.feed("\r\u001b[2K\u001b[99;99;99zZ")
        assertEquals("Z", row(buffer, 0))
    }

    @Test
    fun answersDeviceStatusReportsThroughTheResponder() {
        val buffer = TerminalBuffer(20, 6)
        val replies = mutableListOf<String>()
        val parser = AnsiParser(buffer) { payload -> replies.add(String(payload, Charsets.UTF_8)) }
        parser.feed("\u001b[3;5H\u001b[6n\u001b[5n\u001b[c\u001b[>c\u001b[=c\u001b[?6n\u001b[?2026\$p\u001b[0\$c")
        assertEquals(
            listOf("\u001b[3;5R", "\u001b[0n", "\u001b[?1;2c", "\u001b[>0;10;0c"),
            replies,
        )
    }

    @Test
    fun ignoresPrivateAndIntermediateCsiExtensionsThatCorruptState() {
        val buffer = TerminalBuffer(20, 6)
        val replies = mutableListOf<String>()
        val parser = AnsiParser(buffer) { payload -> replies.add(String(payload, Charsets.UTF_8)) }
        parser.feed("ab\u001b[s")
        parser.feed("cd")
        parser.feed("\u001b[>4;2m\u001b[?u\u001b[>1u\u001b[<u\u001b[?2026\$pX")
        assertEquals("abcdX", row(buffer, 0))
        assertEquals(0, buffer.cursorRow)
        assertEquals(5, buffer.cursorCol)
        assertEquals(CellAttr.NONE, buffer.lineAt(0).attributes[4])
        assertTrue(replies.isEmpty())
    }

    @Test
    fun tracksMouseModesIndependentlyWithBitmaskAndSgrFlag() {
        val buffer = TerminalBuffer(20, 6)
        val parser = AnsiParser(buffer)
        assertFalse(parser.mouseReporting)
        assertFalse(parser.sgrMouseMode)
        parser.feed("\u001b[?1000h\u001b[?1006h")
        assertTrue(parser.mouseReporting)
        assertTrue(parser.sgrMouseMode)
        parser.feed("\u001b[?1003l")
        assertTrue(parser.mouseReporting)
        assertTrue(parser.sgrMouseMode)
        parser.feed("\u001b[?1000l")
        assertFalse(parser.mouseReporting)
        parser.feed("\u001b[?1002h\u001b[?1006h")
        assertTrue(parser.mouseReporting)
        parser.reset()
        assertFalse(parser.mouseReporting)
        assertFalse(parser.sgrMouseMode)
    }

    @Test
    fun handlesTabsBackspaceAndReverseIndex() {
        val (buffer, parser) = fixture(cols = 24, rows = 4)
        parser.feed("a\tb")
        assertEquals("a       b", row(buffer, 0))
        parser.feed("\b\bX")
        assertEquals("a      Xb", row(buffer, 0))
        parser.feed("\u001b[2;1H\u001bM")
        assertEquals(0, buffer.cursorRow)
        parser.feed("\u001b[1;1H\u001bM")
        assertEquals(0, buffer.cursorRow)
        parser.feed("\u001b[2;10H\u001b[Z")
        assertEquals(8, buffer.cursorCol)
    }

    @Test
    fun insertModeShiftsExistingCells() {
        val (buffer, parser) = fixture(cols = 10, rows = 2)
        parser.feed("abcd\u001b[1;1H\u001b[4hXY")
        assertEquals("XYabcd", row(buffer, 0))
        parser.feed("\u001b[4l\u001b[1;1HZ")
        assertEquals("ZYabcd", row(buffer, 0))
    }

    @Test
    fun resizePreservesVisibleContentAndRecoversScrollback() {
        val (buffer, parser) = fixture(cols = 12, rows = 3, scrollback = 50)
        parser.feed("row1\r\nrow2\r\nrow3\r\nrow4")
        assertEquals(1, buffer.scrollbackSize)
        buffer.resize(12, 4)
        assertEquals(0, buffer.scrollbackSize)
        assertEquals("row1", row(buffer, 0))
        assertEquals("row4", row(buffer, 3))
        buffer.resize(20, 4)
        assertEquals(20, buffer.cols)
        assertEquals("row1", row(buffer, 0))
        parser.feed("\r\n\r\nmore")
        assertTrue(buffer.historyText().contains("row1"))
    }

    @Test
    fun resetClearsEverything() {
        val (buffer, parser) = fixture(cols = 10, rows = 3)
        parser.feed("\u001b[31mdata\r\nmore\r\nlines\r\ntail\u001b]0;t\u0007")
        parser.feed("\u001bc")
        assertEquals("", row(buffer, 0))
        assertEquals(0, buffer.scrollbackSize)
        assertEquals("", buffer.title)
        assertEquals(TerminalColor.DEFAULT, buffer.currentForeground)
    }

    @Test
    fun parsesColonSeparatedTrueColorWithAColorSpaceId() {
        val buffer = TerminalBuffer(12, 3)
        val parser = AnsiParser(buffer)
        parser.feed("\u001b[38:2:0:16:32:48mA")
        val line = buffer.lineAt(0)
        assertTrue(TerminalColor.isTrueColor(line.foreground[0]))
        assertEquals(16, TerminalColor.red(line.foreground[0]))
        assertEquals(32, TerminalColor.green(line.foreground[0]))
        assertEquals(48, TerminalColor.blue(line.foreground[0]))
    }

    @Test
    fun parsesColonSeparatedTrueColorWithoutAColorSpaceId() {
        val buffer = TerminalBuffer(12, 3)
        val parser = AnsiParser(buffer)
        parser.feed("\u001b[48:2:10:20:30mB")
        val line = buffer.lineAt(0)
        assertTrue(TerminalColor.isTrueColor(line.background[0]))
        assertEquals(10, TerminalColor.red(line.background[0]))
        assertEquals(20, TerminalColor.green(line.background[0]))
        assertEquals(30, TerminalColor.blue(line.background[0]))
    }

    @Test
    fun parsesColonSeparatedIndexedColor() {
        val buffer = TerminalBuffer(12, 3)
        val parser = AnsiParser(buffer)
        parser.feed("\u001b[38:5:208mC")
        assertEquals(208, buffer.lineAt(0).foreground[0] and 0xFF)
    }

    @Test
    fun semicolonTrueColorStillWorks() {
        val buffer = TerminalBuffer(12, 3)
        val parser = AnsiParser(buffer)
        parser.feed("\u001b[38;2;1;2;3mD")
        val line = buffer.lineAt(0)
        assertEquals(1, TerminalColor.red(line.foreground[0]))
        assertEquals(2, TerminalColor.green(line.foreground[0]))
        assertEquals(3, TerminalColor.blue(line.foreground[0]))
    }

    @Test
    fun anEscapeInsideAnUnfinishedCsiRestartsTheSequence() {
        val buffer = TerminalBuffer(12, 3)
        val parser = AnsiParser(buffer)
        parser.feed("\u001b[12;34\u001b[2JX")
        assertEquals("X", buffer.lineAt(0).trimmedText())
        assertEquals(0, buffer.cursorRow)
        assertEquals(1, buffer.cursorCol)
    }

    @Test
    fun resetReturnsTheParserToGround() {
        val buffer = TerminalBuffer(12, 3)
        val parser = AnsiParser(buffer)
        parser.feed("\u001b[?1h\u001b[1;2")
        assertTrue(buffer.applicationCursorKeys)
        parser.reset()
        parser.feed("Z")
        assertEquals("Z", buffer.lineAt(0).trimmedText())
    }

    @Test
    fun decodesOsc52ClipboardWritesWithBelAndStTerminators() {
        val buffer = TerminalBuffer(20, 4)
        val writes = mutableListOf<String>()
        val parser = AnsiParser(buffer, onClipboardWrite = { writes.add(it) })
        val first = "hello world"
        val second = "Привет 🚀\nline 2"
        val firstB64 = Base64.getEncoder().encodeToString(first.toByteArray(Charsets.UTF_8))
        val secondB64 = Base64.getEncoder().encodeToString(second.toByteArray(Charsets.UTF_8))
        val wrappedSecond = secondB64.chunked(8).joinToString("\n")

        parser.feed("\u001b]52;c;$firstB64\u0007")
        parser.feed("\u001b]52;cp;$wrappedSecond\u001b\\")
        parser.feed("\u001b]52;;$firstB64\u0007")

        assertEquals(listOf(first, second, first), writes)
    }

    @Test
    fun ignoresOsc52QueriesEmptyMalformedAndInvalidUtf8Payloads() {
        val buffer = TerminalBuffer(20, 4)
        val writes = mutableListOf<String>()
        val parser = AnsiParser(buffer, onClipboardWrite = { writes.add(it) })

        parser.feed("\u001b]52;c;?\u0007")
        parser.feed("\u001b]52;c;\u0007")
        parser.feed("\u001b]52;c;!!!not-base64!!!\u0007")
        parser.feed("\u001b]52;c;A\u0007")
        parser.feed("\u001b]52;z;SGVsbG8=\u0007")
        parser.feed("\u001b]52;missing-semicolon\u0007")
        parser.feed("\u001b]52;c;//8=\u0007")
        parser.feed("ok")

        assertTrue(writes.isEmpty())
        assertEquals("ok", row(buffer, 0))
    }

    @Test
    fun enforcesOsc52SixtyFourKilobyteBoundAndRecoversCleanly() {
        val buffer = TerminalBuffer(20, 4)
        val writes = mutableListOf<String>()
        val parser = AnsiParser(buffer, onClipboardWrite = { writes.add(it) })

        val exact = "a".repeat(AnsiParser.MAX_CLIPBOARD_BYTES)
        val exactB64 = Base64.getEncoder().encodeToString(exact.toByteArray(Charsets.UTF_8))
        parser.feed("\u001b]52;c;$exactB64\u0007")
        assertEquals(1, writes.size)
        assertEquals(AnsiParser.MAX_CLIPBOARD_BYTES, writes[0].length)

        val tooBig = "b".repeat(AnsiParser.MAX_CLIPBOARD_BYTES + 1)
        val tooBigB64 = Base64.getEncoder().encodeToString(tooBig.toByteArray(Charsets.UTF_8))
        parser.feed("\u001b]52;c;$tooBigB64\u0007")

        val huge = "c".repeat(AnsiParser.MAX_CLIPBOARD_BYTES + 40_000)
        val hugeB64 = Base64.getEncoder().encodeToString(huge.toByteArray(Charsets.UTF_8))
        parser.feed("\u001b]52;c;$hugeB64\u001b\\")

        assertEquals(1, writes.size)

        val recovery = "after-overflow"
        val recoveryB64 = Base64.getEncoder().encodeToString(recovery.toByteArray(Charsets.UTF_8))
        parser.feed("\u001b]52;c;$recoveryB64\u0007done")
        assertEquals(2, writes.size)
        assertEquals(recovery, writes[1])
        assertEquals("done", row(buffer, 0))
    }
}
