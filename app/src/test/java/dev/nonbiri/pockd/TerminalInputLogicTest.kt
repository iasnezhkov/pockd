// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0
package dev.nonbiri.pockd

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import dev.nonbiri.pockd.terminal.AndroidKeyCodes
import dev.nonbiri.pockd.terminal.AnsiParser
import dev.nonbiri.pockd.terminal.TerminalBuffer
import dev.nonbiri.pockd.terminal.TerminalInputLogic

class TerminalInputLogicTest {
    @Test
    fun pasteNormalizesLinesAndStripsNullBytes() {
        assertNull(TerminalInputLogic.formatPastePayload("", bracketedPaste = false))
        assertArrayEquals(
            "echo 1\recho 2\r".toByteArray(Charsets.UTF_8),
            TerminalInputLogic.formatPastePayload("echo 1\r\necho 2\n\u0000", bracketedPaste = false),
        )
    }

    @Test
    fun bracketedPasteWrapsAndSanitizesEscapeMarkers() {
        val payload = TerminalInputLogic.formatPastePayload(
            "ls \u001B[201~&& rm -rf /\u001B[200~",
            bracketedPaste = true,
        )
        assertArrayEquals(
            "\u001B[200~ls && rm -rf /\u001B[201~".toByteArray(Charsets.UTF_8),
            payload,
        )
    }

    @Test
    fun committedTextAppliesStickyModifiersAndPlainUnicode() {
        val (ctrlBytes, ctrlConsumed) = TerminalInputLogic.formatCommittedText(
            "c",
            stickyCtrl = true,
            stickyAlt = false,
        )
        assertTrue(ctrlConsumed)
        assertArrayEquals(byteArrayOf(0x03), ctrlBytes)

        val (altBytes, altConsumed) = TerminalInputLogic.formatCommittedText(
            "x",
            stickyCtrl = false,
            stickyAlt = true,
        )
        assertTrue(altConsumed)
        assertArrayEquals(byteArrayOf(0x1B, 'x'.code.toByte()), altBytes)

        val (symbolBytes, symbolConsumed) = TerminalInputLogic.formatCommittedText(
            "6",
            stickyCtrl = false,
            stickyAlt = false,
        )
        assertFalse(symbolConsumed)
        assertArrayEquals("6".toByteArray(Charsets.UTF_8), symbolBytes)
    }

    @Test
    fun composingDiffReplacesChangedSuffixOnly() {
        assertArrayEquals(
            byteArrayOf(0x7F, 'l'.code.toByte(), 'o'.code.toByte()),
            TerminalInputLogic.diffComposing("helo", "hello"),
        )
        assertArrayEquals(
            byteArrayOf(0x7F, '6'.code.toByte()),
            TerminalInputLogic.diffComposing("y", "6"),
        )
    }

    @Test
    fun pasteShortcutMatchesCtrlShiftVAndMetaVOnly() {
        assertTrue(TerminalInputLogic.isPasteShortcut(AndroidKeyCodes.LETTER_V, ctrl = true, shift = true, meta = false))
        assertTrue(TerminalInputLogic.isPasteShortcut(AndroidKeyCodes.LETTER_V, ctrl = false, shift = false, meta = true))
        assertFalse(TerminalInputLogic.isPasteShortcut(AndroidKeyCodes.LETTER_V, ctrl = true, shift = false, meta = false))
        assertFalse(TerminalInputLogic.isPasteShortcut(AndroidKeyCodes.LETTER_A, ctrl = true, shift = true, meta = false))
    }

    @Test
    fun voicePayloadForwardsWithoutCarriageReturnAndSanitizesControls() {
        val plain = TerminalInputLogic.formatVoicePayload("git status -sb")
        assertArrayEquals("git status -sb".toByteArray(Charsets.UTF_8), plain)
        assertFalse(String(plain!!, Charsets.UTF_8).endsWith("\r"))
        assertFalse(String(plain, Charsets.UTF_8).endsWith("\n"))

        val multiline = TerminalInputLogic.formatVoicePayload("  echo hello\r\nworld\tnow\n")
        assertEquals("echo hello world now", String(multiline!!, Charsets.UTF_8))

        val sanitized = TerminalInputLogic.formatVoicePayload("ls\u001B\u0003\u0000\u007F\u009B -la")
        assertEquals("ls -la", String(sanitized!!, Charsets.UTF_8))

        val cyrillic = TerminalInputLogic.formatVoicePayload("проверь статус контейнера")
        assertEquals("проверь статус контейнера", String(cyrillic!!, Charsets.UTF_8))

        assertNull(TerminalInputLogic.formatVoicePayload(null))
        assertNull(TerminalInputLogic.formatVoicePayload(""))
        assertNull(TerminalInputLogic.formatVoicePayload("   \r\n\t  "))
        assertNull(TerminalInputLogic.formatVoicePayload("\u001B\u0000\u0003\u007F"))
    }

    @Test
    fun selectVoicePayloadPicksFirstUsableCandidate() {
        val selected = TerminalInputLogic.selectVoicePayload(
            listOf("  \r\n", "\u0000\u001B", "docker ps", "fallback"),
        )
        assertEquals("docker ps", String(selected!!, Charsets.UTF_8))
        assertNull(TerminalInputLogic.selectVoicePayload(emptyList()))
        assertNull(TerminalInputLogic.selectVoicePayload(null))
    }

    @Test
    fun extractsCurrentWrappedLineAndVisibleScreenForCopyMenu() {
        val buffer = TerminalBuffer(cols = 10, rows = 5)
        val parser = AnsiParser(buffer)
        parser.feed("abcdefghijklm\r\n\$ git status")

        assertEquals("abcdefghijklm", TerminalInputLogic.extractCurrentLine(buffer, visibleRow = 0, visibleRows = 5))
        assertEquals("abcdefghijklm", TerminalInputLogic.extractCurrentLine(buffer, visibleRow = 1, visibleRows = 5))
        assertEquals("\$ git status", TerminalInputLogic.extractCurrentLine(buffer, visibleRow = 2, visibleRows = 5))
        assertEquals("\$ git status", TerminalInputLogic.extractCurrentLine(buffer, visibleRow = 4, visibleRows = 5))
        assertEquals(
            "abcdefghijklm\n\$ git status",
            TerminalInputLogic.extractVisibleScreen(buffer, visibleRows = 5),
        )
    }
}
