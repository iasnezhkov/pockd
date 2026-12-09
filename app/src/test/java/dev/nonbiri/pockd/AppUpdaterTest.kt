// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0
package dev.nonbiri.pockd

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import dev.nonbiri.pockd.service.AppUpdater
import dev.nonbiri.pockd.terminal.AnsiParser
import dev.nonbiri.pockd.terminal.CellAttr
import dev.nonbiri.pockd.terminal.TerminalBuffer

class AppUpdaterTest {
    @Test
    fun comparesSemanticVersionsAndPrereleases() {
        assertTrue(AppUpdater.compareVersions("v0.2.0", "0.1.0") > 0)
        assertTrue(AppUpdater.compareVersions("0.1.0", "v0.1.0-rc1") > 0)
        assertEquals(0, AppUpdater.compareVersions("v0.1.0", "0.1.0"))
        assertTrue(AppUpdater.compareVersions("0.1.0", "0.1.1") < 0)
    }

    @Test
    fun enforcesReleaseHostAllowList() {
        assertTrue(AppUpdater.isAllowedReleaseUrl("https://api.github.com/repos/iasnezhkov/pockd/releases"))
        assertTrue(AppUpdater.isAllowedReleaseUrl("https://github.com/iasnezhkov/pockd/releases/download/v0.1.0/pockd.apk"))
        assertTrue(AppUpdater.isAllowedReleaseUrl("https://objects.githubusercontent.com/foo/bar"))
        assertTrue(AppUpdater.isAllowedReleaseUrl("https://dl.nonbiri.dev/pockd/v0.1.0/pockd.apk"))
        assertFalse(AppUpdater.isAllowedReleaseUrl("http://github.com/iasnezhkov/pockd"))
        assertFalse(AppUpdater.isAllowedReleaseUrl("https://evil.example/pockd.apk"))
    }

    @Test
    fun parsesSha256SumsAndRejectsMalformedEntries() {
        val digest = "a".repeat(64)
        val raw = """
            $digest  pockd-v0.2.0.apk
            not-a-hash  ignored.apk
            $digest *dir/pockd-arm64
        """.trimIndent()
        val parsed = AppUpdater.parseSha256Sums(raw)
        assertEquals(digest, parsed["pockd-v0.2.0.apk"])
        assertEquals(digest, parsed["pockd-arm64"])
        assertFalse(parsed.containsKey("ignored.apk"))
    }

    @Test
    fun parsesGitHubReleasesAndFiltersDraftsAndPrereleases() {
        val json = """
            [
              {
                "tag_name": "v0.3.0-draft",
                "draft": true,
                "prerelease": false,
                "html_url": "https://github.com/iasnezhkov/pockd/releases/tag/v0.3.0-draft",
                "assets": []
              },
              {
                "tag_name": "v0.2.0-beta1",
                "draft": false,
                "prerelease": true,
                "html_url": "https://github.com/iasnezhkov/pockd/releases/tag/v0.2.0-beta1",
                "assets": [
                  {"name": "pockd-v0.2.0-beta1.apk", "browser_download_url": "https://github.com/iasnezhkov/pockd/releases/download/v0.2.0-beta1/pockd-v0.2.0-beta1.apk"},
                  {"name": "pockd-arm64", "browser_download_url": "https://github.com/iasnezhkov/pockd/releases/download/v0.2.0-beta1/pockd-arm64"},
                  {"name": "SHA256SUMS", "browser_download_url": "https://github.com/iasnezhkov/pockd/releases/download/v0.2.0-beta1/SHA256SUMS"}
                ]
              },
              {
                "tag_name": "v0.1.1",
                "draft": false,
                "prerelease": false,
                "html_url": "https://github.com/iasnezhkov/pockd/releases/tag/v0.1.1",
                "assets": [
                  {"name": "pockd-v0.1.1.apk", "browser_download_url": "https://github.com/iasnezhkov/pockd/releases/download/v0.1.1/pockd-v0.1.1.apk"},
                  {"name": "SHA256SUMS", "browser_download_url": "https://github.com/iasnezhkov/pockd/releases/download/v0.1.1/SHA256SUMS"}
                ]
              }
            ]
        """.trimIndent()
        val stableOnly = AppUpdater.parseGitHubReleases(json, includePrereleases = false)
        assertEquals(1, stableOnly.size)
        assertEquals("v0.1.1", stableOnly.first().tag)
        assertNotNull(stableOnly.first().apkUrl)
        assertNotNull(stableOnly.first().sumsUrl)

        val withPre = AppUpdater.parseGitHubReleases(json, includePrereleases = true)
        assertEquals(2, withPre.size)
        assertEquals("v0.2.0-beta1", withPre.first().tag)
        assertTrue(withPre.first().prerelease)
        assertEquals("pockd-arm64", withPre.first().daemonName)
    }

    @Test
    fun boundsExcessiveCsiParamsAndConsumesSgr58AndUnderlineSubparams() {
        val buffer = TerminalBuffer(cols = 40, rows = 5)
        val parser = AnsiParser(buffer)
        val flood = "\u001b[" + ";".repeat(5000) + "mOK"
        parser.feed(flood)
        assertTrue(buffer.lineAt(0).trimmedText().startsWith("OK"))

        parser.feed("\r\n\u001b[58;2;255;0;0m\u001b[4:3mX")
        val line = buffer.lineAt(1)
        assertEquals('X'.code, line.codes[0])
        assertTrue((line.attributes[0] and CellAttr.UNDERLINE) != 0)
        assertEquals(0, line.attributes[0] and CellAttr.DIM)
        assertEquals(0, line.attributes[0] and CellAttr.ITALIC)
    }

    @Test
    fun alternateScreenPreservesPrimarySavedCursorSlot() {
        val buffer = TerminalBuffer(cols = 40, rows = 10)
        val parser = AnsiParser(buffer)
        parser.feed("\u001b[3;5H\u001b7")
        parser.feed("\u001b[?1049h\u001b[1;1Halt\u001b[?1049l")
        parser.feed("\u001b8")
        assertEquals(2, buffer.cursorRow)
        assertEquals(4, buffer.cursorCol)
    }
}
