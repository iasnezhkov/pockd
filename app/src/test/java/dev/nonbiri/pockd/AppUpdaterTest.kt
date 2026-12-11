// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0
package dev.nonbiri.pockd

import java.io.ByteArrayInputStream
import java.io.File
import java.net.SocketTimeoutException
import java.net.UnknownHostException
import java.security.MessageDigest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import dev.nonbiri.pockd.protocol.DaemonStatus
import dev.nonbiri.pockd.service.AppUpdater
import dev.nonbiri.pockd.service.UpdateCancelledException
import dev.nonbiri.pockd.terminal.AnsiParser
import dev.nonbiri.pockd.terminal.CellAttr
import dev.nonbiri.pockd.terminal.TerminalBuffer
import dev.nonbiri.pockd.ui.ChangelogBlock
import dev.nonbiri.pockd.ui.computeExpandOptions
import dev.nonbiri.pockd.ui.extractChangelogUrl
import dev.nonbiri.pockd.ui.formatBytes
import dev.nonbiri.pockd.ui.formatCheckedAgo
import dev.nonbiri.pockd.ui.isRootfsLowSpace
import dev.nonbiri.pockd.ui.parseChangelogBlocks

class AppUpdaterTest {
    @Test
    fun comparesSemanticVersionsAndPrereleases() {
        assertTrue(AppUpdater.compareVersions("v0.2.0", "0.1.0") > 0)
        assertTrue(AppUpdater.compareVersions("0.1.0", "v0.1.0-rc1") > 0)
        assertEquals(0, AppUpdater.compareVersions("v0.1.0", "0.1.0"))
        assertEquals(0, AppUpdater.compareVersions("v0.1.0+build42", "0.1.0"))
        assertTrue(AppUpdater.compareVersions("0.1.0-rc.10", "0.1.0-rc.2") > 0)
        assertTrue(AppUpdater.compareVersions("0.1.0-alpha.1", "0.1.0-beta.1") < 0)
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
        assertFalse(AppUpdater.isAllowedReleaseUrl("https://user@github.com/iasnezhkov/pockd"))
        assertFalse(AppUpdater.isAllowedReleaseUrl("https://github.com:8443/iasnezhkov/pockd"))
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
                  {"name": "pockd-arm64.sig", "browser_download_url": "https://github.com/iasnezhkov/pockd/releases/download/v0.2.0-beta1/pockd-arm64.sig"},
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
        assertEquals("pockd-arm64.sig", withPre.first().daemonSigName)
        assertNotNull(withPre.first().daemonSigUrl)
    }

    @Test
    fun formatsBytesAndComputesSafeExpandOptions() {
        assertEquals("—", formatBytes(-1L))
        assertEquals("512 B", formatBytes(512L))
        assertEquals("2 KB", formatBytes(2048L))
        assertEquals("512 MB", formatBytes(512L * 1024L * 1024L))
        assertEquals("3.0 GB", formatBytes(3L * 1024L * 1024L * 1024L))

        val total = 4L * 1024L * 1024L * 1024L
        val healthy = DaemonStatus.UNKNOWN.copy(rootfsTotalBytes = total, rootfsFreeBytes = 600L * 1024L * 1024L)
        val low = DaemonStatus.UNKNOWN.copy(rootfsTotalBytes = total, rootfsFreeBytes = 300L * 1024L * 1024L)
        val unknown = DaemonStatus.UNKNOWN.copy(rootfsTotalBytes = total, rootfsFreeBytes = -1L)
        assertFalse(isRootfsLowSpace(healthy))
        assertTrue(isRootfsLowSpace(low))
        assertFalse(isRootfsLowSpace(unknown))

        val gib = 1024L * 1024L * 1024L
        val limited = computeExpandOptions(3L * gib, 3L * gib)
        assertEquals(listOf(1, 2), limited.map { it.addGb })
        assertEquals(listOf(4096L, 5120L), limited.map { it.targetMb })

        val none = computeExpandOptions(3L * gib, 1200L * 1024L * 1024L)
        assertTrue(none.isEmpty())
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

    @Test
    fun handlesExtremeCsiCountsRisResetCanAbortAndResponseRateLimits() {
        val buffer = TerminalBuffer(cols = 40, rows = 10)
        val replies = mutableListOf<ByteArray>()
        val osc52s = mutableListOf<String>()
        val parser = AnsiParser(
            buffer = buffer,
            onClipboardWrite = { osc52s.add(it) },
            responder = { replies.add(it) },
        )
        parser.feed("\u001b[65535I")
        assertEquals(39, buffer.cursorCol)
        parser.feed("\u001b[65535S\u001b[65535T\u001b[65535L\u001b[65535M")
        assertEquals(0, buffer.cursorRow)

        parser.feed("\u001b[?2004h\u001b[3;3Hhello\u001bcOK")
        assertFalse(buffer.bracketedPaste)
        assertTrue(buffer.lineAt(0).trimmedText().startsWith("OK"))

        parser.feed("\u001b[31m\u001b[999\u0018Z")
        assertTrue(buffer.lineAt(0).trimmedText().contains("Z"))

        parser.feed("\u001b[6n".repeat(100))
        assertEquals(16, replies.size)

        parser.feed("\u001b]52;c;YQ==\u0007".repeat(20))
        assertEquals(4, osc52s.size)

        parser.feed("\u001bPignored\u001b\u001b\\AFTER")
        assertTrue(buffer.lineAt(0).trimmedText().contains("AFTER"))
        parser.feed("\u001b]0;win\u001b\u001b\\DONE")
        assertTrue(buffer.lineAt(0).trimmedText().contains("DONE"))
    }

    @Test
    fun verifiesCachedUpdateFileAgainstExpectedSha256() {
        val tmp = File.createTempFile("pockd-cache-test-", ".apk")
        try {
            val payload = "verified-apk-payload".toByteArray()
            tmp.writeBytes(payload)
            val expected = MessageDigest.getInstance("SHA-256")
                .digest(payload)
                .joinToString("") { "%02x".format(it) }

            assertTrue(AppUpdater.cachedFileMatchesSha256(tmp, expected, 1024L))
            assertTrue(AppUpdater.cachedFileMatchesSha256(tmp, expected.uppercase(), 1024L))
            assertFalse(AppUpdater.cachedFileMatchesSha256(tmp, "0".repeat(64), 1024L))
            assertFalse(AppUpdater.cachedFileMatchesSha256(tmp, expected, 4L))

            tmp.writeBytes(ByteArray(0))
            assertFalse(AppUpdater.cachedFileMatchesSha256(tmp, expected, 1024L))
        } finally {
            tmp.delete()
        }
        assertFalse(AppUpdater.cachedFileMatchesSha256(tmp, "0".repeat(64), 1024L))
    }

    @Test
    fun cachedFileMatchesSha256RejectsAnOversizeFile() {
        val tmp = File.createTempFile("pockd-oversize-", ".bin")
        try {
            val payload = ByteArray(2048) { 7 }
            tmp.writeBytes(payload)
            val expected = MessageDigest.getInstance("SHA-256")
                .digest(payload)
                .joinToString("") { "%02x".format(it) }
            assertTrue(AppUpdater.cachedFileMatchesSha256(tmp, expected, 2048L))
            assertFalse(AppUpdater.cachedFileMatchesSha256(tmp, expected, 2047L))
        } finally {
            tmp.delete()
        }
    }

    @Test
    fun prunesEverythingInTheUpdatesDirectoryAtStartup() {
        withUpdatesDir { dir ->
            File(dir, "old.apk").writeBytes(ByteArray(16))
            File(dir, "pockd-daemon-update.bin").writeBytes(ByteArray(16))
            File(dir, "stale.part").writeBytes(ByteArray(16))
            AppUpdater.pruneUpdatesDir(dir)
            assertEquals(emptyList<String>(), dir.list()?.sorted().orEmpty())
        }
    }

    @Test
    fun prunesANonEmptyDirectoryInTheCache() {
        withUpdatesDir { dir ->
            val nested = File(dir, "leftover")
            assertTrue(nested.mkdirs())
            File(nested, "inner.apk").writeBytes(ByteArray(8))
            AppUpdater.pruneUpdatesDir(dir)
            assertFalse(nested.exists())
            assertEquals(emptyList<String>(), dir.list()?.sorted().orEmpty())
        }
    }

    @Test
    fun prunesAReadOnlyApk() {
        withUpdatesDir { dir ->
            val locked = File(dir, "locked.apk")
            locked.writeBytes(ByteArray(32))
            locked.setReadOnly()
            AppUpdater.pruneUpdatesDir(dir)
            assertFalse(locked.exists())
        }
    }

    @Test
    fun theStartupPruneAlwaysDropsAPartialDownload() {
        assertTrue(
            AppUpdater.isStaleUpdateArtifact(
                name = "pockd-update.apk.part",
                lastModifiedMs = NOW,
                archiveVersionCode = 99L,
                installedVersionCode = 1L,
                nowMs = NOW,
            ),
        )
    }

    @Test
    fun theStartupPruneKeepsAFreshlyStagedNewerApk() {
        assertFalse(
            AppUpdater.isStaleUpdateArtifact(
                name = "pockd-0.3.0.apk",
                lastModifiedMs = NOW - 5L * 60L * 1000L,
                archiveVersionCode = 7L,
                installedVersionCode = 6L,
                nowMs = NOW,
            ),
        )
    }

    @Test
    fun theStartupPruneDropsAnApkThatIsNoLongerNewerThanTheInstalledBuild() {
        assertTrue(
            AppUpdater.isStaleUpdateArtifact(
                name = "pockd-0.3.0.apk",
                lastModifiedMs = NOW,
                archiveVersionCode = 6L,
                installedVersionCode = 6L,
                nowMs = NOW,
            ),
        )
    }

    @Test
    fun theStartupPruneDropsAnythingOlderThanTheKeepWindow() {
        assertTrue(
            AppUpdater.isStaleUpdateArtifact(
                name = "pockd-0.3.0.apk",
                lastModifiedMs = NOW - AppUpdater.STARTUP_KEEP_WINDOW_MS - 1L,
                archiveVersionCode = 9L,
                installedVersionCode = 1L,
                nowMs = NOW,
            ),
        )
        assertTrue(
            AppUpdater.isStaleUpdateArtifact(
                name = "pockd-daemon-update.bin",
                lastModifiedMs = NOW - AppUpdater.STARTUP_KEEP_WINDOW_MS - 1L,
                archiveVersionCode = null,
                installedVersionCode = 1L,
                nowMs = NOW,
            ),
        )
        assertFalse(
            AppUpdater.isStaleUpdateArtifact(
                name = "pockd-daemon-update.bin",
                lastModifiedMs = NOW,
                archiveVersionCode = null,
                installedVersionCode = 1L,
                nowMs = NOW,
            ),
        )
    }

    @Test
    fun theStartupPruneDropsAFileStampedFarInTheFuture() {
        assertTrue(
            AppUpdater.isStaleUpdateArtifact(
                name = "pockd-0.3.0.apk",
                lastModifiedMs = NOW + AppUpdater.STARTUP_KEEP_WINDOW_MS + 1L,
                archiveVersionCode = 9L,
                installedVersionCode = 1L,
                nowMs = NOW,
            ),
        )
    }

    @Test
    fun keepsTheNamedSurvivor() {
        withUpdatesDir { dir ->
            File(dir, "x.apk").writeBytes(ByteArray(8))
            File(dir, "y.apk").writeBytes(ByteArray(8))
            File(dir, "x.apk.part").writeBytes(ByteArray(8))
            AppUpdater.pruneUpdatesDir(dir, keepName = "x.apk")
            assertEquals(listOf("x.apk"), dir.list()?.sorted().orEmpty())
        }
    }

    @Test
    fun cancellingADownloadDeletesThePartFile() {
        withUpdatesDir { dir ->
            val part = File(dir, "pockd-update.apk.part")
            val source = ByteArrayInputStream(ByteArray(128 * 1024))
            var thrown: Throwable? = null
            try {
                AppUpdater.streamToFileWithSha256(
                    input = source,
                    target = part,
                    maxBytes = 1024L * 1024L,
                    contentLength = -1L,
                    isCancelled = { true },
                )
            } catch (error: Throwable) {
                thrown = error
            }
            assertNotNull(thrown)
            assertTrue(thrown is UpdateCancelledException)
            assertFalse(part.exists())
        }
    }

    @Test
    fun streamsAndHashesAnUncancelledDownload() {
        withUpdatesDir { dir ->
            val target = File(dir, "payload.bin")
            val payload = ByteArray(96 * 1024) { (it % 251).toByte() }
            val expected = MessageDigest.getInstance("SHA-256")
                .digest(payload)
                .joinToString("") { "%02x".format(it) }
            var lastTotal = 0L
            val actual = AppUpdater.streamToFileWithSha256(
                input = ByteArrayInputStream(payload),
                target = target,
                maxBytes = 1024L * 1024L,
                contentLength = payload.size.toLong(),
                isCancelled = { false },
                onProgress = { bytes, _ -> lastTotal = bytes },
            )
            assertEquals(expected, actual)
            assertEquals(payload.size.toLong(), target.length())
            assertEquals(payload.size.toLong(), lastTotal)
        }
    }

    @Test
    fun rejectsAStreamThatExceedsTheSizeLimit() {
        withUpdatesDir { dir ->
            val target = File(dir, "huge.bin")
            var thrown: Throwable? = null
            try {
                AppUpdater.streamToFileWithSha256(
                    input = ByteArrayInputStream(ByteArray(64 * 1024)),
                    target = target,
                    maxBytes = 1024L,
                    contentLength = -1L,
                    isCancelled = { false },
                )
            } catch (error: Throwable) {
                thrown = error
            }
            assertNotNull(thrown)
            assertFalse(target.exists())
        }
    }

    @Test
    fun parsesReleaseMetadataNotesSizesAndFriendlyErrors() {
        val json = """
            [
              {
                "tag_name": "v0.3.0-rc2",
                "name": "pockd v0.3.0-rc2",
                "published_at": "2026-12-11T02:55:13Z",
                "body": "## Highlights\n- Auto-sync helper\n  - Nested bullet\n> Note line\n---\nFull Changelog: https://github.com/iasnezhkov/pockd/compare/v0.3.0-rc1...v0.3.0-rc2",
                "draft": false,
                "prerelease": true,
                "html_url": "https://github.com/iasnezhkov/pockd/releases/tag/v0.3.0-rc2",
                "assets": [
                  {"name": "pockd-v0.3.0-rc2.apk", "size": 6008484, "browser_download_url": "https://github.com/iasnezhkov/pockd/releases/download/v0.3.0-rc2/pockd-v0.3.0-rc2.apk"},
                  {"name": "pockd-arm64", "size": 1328512, "browser_download_url": "https://github.com/iasnezhkov/pockd/releases/download/v0.3.0-rc2/pockd-arm64"},
                  {"name": "pockd-arm64.sig", "size": 270, "browser_download_url": "https://github.com/iasnezhkov/pockd/releases/download/v0.3.0-rc2/pockd-arm64.sig"},
                  {"name": "SHA256SUMS", "size": 519, "browser_download_url": "https://github.com/iasnezhkov/pockd/releases/download/v0.3.0-rc2/SHA256SUMS"}
                ]
              }
            ]
        """.trimIndent()
        val releases = AppUpdater.parseGitHubReleases(json, includePrereleases = true)
        assertEquals(1, releases.size)
        val release = releases.first()
        assertEquals("pockd v0.3.0-rc2", release.title)
        assertEquals("2026-12-11T02:55:13Z", release.publishedAt)
        assertEquals(6008484L, release.apkSizeBytes)
        assertEquals(1328512L, release.daemonSizeBytes)

        val blocks = parseChangelogBlocks(release.notes)
        assertEquals(5, blocks.size)
        assertEquals(ChangelogBlock.Heading("Highlights", 2), blocks[0])
        assertEquals(ChangelogBlock.Bullet("Auto-sync helper", 0), blocks[1])
        assertEquals(ChangelogBlock.Bullet("Nested bullet", 1), blocks[2])
        assertEquals(ChangelogBlock.Quote("Note line"), blocks[3])
        assertEquals(ChangelogBlock.Divider, blocks[4])

        assertEquals(
            "https://github.com/iasnezhkov/pockd/releases/tag/v0.3.0-rc2",
            extractChangelogUrl(release.notes, release.htmlUrl),
        )
        assertEquals(
            "https://github.com/iasnezhkov/pockd/compare/v0.3.0-rc1...v0.3.0-rc2",
            extractChangelogUrl(release.notes, "https://evil.example/nope"),
        )
        assertNull(extractChangelogUrl("plain notes", "http://github.com/insecure"))

        assertEquals("No internet connection", AppUpdater.friendlyError(UnknownHostException("api.github.com"), "fallback"))
        assertEquals("Connection timed out", AppUpdater.friendlyError(SocketTimeoutException("timeout"), "fallback"))
        assertEquals(
            "GitHub API rate limit reached; try again shortly",
            AppUpdater.friendlyError(IllegalStateException("HTTP 403 from api.github.com"), "fallback"),
        )

        assertNull(formatCheckedAgo(0L, NOW))
        assertEquals("just now", formatCheckedAgo(NOW - 10_000L, NOW))
        assertEquals("5m ago", formatCheckedAgo(NOW - 5L * 60_000L, NOW))
        assertEquals("2h ago", formatCheckedAgo(NOW - 2L * 3600_000L, NOW))
    }

    private fun withUpdatesDir(block: (File) -> Unit) {
        val dir = File.createTempFile("pockd-updates-", "-dir")
        assertTrue(dir.delete())
        assertTrue(dir.mkdirs())
        try {
            block(dir)
        } finally {
            dir.deleteRecursively()
        }
    }

    private companion object {
        const val NOW: Long = 1_800_000_000_000L
    }
}
