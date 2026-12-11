// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0
package dev.nonbiri.pockd

import dev.nonbiri.pockd.protocol.DaemonStatus
import dev.nonbiri.pockd.protocol.HandoffKind
import dev.nonbiri.pockd.protocol.HandoffLaunch
import dev.nonbiri.pockd.service.HandoffEnvStatus
import dev.nonbiri.pockd.service.HandoffPreviewState
import dev.nonbiri.pockd.service.HandoffReader
import dev.nonbiri.pockd.service.HandoffReadiness
import dev.nonbiri.pockd.service.KitCatalog
import dev.nonbiri.pockd.service.KitEligibility
import dev.nonbiri.pockd.service.KitEntry
import dev.nonbiri.pockd.service.KitInstallPhase
import dev.nonbiri.pockd.service.KitInstallReducer
import dev.nonbiri.pockd.service.KitProbe
import dev.nonbiri.pockd.service.KitProgressParser
import dev.nonbiri.pockd.service.KitStepState
import dev.nonbiri.pockd.service.PendingHandoffContinuation
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class KitInstallProgressTest {
    private val runningStatus = DaemonStatus.UNKNOWN.copy(
        version = "0.3.0-rc1",
        state = "running",
        distro = "debian",
        pid = 123,
        uptimeSeconds = 42,
        sessions = listOf("main"),
        allowSudo = true,
    )

    private fun probe(
        handoffHelper: Boolean = true,
        claudeInstalled: Boolean = false,
        freeBytes: Long = 4L * 1024L * 1024L * 1024L,
    ): KitProbe = KitProbe(
        schema = KitCatalog.PROBE_SCHEMA,
        helperVersion = 5,
        catalogVersion = KitCatalog.CATALOG_VERSION,
        distro = "debian",
        libc = "glibc",
        nodeMajor = 22,
        npmPrefix = "/home/pockd/.local",
        freeBytes = freeBytes,
        freeInodes = 100_000L,
        sudoUsable = true,
        entries = listOf(
            KitEntry(
                id = "claude-code",
                installed = claudeInstalled,
                version = if (claudeInstalled) "2.1.345" else null,
            ),
            KitEntry(id = "codex", installed = false),
            KitEntry(id = "agy", installed = false),
        ),
        handoffHelper = handoffHelper,
    )

    @Test
    fun parsesValidProgressNotifyAndRejectsInvalidPayloads() {
        val body = """{"v":1,"s":2,"n":4,"p":"download","l":"Downloading Claude Code","d":204453817,"t":325969664,"r":1920000,"pct":63,"st":"running","m":"v2.1.345"}"""
        val parsed = KitProgressParser.parse("pockd-kit:progress:claude-code", body)
        assertNotNull(parsed)
        assertEquals("claude-code", parsed!!.kitId)
        assertEquals(2, parsed.step)
        assertEquals(4, parsed.total)
        assertEquals("download", parsed.phase)
        assertEquals(204453817L, parsed.downloadedBytes)
        assertEquals(325969664L, parsed.totalBytes)
        assertEquals(1920000L, parsed.speedBytesPerSec)
        assertEquals(63, parsed.percent)
        assertEquals("running", parsed.state)
        assertEquals("v2.1.345", parsed.detail)

        assertNull(KitProgressParser.parse("pockd-kit:progress:unknown", body))
        assertNull(KitProgressParser.parse("pockd-kit:done:claude-code", body))
        assertNull(KitProgressParser.parse("pockd-kit:progress:claude-code", "not json"))
        assertNull(KitProgressParser.parse("pockd-kit:progress:claude-code", """{"v":2,"s":1,"n":4,"st":"running"}"""))
        assertNull(KitProgressParser.parse("pockd-kit:progress:claude-code", """{"v":1,"s":9,"n":4,"st":"running"}"""))
    }

    @Test
    fun reducerTracksStepsDownloadAndPendingHandoffContinuation() {
        val kit = KitCatalog.byId("claude-code")!!
        val continuation = PendingHandoffContinuation(
            id = "abcd1234abcd1234",
            kind = HandoffKind.BRIEF,
            target = "pockd",
            agent = "claude",
            launchCommand = "pockd-handoff resume abcd1234abcd1234\n",
            shellFallbackCommand = "pockd-handoff resume abcd1234abcd1234 --agent shell\n",
            title = "Fix timeout",
        )
        val initial = KitInstallReducer.initial(kit, needsNode22 = false, pendingHandoff = continuation)
        assertEquals(5, initial.steps.size)
        assertEquals(KitStepState.RUNNING, initial.steps.first().state)
        assertEquals(KitStepState.PENDING, initial.steps.last().state)

        val progress = KitProgressParser.parse(
            "pockd-kit:progress:claude-code",
            """{"v":1,"s":2,"n":4,"p":"download","l":"Downloading Claude Code","d":160000000,"t":320000000,"r":2000000,"pct":50,"st":"running","m":"v2.1.345"}""",
        )!!
        val running = KitInstallReducer.applyProgress(initial, progress)
        assertEquals(KitInstallPhase.RUNNING, running.phase)
        assertTrue(running.downloading)
        assertEquals(KitStepState.DONE, running.steps[0].state)
        assertEquals(KitStepState.RUNNING, running.steps[1].state)
        assertEquals(KitStepState.PENDING, running.steps[4].state)
        assertEquals(50, running.percent)
        assertEquals("2.1.345", running.version)

        val done = KitInstallReducer.applyDone(running, "2.1.345")
        assertEquals(KitInstallPhase.APPLYING_HANDOFF, done.phase)
        assertEquals(KitStepState.DONE, done.steps[3].state)
        assertEquals(KitStepState.RUNNING, done.steps[4].state)

        val failed = KitInstallReducer.applyFailed(running, "curl timed out")
        assertEquals(KitInstallPhase.FAILED, failed.phase)
        assertEquals("curl timed out", failed.errorDetail)
        assertEquals(KitStepState.FAILED, failed.steps[1].state)
        assertNotNull(failed.pendingHandoff)

        assertEquals(failed, KitInstallReducer.applyProgress(failed, progress))
        assertEquals(done, KitInstallReducer.applyProgress(done, progress))
        val plainDone = KitInstallReducer.applyDone(KitInstallReducer.initial(kit, needsNode22 = false), "2.1.345")
        assertEquals(plainDone, KitInstallReducer.applyProgress(plainDone, progress))
        assertEquals(plainDone, KitInstallReducer.applyFailed(plainDone, "late error"))

        val nonVersionDetail = KitProgressParser.parse(
            "pockd-kit:progress:claude-code",
            """{"v":1,"s":3,"n":4,"p":"verify","l":"Verifying","d":0,"t":0,"r":0,"pct":-1,"st":"running","m":"verifying sha256"}""",
        )!!
        val afterVerify = KitInstallReducer.applyProgress(running, nonVersionDetail)
        assertEquals("2.1.345", afterVerify.version)

        val attached = KitInstallReducer.attachPendingHandoff(
            KitInstallReducer.initial(kit, needsNode22 = false),
            continuation,
            "Localized launch step",
        )
        assertEquals(5, attached.steps.size)
        assertEquals("Localized launch step", attached.steps.last().label)
    }

    @Test
    fun shellFallbackCommandIncludesPockdHandoffBinaryForBriefAndBundle() {
        val id = "0123456789abcdef"
        val briefPreview = HandoffPreviewState(kind = HandoffKind.BRIEF, agent = "claude")
        assertEquals(
            "pockd-handoff resume $id --agent shell\n",
            HandoffReader.shellFallbackCommand(briefPreview, id),
        )
        assertEquals(
            "pockd-handoff resume $id --agent claude\n",
            HandoffLaunch.resumeCommand(id, "claude"),
        )
        val bundlePreview = HandoffPreviewState(
            kind = HandoffKind.BUNDLE,
            agent = "claude",
            selectedTarget = "pockd",
        )
        assertEquals(
            "pockd-handoff apply $id --repo-dir ~/work/pockd --agent shell\n",
            HandoffReader.shellFallbackCommand(bundlePreview, id),
        )
    }

    @Test
    fun etaFormatterHandlesKnownAndUnknownRates() {
        assertEquals("~1m 20s", KitInstallReducer.formatEta(160_000_000L, 320_000_000L, 2_000_000L))
        assertEquals("~45s", KitInstallReducer.formatEta(10_000_000L, 100_000_000L, 2_000_000L))
        assertNull(KitInstallReducer.formatEta(100L, 200L, 0L))
        assertNull(KitInstallReducer.formatEta(200L, 200L, 100L))
    }

    @Test
    fun handoffReadinessDetectsMissingHelperMissingKitBlockedKitAndReady() {
        val stopped = DaemonStatus.UNKNOWN
        assertTrue(
            HandoffReadiness.evaluate(stopped, null, false, null, "claude") is HandoffEnvStatus.ContainerStopped,
        )
        assertTrue(
            HandoffReadiness.evaluate(runningStatus, null, true, null, "claude") is HandoffEnvStatus.Checking,
        )
        val probeFailed = HandoffReadiness.evaluate(runningStatus, null, false, "probe timed out", "claude")
        assertTrue(probeFailed is HandoffEnvStatus.ProbeFailed)
        assertEquals("probe timed out", (probeFailed as HandoffEnvStatus.ProbeFailed).message)
        assertTrue(
            HandoffReadiness.evaluate(
                runningStatus,
                probe(handoffHelper = false),
                false,
                null,
                "claude",
            ) is HandoffEnvStatus.MissingHandoffHelper,
        )
        val missingClaude = HandoffReadiness.evaluate(
            runningStatus,
            probe(handoffHelper = true, claudeInstalled = false),
            false,
            null,
            "claude",
        )
        assertTrue(missingClaude is HandoffEnvStatus.MissingAgentKit)
        missingClaude as HandoffEnvStatus.MissingAgentKit
        assertEquals("claude-code", missingClaude.kit.id)
        assertTrue(missingClaude.eligibility is KitEligibility.Ok)

        val lowSpace = HandoffReadiness.evaluate(
            runningStatus,
            probe(handoffHelper = true, claudeInstalled = false, freeBytes = 100L * 1024L * 1024L),
            false,
            null,
            "claude",
        )
        assertTrue(lowSpace is HandoffEnvStatus.MissingAgentKit)
        assertTrue((lowSpace as HandoffEnvStatus.MissingAgentKit).eligibility is KitEligibility.Blocked)

        val readyClaude = HandoffReadiness.evaluate(
            runningStatus,
            probe(handoffHelper = true, claudeInstalled = true),
            false,
            null,
            "claude",
        )
        assertTrue(readyClaude is HandoffEnvStatus.Ready)
        assertEquals("2.1.345", (readyClaude as HandoffEnvStatus.Ready).agentVersion)

        val readyShell = HandoffReadiness.evaluate(
            runningStatus,
            probe(handoffHelper = true, claudeInstalled = false),
            false,
            null,
            "shell",
        )
        assertTrue(readyShell is HandoffEnvStatus.Ready)
        assertFalse(KitCatalog.isProgressTag("pockd-kit:done:claude-code"))
        assertTrue(KitCatalog.isProgressTag("pockd-kit:progress:claude-code"))
    }
}
