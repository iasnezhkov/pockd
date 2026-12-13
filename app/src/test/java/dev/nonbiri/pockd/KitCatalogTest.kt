// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0
package dev.nonbiri.pockd

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import dev.nonbiri.pockd.protocol.DaemonStatus
import dev.nonbiri.pockd.protocol.ProtocolFrames
import dev.nonbiri.pockd.service.Kit
import dev.nonbiri.pockd.service.KitCatalog
import dev.nonbiri.pockd.service.KitEligibility
import dev.nonbiri.pockd.service.KitEntry
import dev.nonbiri.pockd.service.KitLaunchKind
import dev.nonbiri.pockd.service.KitMethod
import dev.nonbiri.pockd.service.KitProbe
import dev.nonbiri.pockd.service.KitRules
import dev.nonbiri.pockd.service.KitStatus
import dev.nonbiri.pockd.service.TabActivitySignals

class KitCatalogTest {
    private fun status(distro: String = "debian"): DaemonStatus =
        DaemonStatus.UNKNOWN.copy(state = DaemonStatus.STATE_RUNNING, distro = distro)

    private fun probe(
        distro: String = "debian",
        nodeMajor: Int = 22,
        sudoUsable: Boolean = true,
        freeBytes: Long = 8L * 1024 * 1024 * 1024,
        freeInodes: Long = 300_000L,
        entries: List<KitEntry> = KitCatalog.ALL.map { KitEntry(it.id, installed = false) },
        catalogVersion: Int = KitCatalog.CATALOG_VERSION,
    ): KitProbe = KitProbe(
        schema = 1,
        helperVersion = 4,
        catalogVersion = catalogVersion,
        distro = distro,
        libc = if (distro == "alpine") "musl" else "glibc",
        nodeMajor = nodeMajor,
        npmPrefix = "/home/pockd/.local",
        freeBytes = freeBytes,
        freeInodes = freeInodes,
        sudoUsable = sudoUsable,
        entries = entries,
    )

    private fun kit(id: String): Kit = KitCatalog.ALL.first { it.id == id }

    @Test
    fun idsAreUniqueAndShellSafe() {
        val ids = KitCatalog.ALL.map { it.id }
        assertEquals(ids.size, ids.toSet().size)
        for (id in ids) {
            assertTrue(id, KitCatalog.ID_PATTERN.matches(id))
            assertFalse(id.any { it.isWhitespace() || it in ";|&$`'\"\\" })
        }
    }

    @Test
    fun sessionNamesFitTheProtocol() {
        for (entry in KitCatalog.ALL) {
            val session = KitCatalog.sessionName(entry.id)
            assertTrue(session, ProtocolFrames.isValidSessionName(session))
            assertTrue(session, session.length <= ProtocolFrames.MAX_SESSION_NAME)
        }
    }

    @Test
    fun agyIsEnabledAsOfficialVendorReleaseKit() {
        val agy = kit("agy")
        assertTrue(agy.enabled)
        assertEquals(KitMethod.VENDOR_RELEASE, agy.method)
        assertEquals(setOf("debian", "alpine"), agy.distros)
        assertEquals("", agy.pinnedVersion)
        assertNotNull(KitCatalog.byId("agy"))
        assertEquals("pockd-kit install agy --confirmed\n", KitCatalog.installCommand("agy"))
        assertEquals(KitEligibility.Ok, KitRules.eligibility(agy, status(), probe()))
        assertEquals(
            KitEligibility.Ok,
            KitRules.eligibility(agy, status("alpine"), probe(distro = "alpine", sudoUsable = false)),
        )
    }

    @Test
    fun lookupRejectsInjectionShapedIds() {
        assertNull(KitCatalog.byId("claude-code; rm -rf /"))
        assertNull(KitCatalog.byId("codex\nSTATUS"))
        assertNull(KitCatalog.byId(""))
        assertNull(KitCatalog.byId("gemini-cli"))
        assertNull(KitCatalog.installCommand("codex; id"))
    }

    @Test
    fun installCommandIsBuiltOnlyFromCatalogIds() {
        assertEquals("pockd-kit install codex --confirmed\n", KitCatalog.installCommand("codex"))
        assertEquals("pockd-kit install zai-glm --confirmed\n", KitCatalog.installCommand("zai-glm"))
        assertEquals("kit-codex", KitCatalog.sessionName("codex"))
    }

    @Test
    fun doneTagMapsBackToACatalogId() {
        assertEquals("codex", KitCatalog.doneTagToId("pockd-kit:done:codex"))
        assertEquals("agy", KitCatalog.doneTagToId("pockd-kit:done:agy"))
        assertEquals("zai-glm", KitCatalog.doneTagToId("pockd-kit:done:zai-glm"))
        assertNull(KitCatalog.doneTagToId("pockd-kit:done:gemini-cli"))
        assertNull(KitCatalog.doneTagToId("pockd-kit:done:nope"))
        assertNull(KitCatalog.doneTagToId("other-tag"))
        assertNull(KitCatalog.doneTagToId(null))
    }

    @Test
    fun disabledKitIsBlocked() {
        val disabled = kit("agy").copy(enabled = false)
        assertEquals(
            KitEligibility.Blocked(R.string.kit_block_unavailable),
            KitRules.eligibility(disabled, status(), probe()),
        )
    }

    @Test
    fun missingProbeBlocksEveryKitAndLeavesTheStatusUnknown() {
        for (entry in KitCatalog.ALL) {
            val eligibility = KitRules.eligibility(entry, status(), null)
            assertTrue(entry.id, eligibility is KitEligibility.Blocked)
            val expected = if (entry.enabled) {
                R.string.kit_block_helper
            } else {
                R.string.kit_block_unavailable
            }
            assertEquals(
                entry.id,
                expected,
                (eligibility as KitEligibility.Blocked).reasonRes,
            )
            assertEquals(entry.id, KitStatus.Unknown, KitRules.status(entry, null))
        }
    }

    @Test
    fun anIdTheHelperDoesNotKnowAsksForADaemonUpdate() {
        val trimmed = probe(entries = listOf(KitEntry("codex", installed = false)))
        assertEquals(
            KitEligibility.Blocked(R.string.kit_block_helper),
            KitRules.eligibility(kit("claude-code"), status(), trimmed),
        )
        assertEquals(KitEligibility.Ok, KitRules.eligibility(kit("codex"), status(), trimmed))
    }

    @Test
    fun aKitNotSupportedOnThisImageIsBlockedBeforeAnyAttempt() {
        val glibcOnly = kit("core-dev-stack").copy(distros = setOf("debian"))
        assertEquals(
            KitEligibility.Blocked(R.string.kit_block_musl),
            KitRules.eligibility(glibcOnly, status("alpine"), probe(distro = "alpine")),
        )
    }

    @Test
    fun sudoKitIsBlockedInLockdown() {
        assertEquals(
            KitEligibility.Blocked(R.string.kit_block_sudo),
            KitRules.eligibility(
                kit("core-dev-stack"),
                status(),
                probe(sudoUsable = false),
            ),
        )
    }

    @Test
    fun allFiveNonSudoKitsStayInstallableInLockdownOnBothDistros() {
        val debianLockdown = probe(distro = "debian", sudoUsable = false)
        val alpineLockdown = probe(distro = "alpine", sudoUsable = false)
        for (id in listOf("claude-code", "codex", "agy", "opencode", "zai-glm")) {
            assertEquals(id, KitEligibility.Ok, KitRules.eligibility(kit(id), status("debian"), debianLockdown))
            assertEquals(id, KitEligibility.Ok, KitRules.eligibility(kit(id), status("alpine"), alpineLockdown))
        }
    }

    @Test
    fun oneByteUnderTheSpaceBudgetIsBlocked() {
        val target = kit("core-dev-stack")
        val required = KitRules.requiredBytes(target)
        assertEquals(target.minFreeBytes, required)
        assertEquals(
            KitEligibility.Blocked(R.string.kit_block_space, ""),
            KitRules.eligibility(target, status(), probe(freeBytes = required - 1L)),
        )
        assertEquals(
            KitEligibility.Ok,
            KitRules.eligibility(target, status(), probe(freeBytes = required)),
        )
    }

    @Test
    fun theGlobalFloorAppliesEvenToSmallKits() {
        val small = kit("codex").copy(minFreeBytes = 1L, minFreeInodes = 1L)
        assertEquals(
            KitEligibility.Blocked(R.string.kit_block_space, ""),
            KitRules.eligibility(
                small,
                status(),
                probe(freeBytes = KitCatalog.GLOBAL_MIN_FREE_BYTES - 1L),
            ),
        )
        assertEquals(
            KitEligibility.Blocked(R.string.kit_block_inodes),
            KitRules.eligibility(
                small,
                status(),
                probe(freeInodes = KitCatalog.GLOBAL_MIN_FREE_INODES - 1L),
            ),
        )
    }

    @Test
    fun inodeExhaustionIsADistinctBlock() {
        val target = kit("core-dev-stack")
        assertEquals(
            KitEligibility.Blocked(R.string.kit_block_inodes),
            KitRules.eligibility(target, status(), probe(freeInodes = target.minFreeInodes - 1L)),
        )
    }

    @Test
    fun unmeasurableSpaceBlocksInstalls() {
        assertEquals(
            KitEligibility.Blocked(R.string.kit_block_space, ""),
            KitRules.eligibility(kit("codex"), status(), probe(freeBytes = -1L, freeInodes = -1L)),
        )
    }

    @Test
    fun nodeVersionRequirementAppliesOnlyToNpmKits() {
        val zai = kit("zai-glm")
        assertEquals(
            KitEligibility.Blocked(R.string.kit_block_node, "18"),
            KitRules.eligibility(zai, status(), probe(nodeMajor = 16)),
        )
        assertEquals(
            KitEligibility.Ok,
            KitRules.eligibility(zai, status(), probe(nodeMajor = 18)),
        )
        assertEquals(
            KitEligibility.Ok,
            KitRules.eligibility(zai, status(), probe(nodeMajor = -1)),
        )
        for (nativeId in listOf("claude-code", "codex", "agy")) {
            assertEquals(
                nativeId,
                KitEligibility.Ok,
                KitRules.eligibility(kit(nativeId), status(), probe(nodeMajor = 0)),
            )
            assertEquals(
                nativeId,
                KitEligibility.Ok,
                KitRules.eligibility(kit(nativeId), status("alpine"), probe(distro = "alpine", nodeMajor = 0)),
            )
        }
    }

    @Test
    fun vendorReleaseKitsReportInstalledWithoutHardcodedVersionNagging() {
        for (id in listOf("claude-code", "codex", "agy")) {
            val target = kit(id)
            assertEquals(KitStatus.NotInstalled, KitRules.status(target, probe()))
            assertEquals(
                KitStatus.Installed("2.1.341"),
                KitRules.status(
                    target,
                    probe(entries = listOf(KitEntry(target.id, true, "2.1.341"))),
                ),
            )
            assertEquals(
                KitStatus.Installed(null),
                KitRules.status(target, probe(entries = listOf(KitEntry(target.id, true, null)))),
            )
        }
        val nativeInstalled = probe(
            entries = listOf(
                KitEntry("claude-code", true, "2.1.341"),
                KitEntry("codex", true, "0.175.0"),
                KitEntry("agy", true, "1.0.0"),
            ),
        )
        assertFalse(KitRules.updateAvailable(nativeInstalled))
        assertEquals(listOf("claude-code", "codex", "agy"), KitRules.installedIds(nativeInstalled))
    }

    @Test
    fun pinnedNpmStatusMappingNeverPromptsADowngrade() {
        val target = kit("zai-glm")
        assertEquals(KitStatus.NotInstalled, KitRules.status(target, probe()))
        assertEquals(
            KitStatus.Installed(target.pinnedVersion),
            KitRules.status(
                target,
                probe(entries = listOf(KitEntry(target.id, true, target.pinnedVersion))),
            ),
        )
        assertEquals(
            KitStatus.UpdateAvailable("0.1.0", target.pinnedVersion),
            KitRules.status(target, probe(entries = listOf(KitEntry(target.id, true, "0.1.0")))),
        )
        assertEquals(
            KitStatus.Installed("0.9.0"),
            KitRules.status(target, probe(entries = listOf(KitEntry(target.id, true, "0.9.0")))),
        )
        assertEquals(
            KitStatus.Installed(null),
            KitRules.status(target, probe(entries = listOf(KitEntry(target.id, true, null)))),
        )
    }

    @Test
    fun updateAvailableAndInstalledIdsFollowTheProbe() {
        val entries = listOf(
            KitEntry("claude-code", true, "2.1.341"),
            KitEntry("codex", true, "0.175.0"),
            KitEntry("zai-glm", true, "0.1.0"),
        )
        val current = probe(entries = entries)
        assertTrue(KitRules.updateAvailable(current))
        assertEquals(listOf("claude-code", "codex", "zai-glm"), KitRules.installedIds(current))
        assertFalse(KitRules.updateAvailable(null))
        assertEquals(emptyList<String>(), KitRules.installedIds(null))
    }

    @Test
    fun probeDistroWinsOverTheDaemonStatus() {
        assertEquals("alpine", KitRules.resolveDistro(status("debian"), probe(distro = "alpine")))
        assertEquals("debian", KitRules.resolveDistro(status("Debian"), probe(distro = "")))
        assertEquals("debian", KitRules.resolveDistro(status("debian"), null))
    }

    @Test
    fun catalogEntriesMatchCuratedV4Spec() {
        assertEquals(
            listOf("claude-code", "codex", "agy", "opencode", "zai-glm", "core-dev-stack"),
            KitCatalog.ALL.map { it.id },
        )
        assertEquals(KitMethod.VENDOR_RELEASE, KitCatalog.byId("claude-code")?.method)
        assertEquals(KitMethod.VENDOR_RELEASE, KitCatalog.byId("codex")?.method)
        assertEquals(KitMethod.VENDOR_RELEASE, KitCatalog.byId("agy")?.method)
        assertEquals(KitMethod.VENDOR_RELEASE, KitCatalog.byId("opencode")?.method)
        assertEquals("pockd-kit install opencode --confirmed\n", KitCatalog.installCommand("opencode"))
        assertNull(KitCatalog.kitIdForHandoffAgent("opencode"))
        assertEquals(KitMethod.NPM_HOME, KitCatalog.byId("zai-glm")?.method)
        assertEquals("0.2.1", KitCatalog.byId("zai-glm")?.pinnedVersion)
        assertEquals(18, KitCatalog.byId("zai-glm")?.minNodeMajor)
        assertEquals(0, KitCatalog.byId("claude-code")?.minNodeMajor)
        assertEquals(4, KitCatalog.CATALOG_VERSION)
        assertEquals(1, KitCatalog.PROBE_SCHEMA)
    }

    @Test
    fun aFirstTapStartsTheInstallAndASecondTapAttachesToTheLiveOne() {
        assertEquals(
            KitLaunchKind.STARTED,
            KitRules.launchKind(false, TabActivitySignals.NEVER, 10_000L),
        )
        assertEquals(KitLaunchKind.ATTACHED, KitRules.launchKind(true, 9_000L, 10_000L))
    }

    @Test
    fun anIdleFailedKitSessionIsReRunInsteadOfSilentlyAttached() {
        val now = 10_000_000L
        assertEquals(
            KitLaunchKind.RESTARTED,
            KitRules.launchKind(true, now - KitRules.IDLE_RERUN_MS, now),
        )
        assertEquals(
            KitLaunchKind.ATTACHED,
            KitRules.launchKind(true, now - KitRules.IDLE_RERUN_MS + 1L, now),
        )
        assertEquals(
            KitLaunchKind.RESTARTED,
            KitRules.launchKind(true, TabActivitySignals.NEVER, now),
        )
    }

    @Test
    fun aStaleCatalogVersionRaisesTheUpdateHint() {
        assertTrue(probe(catalogVersion = KitCatalog.CATALOG_VERSION - 1).helperOutdated)
        assertFalse(probe().helperOutdated)
    }

    @Test
    fun requiredBytesNeverDropsBelowTheGlobalFloor() {
        for (entry in KitCatalog.ALL) {
            assertTrue(entry.id, KitRules.requiredBytes(entry) >= KitCatalog.GLOBAL_MIN_FREE_BYTES)
            assertTrue(entry.id, KitRules.requiredBytes(entry) >= entry.minFreeBytes)
        }
    }

    @Test
    fun onlyTheCoreStackRequiresSudoOnDebianAndAlpine() {
        assertEquals(
            listOf("core-dev-stack"),
            KitCatalog.ALL.filter { it.requiresSudo }.map { it.id },
        )
        val claude = kit("claude-code")
        assertFalse(KitRules.requiresSudo(claude, status("debian"), probe(distro = "debian")))
        assertFalse(KitRules.requiresSudo(claude, status("alpine"), probe(distro = "alpine")))
    }

    @Test
    fun node22BootstrapOnlyActivatesWhenNpmKitNeedsNewerNode() {
        val npmNode22 = kit("zai-glm").copy(minNodeMajor = 22, minFreeBytes = 400L * 1024 * 1024)
        val baseBytes = KitRules.requiredBytes(npmNode22, probe(distro = "debian", nodeMajor = 22))
        val bootstrapBytes = KitRules.requiredBytes(npmNode22, probe(distro = "debian", nodeMajor = 20))
        assertTrue(bootstrapBytes > baseBytes)
        assertEquals(
            KitEligibility.Blocked(R.string.kit_block_space, ""),
            KitRules.eligibility(
                npmNode22,
                status("debian"),
                probe(distro = "debian", nodeMajor = 20, freeBytes = bootstrapBytes - 1L),
            ),
        )
        assertEquals(
            KitEligibility.Ok,
            KitRules.eligibility(
                npmNode22,
                status("debian"),
                probe(distro = "debian", nodeMajor = 20, freeBytes = bootstrapBytes),
            ),
        )
        assertFalse(KitRules.canBootstrapNode22(kit("zai-glm"), probe(distro = "debian", nodeMajor = 20)))
        assertFalse(KitRules.canBootstrapNode22(kit("claude-code"), probe(distro = "debian", nodeMajor = 20)))
    }
}
