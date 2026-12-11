// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0
package dev.nonbiri.pockd

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import dev.nonbiri.pockd.protocol.ProtocolException
import dev.nonbiri.pockd.protocol.ProtocolFrames
import dev.nonbiri.pockd.service.TabActivitySignals
import dev.nonbiri.pockd.service.TabColor
import dev.nonbiri.pockd.service.TabColorStore
import dev.nonbiri.pockd.service.TabDoneAlertTracker

class TabCustomizationTest {

    @Test
    fun tabColorStoreRoundTripsAndFiltersInvalidEntries() {
        val encoded = TabColorStore.encode(
            mapOf(
                "main" to TabColor.BLUE,
                "work" to TabColor.EMERALD,
                "plain" to TabColor.DEFAULT,
                "-bad" to TabColor.ROSE,
            ),
        )
        val decoded = TabColorStore.decode(encoded)
        assertEquals(mapOf("main" to TabColor.BLUE, "work" to TabColor.EMERALD), decoded)
        assertEquals(TabColor.DEFAULT, TabColor.fromWire("neon"))
        assertEquals(TabColor.VIOLET, TabColor.fromWire("violet"))
        assertEquals(
            mapOf("work" to "emerald"),
            TabColorStore.toWireMap(decoded, listOf("work", "other")),
        )
    }

    @Test
    fun renameSessionAndWorkspaceTabColorStrictValidation() {
        assertEquals("RENAME_SESSION work api\n", ProtocolFrames.renameSessionLine("work", "api"))
        assertThrows(ProtocolException::class.java) {
            ProtocolFrames.renameSessionLine("work", "work")
        }
        assertThrows(ProtocolException::class.java) {
            ProtocolFrames.renameSessionLine("work", "-bad")
        }

        val parsed = ProtocolFrames.parseRenameSession("OK {\"old\":\"work\",\"name\":\"api\"}")
        assertEquals("work", parsed.oldName)
        assertEquals("api", parsed.newName)
        assertThrows(ProtocolException::class.java) {
            ProtocolFrames.parseRenameSession("OK {\"old\":\"work\",\"name\":\"api\",\"extra\":1}")
        }

        val saveLine = ProtocolFrames.workspaceSnapshotSaveLine(
            activeTab = "work",
            tabOrder = listOf("main", "work"),
            tabColors = mapOf("work" to "amber"),
        )
        assertTrue(saveLine.contains("\"tab_colors\":{\"work\":\"amber\"}"))
        val clearColorsLine = ProtocolFrames.workspaceSnapshotSaveLine(
            activeTab = "work",
            tabOrder = listOf("main", "work"),
            tabColors = emptyMap(),
        )
        assertTrue(clearColorsLine.contains("\"tab_colors\":{}"))
        assertThrows(ProtocolException::class.java) {
            ProtocolFrames.workspaceSnapshotSaveLine(tabColors = mapOf("work" to "neon"))
        }

        val snapshot = ProtocolFrames.parseWorkspaceSnapshot(
            "OK {\"schema\":1,\"saved_at\":1,\"active_tab\":\"work\",\"tabs\":[{\"session\":\"work\",\"cwd\":\"/home/pockd\",\"color\":\"cyan\"}]}",
        )
        assertEquals("cyan", snapshot.tabs.single().color)
        assertThrows(ProtocolException::class.java) {
            ProtocolFrames.parseWorkspaceSnapshot(
                "OK {\"schema\":1,\"saved_at\":1,\"active_tab\":\"work\",\"tabs\":[{\"session\":\"work\",\"cwd\":\"/home/pockd\",\"color\":\"neon\"}]}",
            )
        }
    }

    @Test
    fun tabDoneAlertTrackerFiresOnlyAfterSustainedBackgroundWork() {
        val tracker = TabDoneAlertTracker(
            minWorkingDurationMs = 3_000L,
            quietAfterMs = 5_000L,
            alertCooldownMs = 30_000L,
        )
        val tabs = listOf("main", "build")

        assertTrue(
            tracker.evaluate(
                mapOf("build" to TabActivitySignals(lastOutputAtMs = 1_000L)),
                tabs,
                foreground = false,
                enabled = true,
                nowMs = 1_500L,
            ).isEmpty(),
        )
        assertTrue(
            tracker.evaluate(
                mapOf("build" to TabActivitySignals(lastOutputAtMs = 1_000L)),
                tabs,
                foreground = false,
                enabled = true,
                nowMs = 7_000L,
            ).isEmpty(),
        )

        assertTrue(
            tracker.evaluate(
                mapOf("build" to TabActivitySignals(lastOutputAtMs = 10_000L)),
                tabs,
                foreground = true,
                enabled = true,
                nowMs = 10_500L,
            ).isEmpty(),
        )
        assertTrue(
            tracker.evaluate(
                mapOf("build" to TabActivitySignals(lastOutputAtMs = 13_500L)),
                tabs,
                foreground = false,
                enabled = true,
                nowMs = 14_000L,
            ).isEmpty(),
        )
        val alerted = tracker.evaluate(
            mapOf("build" to TabActivitySignals(lastOutputAtMs = 13_500L)),
            tabs,
            foreground = false,
            enabled = true,
            nowMs = 19_000L,
        )
        assertEquals(listOf("build"), alerted)

        assertTrue(
            tracker.evaluate(
                mapOf("build" to TabActivitySignals(lastOutputAtMs = 20_000L)),
                tabs,
                foreground = false,
                enabled = true,
                nowMs = 20_500L,
            ).isEmpty(),
        )
        assertTrue(
            tracker.evaluate(
                mapOf("build" to TabActivitySignals(lastOutputAtMs = 24_000L)),
                tabs,
                foreground = false,
                enabled = true,
                nowMs = 24_500L,
            ).isEmpty(),
        )
        assertTrue(
            tracker.evaluate(
                mapOf("build" to TabActivitySignals(lastOutputAtMs = 24_000L)),
                tabs,
                foreground = false,
                enabled = true,
                nowMs = 30_000L,
            ).isEmpty(),
        )
    }

    @Test
    fun tabDoneAlertTrackerSkipsWaitingForegroundAndDisabled() {
        val tracker = TabDoneAlertTracker(3_000L, 5_000L, 30_000L)
        val tabs = listOf("agent")

        tracker.evaluate(
            mapOf("agent" to TabActivitySignals(lastOutputAtMs = 1_000L)),
            tabs,
            foreground = false,
            enabled = true,
            nowMs = 1_200L,
        )
        tracker.evaluate(
            mapOf("agent" to TabActivitySignals(lastOutputAtMs = 4_500L)),
            tabs,
            foreground = false,
            enabled = true,
            nowMs = 5_000L,
        )
        assertFalse(
            tracker.evaluate(
                mapOf(
                    "agent" to TabActivitySignals(
                        lastOutputAtMs = 4_500L,
                        attentionAtMs = 5_500L,
                    ),
                ),
                tabs,
                foreground = false,
                enabled = true,
                nowMs = 10_000L,
            ).isNotEmpty(),
        )

        tracker.evaluate(
            mapOf("agent" to TabActivitySignals(lastOutputAtMs = 20_000L)),
            tabs,
            foreground = true,
            enabled = true,
            nowMs = 20_200L,
        )
        tracker.evaluate(
            mapOf("agent" to TabActivitySignals(lastOutputAtMs = 24_000L)),
            tabs,
            foreground = true,
            enabled = true,
            nowMs = 24_500L,
        )
        assertTrue(
            tracker.evaluate(
                mapOf("agent" to TabActivitySignals(lastOutputAtMs = 24_000L)),
                tabs,
                foreground = true,
                enabled = true,
                nowMs = 30_000L,
            ).isEmpty(),
        )
        assertTrue(
            tracker.evaluate(
                mapOf("agent" to TabActivitySignals(lastOutputAtMs = 24_000L)),
                tabs,
                foreground = false,
                enabled = true,
                nowMs = 31_000L,
            ).isEmpty(),
        )

        val interactive = TabDoneAlertTracker(3_000L, 5_000L, 30_000L)
        assertTrue(
            interactive.evaluate(
                mapOf("agent" to TabActivitySignals(lastOutputAtMs = 1_000L)),
                tabs,
                foreground = true,
                enabled = true,
                nowMs = 1_200L,
            ).isEmpty(),
        )
        assertTrue(
            interactive.evaluate(
                mapOf("agent" to TabActivitySignals(lastOutputAtMs = 4_500L)),
                tabs,
                foreground = true,
                enabled = true,
                nowMs = 4_600L,
            ).isEmpty(),
        )
        assertTrue(
            interactive.evaluate(
                mapOf("agent" to TabActivitySignals(lastOutputAtMs = 4_500L)),
                tabs,
                foreground = false,
                enabled = true,
                nowMs = 5_000L,
            ).isEmpty(),
        )
        assertTrue(
            interactive.evaluate(
                mapOf("agent" to TabActivitySignals(lastOutputAtMs = 4_500L)),
                tabs,
                foreground = false,
                enabled = true,
                nowMs = 10_000L,
            ).isEmpty(),
        )
    }
}
