// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0
package dev.nonbiri.pockd

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Test
import dev.nonbiri.pockd.service.TabActivity
import dev.nonbiri.pockd.service.TabActivitySignals
import dev.nonbiri.pockd.service.TabActivityState

class TabActivityStateTest {
    private val window = TabActivityState.WORKING_WINDOW_MS

    @Test
    fun aFreshTabIsIdle() {
        assertEquals(TabActivity.IDLE, TabActivityState.classify(TabActivitySignals(), 0L))
        assertEquals(
            TabActivity.IDLE,
            TabActivityState.classify(TabActivitySignals(), Long.MAX_VALUE / 2),
        )
    }

    @Test
    fun idleBecomesWorkingOnPtyOutput() {
        val signals = TabActivityState.onOutput(TabActivitySignals(), 1_000L)
        assertEquals(TabActivity.WORKING, TabActivityState.classify(signals, 1_000L))
        assertEquals(TabActivity.WORKING, TabActivityState.classify(signals, 1_000L + window - 1L))
    }

    @Test
    fun workingDecaysToIdleAfterTheInactivityWindow() {
        val signals = TabActivityState.onOutput(TabActivitySignals(), 1_000L)
        assertEquals(TabActivity.IDLE, TabActivityState.classify(signals, 1_000L + window))
        assertEquals(TabActivity.IDLE, TabActivityState.classify(signals, 1_000L + window * 10L))
    }

    @Test
    fun laterOutputExtendsTheWorkingWindow() {
        var signals = TabActivityState.onOutput(TabActivitySignals(), 1_000L)
        signals = TabActivityState.onOutput(signals, 4_000L)
        assertEquals(4_000L, signals.lastOutputAtMs)
        assertEquals(TabActivity.WORKING, TabActivityState.classify(signals, 5_000L))
    }

    @Test
    fun outOfOrderOutputNeverRewindsTheClock() {
        val signals = TabActivityState.onOutput(TabActivitySignals(), 4_000L)
        assertSame(signals, TabActivityState.onOutput(signals, 1_000L))
        assertSame(signals, TabActivityState.onOutput(signals, 4_000L))
    }

    @Test
    fun anyStateBecomesWaitingOnAnAttentionEvent() {
        val idle = TabActivityState.onAttention(TabActivitySignals(), 2_000L)
        assertEquals(TabActivity.WAITING, TabActivityState.classify(idle, 2_000L))

        val working = TabActivityState.onAttention(
            TabActivityState.onOutput(TabActivitySignals(), 2_000L),
            2_100L,
        )
        assertEquals(TabActivity.WAITING, TabActivityState.classify(working, 2_200L))
    }

    @Test
    fun waitingOutranksWorkingAndSurvivesFurtherOutput() {
        var signals = TabActivityState.onAttention(TabActivitySignals(), 2_000L)
        signals = TabActivityState.onOutput(signals, 2_500L)
        assertEquals(TabActivity.WAITING, TabActivityState.classify(signals, 2_600L))
    }

    @Test
    fun waitingClearsOnFocusOrInputAndFallsBackToWorking() {
        var signals = TabActivityState.onOutput(TabActivitySignals(), 2_000L)
        signals = TabActivityState.onAttention(signals, 2_100L)
        assertEquals(TabActivity.WAITING, TabActivityState.classify(signals, 2_200L))
        signals = TabActivityState.onCleared(signals, 2_300L)
        assertEquals(TabActivity.WORKING, TabActivityState.classify(signals, 2_300L))
    }

    @Test
    fun waitingClearsToIdleWhenTheOutputWindowHasPassed() {
        var signals = TabActivityState.onOutput(TabActivitySignals(), 1_000L)
        signals = TabActivityState.onAttention(signals, 20_000L)
        signals = TabActivityState.onCleared(signals, 20_100L)
        assertEquals(TabActivity.IDLE, TabActivityState.classify(signals, 20_100L))
    }

    @Test
    fun clearingAnUnansweredTabIsANoOp() {
        val signals = TabActivityState.onOutput(TabActivitySignals(), 1_000L)
        assertSame(signals, TabActivityState.onCleared(signals, 2_000L))
    }

    @Test
    fun aStaleClearCannotSwallowALaterAttention() {
        var signals = TabActivityState.onAttention(TabActivitySignals(), 5_000L)
        signals = TabActivityState.onCleared(signals, 1_000L)
        assertEquals(TabActivity.IDLE, TabActivityState.classify(signals, 5_100L))
        assertEquals(5_000L, signals.clearedAtMs)
    }

    @Test
    fun attentionIsNotRaisedTwiceWhileAlreadyWaiting() {
        val first = TabActivityState.onAttention(TabActivitySignals(), 5_000L)
        assertSame(first, TabActivityState.onAttention(first, 9_000L))
        assertEquals(5_000L, first.attentionAtMs)
    }

    @Test
    fun attentionCanBeRaisedAgainAfterItWasCleared() {
        var signals = TabActivityState.onAttention(TabActivitySignals(), 5_000L)
        signals = TabActivityState.onCleared(signals, 6_000L)
        signals = TabActivityState.onAttention(signals, 7_000L)
        assertEquals(TabActivity.WAITING, TabActivityState.classify(signals, 7_000L))
    }

    @Test
    fun updateIsKeyedPerSessionAndSkipsNoOpWrites() {
        val empty = emptyMap<String, TabActivitySignals>()
        val first = TabActivityState.update(empty, "main") {
            TabActivityState.onOutput(it, 1_000L)
        }
        assertEquals(setOf("main"), first.keys)
        val second = TabActivityState.update(first, "kit-codex") {
            TabActivityState.onOutput(it, 1_500L)
        }
        assertEquals(setOf("main", "kit-codex"), second.keys)
        assertEquals(TabActivity.WORKING, TabActivityState.classify(second["kit-codex"]!!, 1_500L))
        assertSame(second, TabActivityState.update(second, "main") { it })
        assertSame(second, TabActivityState.update(second, "") { TabActivitySignals() })
    }

    @Test
    fun retainDropsClosedSessionsOnly() {
        var map = TabActivityState.update(emptyMap(), "main") {
            TabActivityState.onOutput(it, 1_000L)
        }
        map = TabActivityState.update(map, "kit-codex") { TabActivityState.onOutput(it, 1_000L) }
        assertSame(map, TabActivityState.retain(map, listOf("main", "kit-codex", "tab2")))
        assertEquals(setOf("main"), TabActivityState.retain(map, listOf("main")).keys)
        assertTrue(TabActivityState.retain(map, emptyList()).isEmpty())
        assertTrue(TabActivityState.retain(emptyMap(), listOf("main")).isEmpty())
    }

    @Test
    fun attentionGoesToTheMostRecentlyActiveTab() {
        var map = TabActivityState.update(emptyMap(), "main") {
            TabActivityState.onOutput(it, 1_000L)
        }
        map = TabActivityState.update(map, "kit-codex") { TabActivityState.onOutput(it, 9_000L) }
        assertEquals(
            "kit-codex",
            TabActivityState.attentionTarget(map, listOf("main", "kit-codex"), "main"),
        )
    }

    @Test
    fun attentionFallsBackToTheAttachedTabWhenNothingHasRunYet() {
        assertEquals(
            "main",
            TabActivityState.attentionTarget(emptyMap(), listOf("main", "work"), "main"),
        )
        assertEquals(
            "main",
            TabActivityState.attentionTarget(emptyMap(), listOf("main", "work"), "gone"),
        )
        assertEquals("solo", TabActivityState.attentionTarget(emptyMap(), emptyList(), "solo"))
        assertNull(TabActivityState.attentionTarget(emptyMap(), emptyList(), ""))
    }

    @Test
    fun attentionIgnoresTabsThatAreNoLongerOpen() {
        val map = TabActivityState.update(emptyMap(), "closed") {
            TabActivityState.onOutput(it, 9_000L)
        }
        assertEquals("main", TabActivityState.attentionTarget(map, listOf("main"), "main"))
    }

    @Test
    fun theAskSessionWinsOverTheBusiestTab() {
        val map = TabActivityState.update(emptyMap(), "main") {
            TabActivityState.onOutput(it, 9_000L)
        }
        assertEquals(
            "work",
            TabActivityState.attentionTarget(map, listOf("main", "work"), "main", "work"),
        )
        assertEquals(
            "work",
            TabActivityState.attentionTarget(emptyMap(), listOf("main", "work"), "main", "work"),
        )
    }

    @Test
    fun anAskSessionThatIsNotOpenFallsBackToTheHeuristic() {
        val map = TabActivityState.update(emptyMap(), "main") {
            TabActivityState.onOutput(it, 9_000L)
        }
        assertEquals(
            "main",
            TabActivityState.attentionTarget(map, listOf("main"), "main", "vanished"),
        )
        assertEquals(
            "vanished",
            TabActivityState.attentionTarget(emptyMap(), emptyList(), "", "vanished"),
        )
    }

    @Test
    fun backgroundTabActivityTurnsOnTheWorkingDot() {
        val wallClock = 1_800_000_000_000L
        val monotonic = 5_000_000L
        val map = TabActivityState.applyActivity(
            emptyMap(),
            mapOf(
                "busy" to (wallClock - 1_000L) / 1000L,
                "quiet" to (wallClock - 90_000L) / 1000L,
                "unknown" to 0L,
            ),
            wallClock,
            monotonic,
        )
        assertEquals(
            TabActivity.WORKING,
            TabActivityState.classify(map.getValue("busy"), monotonic),
        )
        assertEquals(
            TabActivity.IDLE,
            TabActivityState.classify(map.getValue("quiet"), monotonic),
        )
        assertNull(map["unknown"])
    }

    @Test
    fun aStaleOrSkewedActivityStampIsHandledSafely() {
        val wallClock = 1_800_000_000_000L
        val monotonic = 5_000_000L
        assertNull(TabActivityState.monotonicFromEpochSeconds(0L, wallClock, monotonic))
        assertNull(TabActivityState.monotonicFromEpochSeconds(-7L, wallClock, monotonic))
        assertNull(
            TabActivityState.monotonicFromEpochSeconds(
                (wallClock - TabActivityState.MAX_ACTIVITY_AGE_MS - 1_000L) / 1000L,
                wallClock,
                monotonic,
            ),
        )
        assertEquals(
            monotonic,
            TabActivityState.monotonicFromEpochSeconds(
                (wallClock + 60_000L) / 1000L,
                wallClock,
                monotonic,
            ),
        )
    }

    @Test
    fun theLiveAttachStreamAlwaysWinsOverAnOlderActivityStamp() {
        val wallClock = 1_800_000_000_000L
        val monotonic = 5_000_000L
        var map = TabActivityState.update(emptyMap(), "main") {
            TabActivityState.onOutput(it, monotonic)
        }
        map = TabActivityState.applyActivity(
            map,
            mapOf("main" to (wallClock - 30_000L) / 1000L),
            wallClock,
            monotonic,
        )
        assertEquals(monotonic, map.getValue("main").lastOutputAtMs)
    }

    @Test
    fun aKeystrokeCannotClearAnUnansweredPromptOnceItIsReasserted() {
        var signals = TabActivityState.onAttention(TabActivitySignals(), 1_000L)
        assertEquals(TabActivity.WAITING, TabActivityState.classify(signals, 1_000L))
        signals = TabActivityState.onCleared(signals, 2_000L)
        assertEquals(TabActivity.IDLE, TabActivityState.classify(signals, 2_000L))
        val reasserted = TabActivityState
            .reassert(mapOf("work" to signals), "work", 2_100L)
            .getValue("work")
        assertEquals(TabActivity.WAITING, TabActivityState.classify(reasserted, 2_100L))
    }

    @Test
    fun reassertLeavesAnAlreadyWaitingTabUntouched() {
        val waiting = TabActivityState.onAttention(TabActivitySignals(), 1_000L)
        val map = mapOf("work" to waiting)
        assertSame(map, TabActivityState.reassert(map, "work", 5_000L))
        assertSame(map, TabActivityState.reassert(map, "", 5_000L))
    }
}
