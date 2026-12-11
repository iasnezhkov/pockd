// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0
package dev.nonbiri.pockd

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import dev.nonbiri.pockd.protocol.DaemonStatus
import dev.nonbiri.pockd.service.BatteryFloor
import dev.nonbiri.pockd.service.BatteryReading
import dev.nonbiri.pockd.service.GuardState
import dev.nonbiri.pockd.service.GuardTrip
import dev.nonbiri.pockd.service.KeepAwakeMode
import dev.nonbiri.pockd.service.KeepAwakeTimeout
import dev.nonbiri.pockd.service.LinuxState
import dev.nonbiri.pockd.service.WakeLockPolicy

class WakeLockPolicyTest {
    private fun state(
        paired: Boolean = true,
        reachable: Boolean = true,
        daemonState: String = DaemonStatus.STATE_RUNNING,
        keepAwake: Boolean = true,
    ): LinuxState = LinuxState(
        paired = paired,
        reachable = reachable,
        status = DaemonStatus.UNKNOWN.copy(state = daemonState),
        keepAwake = keepAwake,
    )

    @Test
    fun holdsTheLockOnlyWhenThePairedDaemonRunsAndAsksForIt() {
        assertTrue(WakeLockPolicy.desired(state()))
        assertTrue(WakeLockPolicy.desired(state(daemonState = DaemonStatus.STATE_HOST_PTY)))
    }

    @Test
    fun releasesTheLockWhenTheDaemonIsNotAskingForIt() {
        assertFalse(WakeLockPolicy.desired(state(keepAwake = false)))
    }

    @Test
    fun releasesTheLockWhenUnpaired() {
        assertFalse(WakeLockPolicy.desired(state(paired = false)))
    }

    @Test
    fun releasesTheLockWhenUnreachable() {
        assertFalse(WakeLockPolicy.desired(state(reachable = false)))
    }

    @Test
    fun releasesTheLockWheneverTheContainerIsNotRunning() {
        for (daemonState in listOf(
            DaemonStatus.STATE_STOPPED,
            DaemonStatus.STATE_STARTING,
            DaemonStatus.STATE_STOPPING,
        )) {
            assertFalse(daemonState, WakeLockPolicy.desired(state(daemonState = daemonState)))
        }
    }

    @Test
    fun theDefaultStateNeverHoldsTheLock() {
        assertFalse(WakeLockPolicy.desired(LinuxState()))
    }

    @Test
    fun followsAFullPairStartStopForgetCycle() {
        var current = LinuxState()
        assertFalse(WakeLockPolicy.desired(current))
        current = current.copy(paired = true, reachable = true)
        assertFalse(WakeLockPolicy.desired(current))
        current = current.copy(status = DaemonStatus.UNKNOWN.copy(state = DaemonStatus.STATE_RUNNING))
        assertFalse(WakeLockPolicy.desired(current))
        current = current.copy(keepAwake = true)
        assertTrue(WakeLockPolicy.desired(current))
        current = current.copy(status = current.status.copy(state = DaemonStatus.STATE_STOPPED))
        assertFalse(WakeLockPolicy.desired(current))
        current = current.copy(status = current.status.copy(state = DaemonStatus.STATE_RUNNING))
        assertTrue(WakeLockPolicy.desired(current))
        current = current.copy(reachable = false)
        assertFalse(WakeLockPolicy.desired(current))
        current = current.copy(reachable = true)
        assertTrue(WakeLockPolicy.desired(current))
        current = current.copy(paired = false, keepAwake = false, reachable = false)
        assertFalse(WakeLockPolicy.desired(current))
    }

    @Test
    fun parsesAStickyBatteryIntentIntoAPercentage() {
        val reading = WakeLockPolicy.reading(level = 43, scale = 100, plugged = 0, status = 3)
        assertEquals(43, reading.percent)
        assertTrue(reading.known)
        assertFalse(reading.charging)
    }

    @Test
    fun treatsAnUnknownScaleAsUnknown() {
        assertFalse(WakeLockPolicy.reading(43, 0, 0, 3).known)
        assertFalse(WakeLockPolicy.reading(43, -1, 0, 3).known)
        assertFalse(WakeLockPolicy.reading(-1, 100, 0, 3).known)
        assertEquals(-1, WakeLockPolicy.reading(43, 0, 0, 3).percent)
    }

    @Test
    fun scalesANonHundredScale() {
        assertEquals(25, WakeLockPolicy.reading(50, 200, 0, 3).percent)
        assertEquals(100, WakeLockPolicy.reading(400, 200, 0, 3).percent)
    }

    @Test
    fun treatsAMissingPluggedExtraAsNotDischarging() {
        val reading = WakeLockPolicy.reading(level = 10, scale = 100, plugged = -1, status = 0)
        assertFalse(reading.known)
        assertEquals(10, reading.percent)
        assertFalse(WakeLockPolicy.belowFloor(reading, BatteryFloor.P15))
    }

    @Test
    fun treatsChargingStatusWithoutPluggedAsCharging() {
        assertTrue(
            WakeLockPolicy.reading(10, 100, 0, WakeLockPolicy.BATTERY_STATUS_CHARGING).charging,
        )
        assertTrue(WakeLockPolicy.reading(10, 100, 0, WakeLockPolicy.BATTERY_STATUS_FULL).charging)
    }

    @Test
    fun doesNotCutOffWhileCharging() {
        val charging = BatteryReading(percent = 5, charging = true, known = true)
        assertFalse(WakeLockPolicy.belowFloor(charging, BatteryFloor.P15))
    }

    @Test
    fun cutsOffBelowTheFloorWhileDischarging() {
        fun at(percent: Int) = BatteryReading(percent, charging = false, known = true)
        assertTrue(WakeLockPolicy.belowFloor(at(14), BatteryFloor.P15))
        assertFalse(WakeLockPolicy.belowFloor(at(15), BatteryFloor.P15))
        assertFalse(WakeLockPolicy.belowFloor(at(16), BatteryFloor.P15))
    }

    @Test
    fun aDisabledFloorNeverCutsOff() {
        val critical = BatteryReading(percent = 1, charging = false, known = true)
        assertFalse(WakeLockPolicy.belowFloor(critical, BatteryFloor.OFF))
    }

    @Test
    fun holdsWhenNoGuardIsConfigured() {
        val plan = WakeLockPolicy.evaluate(
            state = state(),
            timeout = KeepAwakeTimeout.OFF,
            floor = BatteryFloor.OFF,
            guard = WakeLockPolicy.arm(GUARD_T0),
            reading = BatteryReading(80, charging = false, known = true),
            nowElapsedMs = GUARD_T0,
        )
        assertTrue(plan.hold)
        assertEquals(GuardTrip.NONE, plan.fired)
        assertEquals(-1L, plan.remainingMs)
    }

    @Test
    fun releasesExactlyAtTheTimeoutDeadline() {
        val guard = WakeLockPolicy.arm(GUARD_T0)
        val before = WakeLockPolicy.evaluate(
            state(), KeepAwakeTimeout.H1, BatteryFloor.OFF, guard, FULL, GUARD_T0 + 59 * MINUTE,
        )
        assertTrue(before.hold)
        assertEquals(MINUTE, before.remainingMs)
        val atDeadline = WakeLockPolicy.evaluate(
            state(), KeepAwakeTimeout.H1, BatteryFloor.OFF, guard, FULL, GUARD_T0 + 60 * MINUTE,
        )
        assertFalse(atDeadline.hold)
        assertEquals(GuardTrip.TIMEOUT, atDeadline.fired)
        assertEquals(0L, atDeadline.remainingMs)
    }

    @Test
    fun reportsShrinkingRemainingTime() {
        val plan = WakeLockPolicy.evaluate(
            state(),
            KeepAwakeTimeout.H2,
            BatteryFloor.OFF,
            WakeLockPolicy.arm(GUARD_T0),
            FULL,
            GUARD_T0 + 30 * MINUTE,
        )
        assertTrue(plan.hold)
        assertEquals(90 * MINUTE, plan.remainingMs)
        assertEquals(90, WakeLockPolicy.remainingMinutes(plan.remainingMs))
    }

    @Test
    fun lowBatteryWinsOverAnUnexpiredTimeout() {
        val plan = WakeLockPolicy.evaluate(
            state(),
            KeepAwakeTimeout.H4,
            BatteryFloor.P15,
            WakeLockPolicy.arm(GUARD_T0),
            BatteryReading(12, charging = false, known = true),
            GUARD_T0 + MINUTE,
        )
        assertFalse(plan.hold)
        assertEquals(GuardTrip.LOW_BATTERY, plan.fired)
    }

    @Test
    fun aLatchedGuardKeepsTheLockReleasedEvenAtFullBattery() {
        val latched = WakeLockPolicy.arm(GUARD_T0).copy(
            trip = GuardTrip.LOW_BATTERY,
            trippedAtPercent = 14,
        )
        val plan = WakeLockPolicy.evaluate(
            state(),
            KeepAwakeTimeout.OFF,
            BatteryFloor.P15,
            latched,
            BatteryReading(100, charging = true, known = true),
            GUARD_T0 + 10 * MINUTE,
        )
        assertFalse(plan.hold)
        assertEquals(GuardTrip.NONE, plan.fired)
        assertEquals(-1L, plan.remainingMs)
    }

    @Test
    fun rearmingClearsTheLatchAndRestartsTheClock() {
        val latched = WakeLockPolicy.arm(GUARD_T0).copy(trip = GuardTrip.TIMEOUT)
        val rearmed = WakeLockPolicy.arm(GUARD_T0 + 3 * HOUR)
        assertEquals(GuardTrip.NONE, rearmed.trip)
        assertEquals(-1, rearmed.trippedAtPercent)
        assertEquals(0, rearmed.refusals)
        assertFalse(latched.trip == rearmed.trip)
        val plan = WakeLockPolicy.evaluate(
            state(), KeepAwakeTimeout.H1, BatteryFloor.OFF, rearmed, FULL, GUARD_T0 + 3 * HOUR,
        )
        assertTrue(plan.hold)
        assertEquals(60 * MINUTE, plan.remainingMs)
    }

    @Test
    fun selfRearmsOnlyAboveTheFloorPlusHysteresis() {
        val latched = WakeLockPolicy.arm(GUARD_T0).copy(trip = GuardTrip.LOW_BATTERY)
        assertFalse(
            WakeLockPolicy.selfRearmable(
                latched,
                BatteryReading(17, charging = true, known = true),
                BatteryFloor.P15,
            ),
        )
        assertTrue(
            WakeLockPolicy.selfRearmable(
                latched,
                BatteryReading(18, charging = true, known = true),
                BatteryFloor.P15,
            ),
        )
        assertFalse(
            WakeLockPolicy.selfRearmable(
                latched,
                BatteryReading(50, charging = false, known = true),
                BatteryFloor.P15,
            ),
        )
    }

    @Test
    fun selfRearmDoesNotApplyToATimeoutLatch() {
        val latched = WakeLockPolicy.arm(GUARD_T0).copy(trip = GuardTrip.TIMEOUT)
        assertFalse(
            WakeLockPolicy.selfRearmable(
                latched,
                BatteryReading(100, charging = true, known = true),
                BatteryFloor.P15,
            ),
        )
    }

    @Test
    fun doesNotTripWhenTheContainerIsNotRunning() {
        val plan = WakeLockPolicy.evaluate(
            state(daemonState = DaemonStatus.STATE_STOPPED),
            KeepAwakeTimeout.M30,
            BatteryFloor.P20,
            WakeLockPolicy.arm(GUARD_T0),
            BatteryReading(2, charging = false, known = true),
            GUARD_T0 + HOUR,
        )
        assertFalse(plan.hold)
        assertEquals(GuardTrip.NONE, plan.fired)
    }

    @Test
    fun anUnarmedGuardHasNoDeadline() {
        assertEquals(-1L, WakeLockPolicy.deadlineMs(0L, KeepAwakeTimeout.H2))
        assertEquals(-1L, WakeLockPolicy.deadlineMs(GUARD_T0, KeepAwakeTimeout.OFF))
        assertEquals(-1L, WakeLockPolicy.remainingMinutes(-1L).toLong())
    }

    @Test
    fun survivesAnElapsedRealtimeValueNearLongMax() {
        val armedAt = Long.MAX_VALUE - HOUR
        val guard = GuardState(armedAtElapsedMs = armedAt, leaseExpiresElapsedMs = Long.MAX_VALUE)
        assertEquals(Long.MAX_VALUE, WakeLockPolicy.deadlineMs(armedAt, KeepAwakeTimeout.H4))
        assertEquals(armedAt + WakeLockPolicy.LEASE_MS, WakeLockPolicy.leaseDeadlineMs(armedAt))
        assertEquals(Long.MAX_VALUE, WakeLockPolicy.leaseDeadlineMs(Long.MAX_VALUE - 1L))
        val plan = WakeLockPolicy.evaluate(
            state(), KeepAwakeTimeout.H4, BatteryFloor.P15, guard, FULL, armedAt,
        )
        assertTrue(plan.hold)
        assertEquals(HOUR, plan.remainingMs)
    }

    @Test
    fun formatsRemainingTimeRoundingUp() {
        assertEquals(0 to 2, WakeLockPolicy.formatRemaining(61_000L))
        assertEquals(2 to 1, WakeLockPolicy.formatRemaining(7_260_000L))
        assertEquals(0 to 0, WakeLockPolicy.formatRemaining(0L))
        assertEquals(0 to 0, WakeLockPolicy.formatRemaining(-5L))
        assertEquals(1 to 0, WakeLockPolicy.formatRemaining(HOUR))
    }

    @Test
    fun rateLimitsTheRefusalEchoAndThenStopsEntirely() {
        var guard = WakeLockPolicy.arm(GUARD_T0).copy(trip = GuardTrip.LOW_BATTERY)
        val running = state()
        val blockedPlan = WakeLockPolicy.evaluate(
            running,
            KeepAwakeTimeout.OFF,
            BatteryFloor.P15,
            guard,
            BatteryReading(12, charging = false, known = true),
            GUARD_T0,
        )
        assertTrue(WakeLockPolicy.blocked(running, guard, blockedPlan))
        assertTrue(WakeLockPolicy.shouldEchoRefusal(guard, GUARD_T0))
        guard = WakeLockPolicy.noteRefusal(guard, GUARD_T0)
        assertFalse(WakeLockPolicy.shouldEchoRefusal(guard, GUARD_T0 + 30_000L))
        assertTrue(WakeLockPolicy.shouldEchoRefusal(guard, GUARD_T0 + 60_000L))
        guard = WakeLockPolicy.noteRefusal(guard, GUARD_T0 + 60_000L)
        guard = WakeLockPolicy.noteRefusal(guard, GUARD_T0 + 120_000L)
        assertEquals(WakeLockPolicy.MAX_REFUSAL_ECHOES, guard.refusals)
        assertFalse(WakeLockPolicy.shouldEchoRefusal(guard, GUARD_T0 + 10 * HOUR))
        assertFalse(WakeLockPolicy.blocked(state(keepAwake = false), guard, blockedPlan))
    }

    @Test
    fun renewsTheHardLeaseOneTickBeforeItExpires() {
        val guard = WakeLockPolicy.arm(GUARD_T0)
        assertEquals(GUARD_T0 + WakeLockPolicy.LEASE_MS, guard.leaseExpiresElapsedMs)
        assertFalse(WakeLockPolicy.leaseDueForRenewal(guard, GUARD_T0))
        assertFalse(
            WakeLockPolicy.leaseDueForRenewal(
                guard,
                GUARD_T0 + WakeLockPolicy.LEASE_MS - WakeLockPolicy.TICK_MS - 1L,
            ),
        )
        assertTrue(
            WakeLockPolicy.leaseDueForRenewal(
                guard,
                GUARD_T0 + WakeLockPolicy.LEASE_MS - WakeLockPolicy.TICK_MS,
            ),
        )
        assertTrue(WakeLockPolicy.leaseDueForRenewal(GuardState(), GUARD_T0))
    }

    @Test
    fun roundTripsTheStoredGuardPreferences() {
        for (timeout in KeepAwakeTimeout.entries) {
            assertEquals(timeout, WakeLockPolicy.timeoutFromMinutes(timeout.minutes))
        }
        for (floor in BatteryFloor.entries) {
            assertEquals(floor, WakeLockPolicy.floorFromPercent(floor.percent))
        }
        assertEquals(KeepAwakeTimeout.OFF, WakeLockPolicy.timeoutFromMinutes(7))
        assertEquals(BatteryFloor.P15, WakeLockPolicy.floorFromPercent(77))
    }

    @Test
    fun followsAFullArmTripRearmCycle() {
        val running = state()
        var guard = WakeLockPolicy.arm(GUARD_T0)
        var reading = BatteryReading(80, charging = false, known = true)

        var plan = WakeLockPolicy.evaluate(
            running, KeepAwakeTimeout.H1, BatteryFloor.P15, guard, reading, GUARD_T0,
        )
        assertTrue(plan.hold)

        reading = BatteryReading(14, charging = false, known = true)
        plan = WakeLockPolicy.evaluate(
            running, KeepAwakeTimeout.H1, BatteryFloor.P15, guard, reading, GUARD_T0 + 5 * MINUTE,
        )
        assertEquals(GuardTrip.LOW_BATTERY, plan.fired)
        guard = guard.copy(trip = plan.fired, trippedAtPercent = reading.percent)

        plan = WakeLockPolicy.evaluate(
            running, KeepAwakeTimeout.H1, BatteryFloor.P15, guard, reading, GUARD_T0 + 6 * MINUTE,
        )
        assertFalse(plan.hold)
        assertEquals(GuardTrip.NONE, plan.fired)

        guard = WakeLockPolicy.arm(GUARD_T0 + 7 * MINUTE)
        plan = WakeLockPolicy.evaluate(
            running, KeepAwakeTimeout.H1, BatteryFloor.OFF, guard, reading, GUARD_T0 + 7 * MINUTE,
        )
        assertTrue(plan.hold)
        assertEquals(60 * MINUTE, plan.remainingMs)

        plan = WakeLockPolicy.evaluate(
            running, KeepAwakeTimeout.H1, BatteryFloor.OFF, guard, reading, GUARD_T0 + 67 * MINUTE,
        )
        assertEquals(GuardTrip.TIMEOUT, plan.fired)
        guard = guard.copy(trip = plan.fired, trippedAtPercent = reading.percent)

        reading = BatteryReading(90, charging = true, known = true)
        assertFalse(WakeLockPolicy.selfRearmable(guard, reading, BatteryFloor.P15))
        plan = WakeLockPolicy.evaluate(
            running, KeepAwakeTimeout.H1, BatteryFloor.P15, guard, reading, GUARD_T0 + 2 * HOUR,
        )
        assertFalse(plan.hold)
        assertEquals(GuardTrip.TIMEOUT, guard.trip)
    }

    @Test
    fun aKeepAwakeOffOnLoopCannotRefreshTheAutoTimeoutWindow() {
        val running = state()
        var guard = WakeLockPolicy.arm(GUARD_T0)
        val armedAt = guard.armedAtElapsedMs
        var now = GUARD_T0
        repeat(40) {
            now += MINUTE
            guard = WakeLockPolicy.relax(guard)
            assertEquals(armedAt, guard.armedAtElapsedMs)
            now += MINUTE
            if (guard.armedAtElapsedMs == 0L) {
                guard = WakeLockPolicy.arm(now)
            }
            assertEquals(armedAt, guard.armedAtElapsedMs)
        }
        val plan = WakeLockPolicy.evaluate(
            running, KeepAwakeTimeout.M30, BatteryFloor.OFF, guard, FULL, now,
        )
        assertEquals(GuardTrip.TIMEOUT, plan.fired)
        assertFalse(plan.hold)
    }

    @Test
    fun relaxKeepsTheArmClockAndTheLatchWhileClearingTheLeaseBookkeeping() {
        val guard = GuardState(
            armedAtElapsedMs = GUARD_T0,
            leaseExpiresElapsedMs = GUARD_T0 + WakeLockPolicy.LEASE_MS,
            trip = GuardTrip.LOW_BATTERY,
            trippedAtPercent = 9,
            refusals = 2,
            lastRefusalElapsedMs = GUARD_T0 + MINUTE,
        )
        val relaxed = WakeLockPolicy.relax(guard)
        assertEquals(GUARD_T0, relaxed.armedAtElapsedMs)
        assertEquals(GuardTrip.LOW_BATTERY, relaxed.trip)
        assertEquals(9, relaxed.trippedAtPercent)
        assertEquals(0L, relaxed.leaseExpiresElapsedMs)
        assertEquals(0, relaxed.refusals)
        assertEquals(0L, relaxed.lastRefusalElapsedMs)
    }

    @Test
    fun aProcessRestartWithinTheSameBootKeepsTheArmClock() {
        val armedAt = GUARD_T0
        val boot = WakeLockPolicy.bootMarkerMs(WALL_T0, armedAt)
        val later = armedAt + 20 * MINUTE
        val restored = WakeLockPolicy.restore(armedAt, boot, later, WALL_T0 + 20 * MINUTE)
        assertEquals(armedAt, restored.armedAtElapsedMs)
        assertEquals(GuardTrip.NONE, restored.trip)
        val plan = WakeLockPolicy.evaluate(
            state(), KeepAwakeTimeout.M30, BatteryFloor.OFF, restored, FULL, later,
        )
        assertTrue(plan.hold)
        assertEquals(10 * MINUTE, plan.remainingMs)
        assertEquals(
            GuardTrip.TIMEOUT,
            WakeLockPolicy.evaluate(
                state(), KeepAwakeTimeout.M30, BatteryFloor.OFF, restored, FULL,
                armedAt + 31 * MINUTE,
            ).fired,
        )
    }

    @Test
    fun aRebootDropsTheStoredArmClockInsteadOfTrippingImmediately() {
        val boot = WakeLockPolicy.bootMarkerMs(WALL_T0, GUARD_T0)
        assertEquals(0L, WakeLockPolicy.restoreArmedAt(GUARD_T0, boot, 5_000L, WALL_T0 + HOUR))
        assertEquals(
            0L,
            WakeLockPolicy.restoreArmedAt(GUARD_T0, boot, GUARD_T0 + HOUR, WALL_T0 + 2 * HOUR),
        )
        assertEquals(0L, WakeLockPolicy.restoreArmedAt(0L, boot, GUARD_T0, WALL_T0))
        assertEquals(0L, WakeLockPolicy.restoreArmedAt(-5L, boot, GUARD_T0, WALL_T0))
        assertEquals(GuardState(), WakeLockPolicy.restore(GUARD_T0, boot, 5_000L, WALL_T0 + HOUR))
    }

    @Test
    fun aLowBatteryLatchNeverSelfRearmsWhenTheCutoffIsOff() {
        val latched = GuardState(armedAtElapsedMs = GUARD_T0, trip = GuardTrip.LOW_BATTERY)
        val charging = BatteryReading(3, charging = true, known = true)
        assertFalse(WakeLockPolicy.selfRearmable(latched, charging, BatteryFloor.OFF))
        assertFalse(
            WakeLockPolicy.selfRearmable(
                latched, BatteryReading(99, charging = true, known = true), BatteryFloor.OFF,
            ),
        )
        assertTrue(
            WakeLockPolicy.selfRearmable(
                latched, BatteryReading(23, charging = true, known = true), BatteryFloor.P20,
            ),
        )
    }

    @Test
    fun keepAwakeModeReflectsAwakeScreenAndGuardTrip() {
        assertEquals(KeepAwakeMode.OFF, WakeLockPolicy.mode(state(keepAwake = false)))
        assertEquals(
            KeepAwakeMode.OFF,
            WakeLockPolicy.mode(state(keepAwake = false).copy(keepScreenOn = true)),
        )
        assertEquals(KeepAwakeMode.CPU, WakeLockPolicy.mode(state(keepAwake = true)))
        assertEquals(
            KeepAwakeMode.SCREEN,
            WakeLockPolicy.mode(state(keepAwake = true).copy(keepScreenOn = true)),
        )
        assertEquals(
            KeepAwakeMode.OFF,
            WakeLockPolicy.mode(
                state(keepAwake = true).copy(
                    keepScreenOn = true,
                    keepAwakeTrip = GuardTrip.LOW_BATTERY,
                ),
            ),
        )
        assertEquals(
            KeepAwakeMode.OFF,
            WakeLockPolicy.mode(
                state(keepAwake = true).copy(
                    keepScreenOn = false,
                    keepAwakeTrip = GuardTrip.TIMEOUT,
                ),
            ),
        )
    }

    @Test
    fun nextModeCyclesOffCpuScreenOff() {
        assertEquals(KeepAwakeMode.CPU, WakeLockPolicy.nextMode(KeepAwakeMode.OFF))
        assertEquals(KeepAwakeMode.SCREEN, WakeLockPolicy.nextMode(KeepAwakeMode.CPU))
        assertEquals(KeepAwakeMode.OFF, WakeLockPolicy.nextMode(KeepAwakeMode.SCREEN))
    }

    @Test
    fun screenAwakeRequiresRunningPairedAwakeAndNoGuardTrip() {
        val screenState = state(keepAwake = true).copy(keepScreenOn = true)
        assertTrue(WakeLockPolicy.screenAwakeDesired(screenState))
        assertFalse(WakeLockPolicy.screenAwakeDesired(screenState.copy(keepScreenOn = false)))
        assertFalse(WakeLockPolicy.screenAwakeDesired(screenState.copy(keepAwake = false)))
        assertFalse(WakeLockPolicy.screenAwakeDesired(screenState.copy(paired = false)))
        assertFalse(WakeLockPolicy.screenAwakeDesired(screenState.copy(reachable = false)))
        assertFalse(
            WakeLockPolicy.screenAwakeDesired(
                screenState.copy(status = DaemonStatus.UNKNOWN.copy(state = DaemonStatus.STATE_STOPPED)),
            ),
        )
        assertFalse(
            WakeLockPolicy.screenAwakeDesired(
                screenState.copy(keepAwakeTrip = GuardTrip.TIMEOUT),
            ),
        )
        assertFalse(
            WakeLockPolicy.screenAwakeDesired(
                screenState.copy(keepAwakeTrip = GuardTrip.LOW_BATTERY),
            ),
        )
    }

    private companion object {
        const val GUARD_T0: Long = 10_000_000L
        const val WALL_T0: Long = 1_800_000_000_000L
        const val MINUTE: Long = 60_000L
        const val HOUR: Long = 3_600_000L
        val FULL = BatteryReading(90, charging = false, known = true)
    }
}
