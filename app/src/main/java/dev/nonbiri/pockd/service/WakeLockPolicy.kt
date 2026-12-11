// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0
package dev.nonbiri.pockd.service

enum class KeepAwakeMode {
    OFF,
    CPU,
    SCREEN,
}

enum class KeepAwakeTimeout(val minutes: Int) {
    OFF(0),
    M30(30),
    H1(60),
    H2(120),
    H4(240),
}

enum class BatteryFloor(val percent: Int) {
    OFF(0),
    P10(10),
    P15(15),
    P20(20),
}

enum class GuardTrip {
    NONE,
    TIMEOUT,
    LOW_BATTERY,
}

data class BatteryReading(
    val percent: Int = -1,
    val charging: Boolean = false,
    val known: Boolean = false,
)

data class GuardState(
    val armedAtElapsedMs: Long = 0L,
    val leaseExpiresElapsedMs: Long = 0L,
    val trip: GuardTrip = GuardTrip.NONE,
    val trippedAtPercent: Int = -1,
    val refusals: Int = 0,
    val lastRefusalElapsedMs: Long = 0L,
)

data class WakeLockPlan(
    val hold: Boolean = false,
    val fired: GuardTrip = GuardTrip.NONE,
    val remainingMs: Long = -1L,
)

object WakeLockPolicy {
    const val LEASE_MS: Long = 15L * 60L * 1000L
    const val TICK_MS: Long = 30L * 1000L
    const val RECHARGE_HYSTERESIS_PCT: Int = 3
    const val REFUSAL_INTERVAL_MS: Long = 60L * 1000L
    const val MAX_REFUSAL_ECHOES: Int = 3
    const val BATTERY_STATUS_CHARGING: Int = 2
    const val BATTERY_STATUS_FULL: Int = 5
    const val BOOT_MARKER_TOLERANCE_MS: Long = 60L * 1000L

    fun desired(state: LinuxState): Boolean =
        state.keepAwake && state.paired && state.reachable && state.status.isRunning

    fun mode(state: LinuxState): KeepAwakeMode = when {
        !state.keepAwake || state.keepAwakeTrip != GuardTrip.NONE -> KeepAwakeMode.OFF
        state.keepScreenOn -> KeepAwakeMode.SCREEN
        else -> KeepAwakeMode.CPU
    }

    fun nextMode(current: KeepAwakeMode): KeepAwakeMode = when (current) {
        KeepAwakeMode.OFF -> KeepAwakeMode.CPU
        KeepAwakeMode.CPU -> KeepAwakeMode.SCREEN
        KeepAwakeMode.SCREEN -> KeepAwakeMode.OFF
    }

    fun screenAwakeDesired(state: LinuxState): Boolean =
        desired(state) && state.keepScreenOn && state.keepAwakeTrip == GuardTrip.NONE

    fun reading(level: Int, scale: Int, plugged: Int, status: Int): BatteryReading {
        if (level < 0 || scale <= 0) {
            return BatteryReading()
        }
        val percent = (level.toLong() * 100L / scale.toLong()).toInt().coerceIn(0, 100)
        if (plugged < 0 && status == 0) {
            return BatteryReading(percent, charging = false, known = false)
        }
        val charging = plugged > 0 ||
            status == BATTERY_STATUS_CHARGING ||
            status == BATTERY_STATUS_FULL
        return BatteryReading(percent, charging, known = true)
    }

    fun deadlineMs(armedAtElapsedMs: Long, timeout: KeepAwakeTimeout): Long {
        if (timeout == KeepAwakeTimeout.OFF || armedAtElapsedMs <= 0L) {
            return -1L
        }
        val span = timeout.minutes.toLong() * 60_000L
        if (armedAtElapsedMs > Long.MAX_VALUE - span) {
            return Long.MAX_VALUE
        }
        return armedAtElapsedMs + span
    }

    fun belowFloor(reading: BatteryReading, floor: BatteryFloor): Boolean =
        floor != BatteryFloor.OFF && reading.known && !reading.charging &&
            reading.percent in 0..(floor.percent - 1)

    fun arm(nowElapsedMs: Long): GuardState =
        GuardState(
            armedAtElapsedMs = nowElapsedMs.coerceAtLeast(1L),
            leaseExpiresElapsedMs = leaseDeadlineMs(nowElapsedMs),
            trip = GuardTrip.NONE,
            trippedAtPercent = -1,
            refusals = 0,
            lastRefusalElapsedMs = 0L,
        )

    fun relax(guard: GuardState): GuardState =
        guard.copy(leaseExpiresElapsedMs = 0L, refusals = 0, lastRefusalElapsedMs = 0L)

    fun bootMarkerMs(nowWallClockMs: Long, nowElapsedMs: Long): Long = nowWallClockMs - nowElapsedMs

    fun restoreArmedAt(
        storedArmedAtElapsedMs: Long,
        storedBootMarkerMs: Long,
        nowElapsedMs: Long,
        nowWallClockMs: Long,
    ): Long {
        if (storedArmedAtElapsedMs <= 0L || storedArmedAtElapsedMs > nowElapsedMs) {
            return 0L
        }
        val drift = bootMarkerMs(nowWallClockMs, nowElapsedMs) - storedBootMarkerMs
        if (drift > BOOT_MARKER_TOLERANCE_MS || drift < -BOOT_MARKER_TOLERANCE_MS) {
            return 0L
        }
        return storedArmedAtElapsedMs
    }

    fun restore(
        storedArmedAtElapsedMs: Long,
        storedBootMarkerMs: Long,
        nowElapsedMs: Long,
        nowWallClockMs: Long,
    ): GuardState {
        val armedAt = restoreArmedAt(
            storedArmedAtElapsedMs,
            storedBootMarkerMs,
            nowElapsedMs,
            nowWallClockMs,
        )
        return if (armedAt <= 0L) GuardState() else GuardState(armedAtElapsedMs = armedAt)
    }

    fun leaseDeadlineMs(nowElapsedMs: Long): Long =
        if (nowElapsedMs > Long.MAX_VALUE - LEASE_MS) Long.MAX_VALUE else nowElapsedMs + LEASE_MS

    fun leaseDueForRenewal(guard: GuardState, nowElapsedMs: Long): Boolean =
        guard.leaseExpiresElapsedMs <= 0L || nowElapsedMs >= guard.leaseExpiresElapsedMs - TICK_MS

    fun selfRearmable(guard: GuardState, reading: BatteryReading, floor: BatteryFloor): Boolean =
        guard.trip == GuardTrip.LOW_BATTERY && floor != BatteryFloor.OFF && reading.known &&
            reading.charging && reading.percent >= floor.percent + RECHARGE_HYSTERESIS_PCT

    fun evaluate(
        state: LinuxState,
        timeout: KeepAwakeTimeout,
        floor: BatteryFloor,
        guard: GuardState,
        reading: BatteryReading,
        nowElapsedMs: Long,
    ): WakeLockPlan {
        if (!desired(state)) {
            return WakeLockPlan(hold = false, fired = GuardTrip.NONE, remainingMs = -1L)
        }
        if (guard.trip != GuardTrip.NONE) {
            return WakeLockPlan(hold = false, fired = GuardTrip.NONE, remainingMs = -1L)
        }
        if (belowFloor(reading, floor)) {
            return WakeLockPlan(hold = false, fired = GuardTrip.LOW_BATTERY, remainingMs = -1L)
        }
        val deadline = deadlineMs(guard.armedAtElapsedMs, timeout)
        if (deadline > 0L && nowElapsedMs >= deadline) {
            return WakeLockPlan(hold = false, fired = GuardTrip.TIMEOUT, remainingMs = 0L)
        }
        val remaining = if (deadline > 0L) deadline - nowElapsedMs else -1L
        return WakeLockPlan(hold = true, fired = GuardTrip.NONE, remainingMs = remaining)
    }

    fun blocked(state: LinuxState, guard: GuardState, plan: WakeLockPlan): Boolean =
        desired(state) && guard.trip != GuardTrip.NONE && plan.fired == GuardTrip.NONE && !plan.hold

    fun shouldEchoRefusal(guard: GuardState, nowElapsedMs: Long): Boolean {
        if (guard.trip == GuardTrip.NONE || guard.refusals >= MAX_REFUSAL_ECHOES) {
            return false
        }
        if (guard.lastRefusalElapsedMs <= 0L) {
            return true
        }
        return nowElapsedMs - guard.lastRefusalElapsedMs >= REFUSAL_INTERVAL_MS
    }

    fun noteRefusal(guard: GuardState, nowElapsedMs: Long): GuardState =
        guard.copy(refusals = guard.refusals + 1, lastRefusalElapsedMs = nowElapsedMs.coerceAtLeast(1L))

    fun remainingMinutes(remainingMs: Long): Int {
        if (remainingMs < 0L) {
            return -1
        }
        val (hours, minutes) = formatRemaining(remainingMs)
        return hours * 60 + minutes
    }

    fun formatRemaining(remainingMs: Long): Pair<Int, Int> {
        if (remainingMs <= 0L) {
            return 0 to 0
        }
        val whole = remainingMs / 60_000L
        val total = (if (remainingMs % 60_000L == 0L) whole else whole + 1L)
            .coerceAtMost(Int.MAX_VALUE.toLong())
            .toInt()
        return total / 60 to total % 60
    }

    fun timeoutFromMinutes(minutes: Int): KeepAwakeTimeout =
        KeepAwakeTimeout.entries.firstOrNull { it.minutes == minutes } ?: KeepAwakeTimeout.OFF

    fun floorFromPercent(percent: Int): BatteryFloor =
        BatteryFloor.entries.firstOrNull { it.percent == percent } ?: BatteryFloor.P15
}
