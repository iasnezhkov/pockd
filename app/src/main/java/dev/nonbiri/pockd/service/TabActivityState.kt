// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0
package dev.nonbiri.pockd.service

enum class TabActivity {
    IDLE,
    WORKING,
    WAITING,
}

data class TabActivitySignals(
    val lastOutputAtMs: Long = NEVER,
    val attentionAtMs: Long = NEVER,
    val clearedAtMs: Long = NEVER,
) {
    companion object {
        const val NEVER: Long = Long.MIN_VALUE
    }
}

object TabActivityState {
    const val WORKING_WINDOW_MS: Long = 4000L
    const val MAX_ACTIVITY_AGE_MS: Long = 60L * 60L * 1000L

    fun classify(
        signals: TabActivitySignals,
        nowMs: Long,
        workingWindowMs: Long = WORKING_WINDOW_MS,
    ): TabActivity {
        if (signals.attentionAtMs > signals.clearedAtMs) {
            return TabActivity.WAITING
        }
        if (signals.lastOutputAtMs != TabActivitySignals.NEVER &&
            nowMs - signals.lastOutputAtMs < workingWindowMs
        ) {
            return TabActivity.WORKING
        }
        return TabActivity.IDLE
    }

    fun onOutput(signals: TabActivitySignals, atMs: Long): TabActivitySignals =
        if (signals.lastOutputAtMs >= atMs) {
            signals
        } else {
            signals.copy(lastOutputAtMs = atMs)
        }

    fun onAttention(signals: TabActivitySignals, atMs: Long): TabActivitySignals =
        if (signals.attentionAtMs > signals.clearedAtMs) {
            signals
        } else {
            signals.copy(attentionAtMs = atMs)
        }

    fun onCleared(signals: TabActivitySignals, atMs: Long): TabActivitySignals =
        if (signals.attentionAtMs > signals.clearedAtMs) {
            signals.copy(clearedAtMs = maxOf(atMs, signals.attentionAtMs))
        } else {
            signals
        }

    fun update(
        current: Map<String, TabActivitySignals>,
        session: String,
        transform: (TabActivitySignals) -> TabActivitySignals,
    ): Map<String, TabActivitySignals> {
        if (session.isEmpty()) {
            return current
        }
        val existing = current[session] ?: TabActivitySignals()
        val next = transform(existing)
        if (next == existing) {
            return current
        }
        return current + (session to next)
    }

    fun retain(
        current: Map<String, TabActivitySignals>,
        sessions: Collection<String>,
    ): Map<String, TabActivitySignals> {
        if (current.isEmpty()) {
            return current
        }
        val live = sessions.toSet()
        if (current.keys.all { live.contains(it) }) {
            return current
        }
        return current.filterKeys { live.contains(it) }
    }

    fun monotonicFromEpochSeconds(
        activityEpochSeconds: Long,
        nowWallClockMs: Long,
        nowMonotonicMs: Long,
        maxAgeMs: Long = MAX_ACTIVITY_AGE_MS,
    ): Long? {
        if (activityEpochSeconds <= 0L) {
            return null
        }
        val ageMs = nowWallClockMs - activityEpochSeconds * 1000L
        if (ageMs < 0L) {
            return nowMonotonicMs
        }
        if (ageMs > maxAgeMs) {
            return null
        }
        return nowMonotonicMs - ageMs
    }

    fun applyActivity(
        current: Map<String, TabActivitySignals>,
        activity: Map<String, Long>,
        nowWallClockMs: Long,
        nowMonotonicMs: Long,
    ): Map<String, TabActivitySignals> {
        var next = current
        for ((session, epochSeconds) in activity) {
            val at = monotonicFromEpochSeconds(epochSeconds, nowWallClockMs, nowMonotonicMs)
                ?: continue
            next = update(next, session) { onOutput(it, at) }
        }
        return next
    }

    fun attentionTarget(
        current: Map<String, TabActivitySignals>,
        sessions: List<String>,
        attachedSession: String,
        askSession: String = "",
    ): String? {
        if (askSession.isNotEmpty() && sessions.contains(askSession)) {
            return askSession
        }
        if (sessions.isEmpty()) {
            return askSession.takeIf { it.isNotEmpty() }
                ?: attachedSession.takeIf { it.isNotEmpty() }
        }
        val busiest = sessions
            .mapNotNull { name -> current[name]?.let { name to it.lastOutputAtMs } }
            .filter { it.second != TabActivitySignals.NEVER }
            .maxByOrNull { it.second }
            ?.first
        if (busiest != null) {
            return busiest
        }
        return attachedSession.takeIf { sessions.contains(it) } ?: sessions.firstOrNull()
    }

    fun reassert(
        current: Map<String, TabActivitySignals>,
        session: String,
        atMs: Long,
    ): Map<String, TabActivitySignals> =
        update(current, session) { signals ->
            if (signals.attentionAtMs > signals.clearedAtMs) {
                signals
            } else {
                signals.copy(attentionAtMs = atMs, clearedAtMs = TabActivitySignals.NEVER)
            }
        }
}
