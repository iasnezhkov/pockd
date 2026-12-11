// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0
package dev.nonbiri.pockd.service

import android.os.SystemClock
import org.json.JSONObject
import dev.nonbiri.pockd.protocol.ProtocolFrames

object MonotonicClock {
    fun nowMs(): Long {
        val bootMs = runCatching { SystemClock.elapsedRealtime() }.getOrDefault(0L)
        return if (bootMs > 0L) bootMs else System.nanoTime() / 1_000_000L
    }
}

enum class TabColor(val wire: String, val accentArgb: Long) {
    DEFAULT("", 0x00000000L),
    BLUE("blue", 0xFF6BA6FFL),
    EMERALD("emerald", 0xFF5BD4A0L),
    AMBER("amber", 0xFFE6B566L),
    ROSE("rose", 0xFFE5829AL),
    VIOLET("violet", 0xFFB08DF5L),
    CYAN("cyan", 0xFF5CCEE0L),
    ;

    companion object {
        fun fromWire(raw: String?): TabColor {
            if (raw.isNullOrEmpty()) {
                return DEFAULT
            }
            return entries.firstOrNull { it.wire == raw } ?: DEFAULT
        }
    }
}

object TabColorStore {
    fun encode(colors: Map<String, TabColor>): String {
        val json = JSONObject()
        for ((session, color) in colors) {
            if (color != TabColor.DEFAULT && ProtocolFrames.isValidSessionName(session)) {
                json.put(session, color.wire)
            }
        }
        return json.toString()
    }

    fun decode(raw: String?): Map<String, TabColor> {
        if (raw.isNullOrBlank()) {
            return emptyMap()
        }
        val json = runCatching { JSONObject(raw) }.getOrNull() ?: return emptyMap()
        val out = LinkedHashMap<String, TabColor>()
        val keys = json.keys()
        while (keys.hasNext()) {
            val session = keys.next()
            if (!ProtocolFrames.isValidSessionName(session)) {
                continue
            }
            val value = json.optString(session, "")
            val color = TabColor.fromWire(value)
            if (color != TabColor.DEFAULT) {
                out[session] = color
            }
        }
        return out
    }

    fun toWireMap(colors: Map<String, TabColor>, tabs: Collection<String>): Map<String, String> {
        val out = LinkedHashMap<String, String>()
        for (tab in tabs) {
            val color = colors[tab] ?: continue
            if (color != TabColor.DEFAULT && ProtocolFrames.isValidSessionName(tab)) {
                out[tab] = color.wire
            }
        }
        return out
    }
}

class TabDoneAlertTracker(
    private val minWorkingDurationMs: Long = MIN_WORKING_DURATION_MS,
    private val quietAfterMs: Long = QUIET_AFTER_MS,
    private val alertCooldownMs: Long = ALERT_COOLDOWN_MS,
) {
    private val workingSinceMs = LinkedHashMap<String, Long>()
    private val qualified = LinkedHashSet<String>()
    private val backgroundOutputSeen = LinkedHashSet<String>()
    private val foregroundOutputBaselineMs = LinkedHashMap<String, Long>()
    private val lastAlertedAtMs = LinkedHashMap<String, Long>()

    fun evaluate(
        signals: Map<String, TabActivitySignals>,
        tabs: Collection<String>,
        foreground: Boolean,
        enabled: Boolean,
        nowMs: Long,
    ): List<String> {
        val live = tabs.toSet()
        workingSinceMs.keys.retainAll(live)
        qualified.retainAll(live)
        backgroundOutputSeen.retainAll(live)
        foregroundOutputBaselineMs.keys.retainAll(live)
        lastAlertedAtMs.keys.retainAll(live)
        if (!enabled) {
            workingSinceMs.clear()
            qualified.clear()
            backgroundOutputSeen.clear()
            foregroundOutputBaselineMs.clear()
            return emptyList()
        }
        val alerted = mutableListOf<String>()
        for (tab in tabs) {
            val tabSignals = signals[tab] ?: TabActivitySignals()
            val status = TabActivityState.classify(tabSignals, nowMs)
            if (status == TabActivity.WAITING) {
                workingSinceMs.remove(tab)
                qualified.remove(tab)
                backgroundOutputSeen.remove(tab)
                continue
            }
            val lastOutput = tabSignals.lastOutputAtMs
            if (lastOutput == TabActivitySignals.NEVER) {
                workingSinceMs.remove(tab)
                qualified.remove(tab)
                backgroundOutputSeen.remove(tab)
                continue
            }
            if (foreground) {
                foregroundOutputBaselineMs[tab] = lastOutput
                backgroundOutputSeen.remove(tab)
            }
            val ageMs = nowMs - lastOutput
            if (ageMs < quietAfterMs) {
                val started = workingSinceMs.getOrPut(tab) { lastOutput }
                if (lastOutput - started >= minWorkingDurationMs) {
                    qualified.add(tab)
                }
                if (!foreground) {
                    val fgBaseline = foregroundOutputBaselineMs[tab] ?: TabActivitySignals.NEVER
                    if (lastOutput > fgBaseline) {
                        backgroundOutputSeen.add(tab)
                    }
                }
            } else {
                val wasQualified = qualified.remove(tab)
                val sawBgOutput = backgroundOutputSeen.remove(tab)
                workingSinceMs.remove(tab)
                if (wasQualified && sawBgOutput && !foreground) {
                    val lastAlert = lastAlertedAtMs[tab]
                    if (lastAlert == null || nowMs - lastAlert >= alertCooldownMs) {
                        lastAlertedAtMs[tab] = nowMs
                        alerted.add(tab)
                    }
                }
            }
        }
        return alerted
    }

    fun rename(oldName: String, newName: String) {
        workingSinceMs.remove(oldName)?.let { workingSinceMs[newName] = it }
        if (qualified.remove(oldName)) {
            qualified.add(newName)
        }
        if (backgroundOutputSeen.remove(oldName)) {
            backgroundOutputSeen.add(newName)
        }
        foregroundOutputBaselineMs.remove(oldName)?.let { foregroundOutputBaselineMs[newName] = it }
        lastAlertedAtMs.remove(oldName)?.let { lastAlertedAtMs[newName] = it }
    }

    fun reset() {
        workingSinceMs.clear()
        qualified.clear()
        backgroundOutputSeen.clear()
        foregroundOutputBaselineMs.clear()
        lastAlertedAtMs.clear()
    }

    companion object {
        const val MIN_WORKING_DURATION_MS: Long = 3_000L
        const val QUIET_AFTER_MS: Long = 5_000L
        const val ALERT_COOLDOWN_MS: Long = 30_000L
    }
}
