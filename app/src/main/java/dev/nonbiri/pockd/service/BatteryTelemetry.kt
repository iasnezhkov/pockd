// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0
package dev.nonbiri.pockd.service

import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.os.BatteryManager
import android.os.SystemClock
import androidx.core.content.ContextCompat
import kotlin.math.abs

data class BatterySample(
    val levelPercent: Int,
    val charging: Boolean,
    val currentMicroAmps: Long,
    val voltageMilliVolts: Int,
    val tempDeciC: Int,
    val elapsedMs: Long,
)

data class BatteryPowerSummary(
    val levelPercent: Int,
    val charging: Boolean,
    val powerWatts: Double?,
    val tempC: Double?,
    val drainPctPerHour: Double?,
)

class BatteryTelemetryTracker {
    private val history = ArrayDeque<Pair<Long, Int>>()

    @Synchronized
    fun record(sample: BatterySample): BatteryPowerSummary {
        val powerWatts = BatteryTelemetryCalculator.computePowerWatts(
            currentMicroAmps = sample.currentMicroAmps,
            voltageMilliVolts = sample.voltageMilliVolts,
        )
        val tempC = BatteryTelemetryCalculator.computeTempC(sample.tempDeciC)
        if (sample.charging || sample.levelPercent !in 0..100) {
            history.clear()
            return BatteryPowerSummary(
                levelPercent = sample.levelPercent,
                charging = sample.charging,
                powerWatts = powerWatts,
                tempC = tempC,
                drainPctPerHour = null,
            )
        }
        val last = history.lastOrNull()
        if (last == null || sample.elapsedMs < last.first || sample.levelPercent > last.second) {
            history.clear()
        }
        val tail = history.lastOrNull()
        if (tail == null ||
            sample.levelPercent != tail.second ||
            sample.elapsedMs - tail.first >= MIN_SAMPLE_INTERVAL_MS
        ) {
            history.addLast(sample.elapsedMs to sample.levelPercent)
        }
        while (history.size > 1 && sample.elapsedMs - history.first().first > MAX_WINDOW_MS) {
            history.removeFirst()
        }
        while (history.size > MAX_SAMPLES) {
            history.removeFirst()
        }
        val drain = BatteryTelemetryCalculator.computeDrainPctPerHour(history)
        return BatteryPowerSummary(
            levelPercent = sample.levelPercent,
            charging = false,
            powerWatts = powerWatts,
            tempC = tempC,
            drainPctPerHour = drain,
        )
    }

    @Synchronized
    fun reset() {
        history.clear()
    }

    companion object {
        private const val MAX_WINDOW_MS: Long = 30L * 60L * 1000L
        private const val MIN_SAMPLE_INTERVAL_MS: Long = 30_000L
        private const val MAX_SAMPLES: Int = 64
    }
}

object BatteryTelemetryCalculator {
    const val MIN_DRAIN_WINDOW_MS: Long = 60_000L
    const val MIN_SINGLE_STEP_WINDOW_MS: Long = 5L * 60L * 1000L
    private const val MIN_VALID_WATTS: Double = 0.05
    private const val MAX_VALID_WATTS: Double = 60.0

    fun computePowerWatts(currentMicroAmps: Long, voltageMilliVolts: Int): Double? {
        if (voltageMilliVolts !in 2500..15000) {
            return null
        }
        if (currentMicroAmps == Long.MIN_VALUE || currentMicroAmps == 0L) {
            return null
        }
        val absMicro = abs(currentMicroAmps).toDouble()
        val watts = (absMicro * voltageMilliVolts.toDouble()) / 1_000_000_000.0
        if (watts < MIN_VALID_WATTS || watts > MAX_VALID_WATTS) {
            return null
        }
        return watts
    }

    fun computeTempC(tempDeciC: Int): Double? {
        if (tempDeciC <= -200 || tempDeciC >= 1000) {
            return null
        }
        return tempDeciC / 10.0
    }

    fun computeDrainPctPerHour(samples: List<Pair<Long, Int>>): Double? {
        if (samples.size < 2) {
            return null
        }
        val first = samples.first()
        val last = samples.last()
        val dtMs = last.first - first.first
        if (dtMs < MIN_DRAIN_WINDOW_MS) {
            return null
        }
        val drop = first.second - last.second
        if (drop <= 0) {
            return null
        }
        if (drop == 1 && dtMs < MIN_SINGLE_STEP_WINDOW_MS) {
            return null
        }
        val rate = (drop.toDouble() * 3_600_000.0) / dtMs.toDouble()
        return if (rate in 0.1..200.0) rate else null
    }

    fun readSample(context: Context): BatterySample? = runCatching {
        val intent = ContextCompat.registerReceiver(
            context,
            null,
            IntentFilter(Intent.ACTION_BATTERY_CHANGED),
            ContextCompat.RECEIVER_NOT_EXPORTED,
        ) ?: return null
        val level = intent.getIntExtra(BatteryManager.EXTRA_LEVEL, -1)
        val scale = intent.getIntExtra(BatteryManager.EXTRA_SCALE, 100)
        val pct = if (level >= 0 && scale > 0) ((level * 100) / scale).coerceIn(0, 100) else -1
        val status = intent.getIntExtra(BatteryManager.EXTRA_STATUS, -1)
        val plugged = intent.getIntExtra(BatteryManager.EXTRA_PLUGGED, 0)
        val charging = status == BatteryManager.BATTERY_STATUS_CHARGING ||
            status == BatteryManager.BATTERY_STATUS_FULL ||
            (plugged != 0 &&
                status != BatteryManager.BATTERY_STATUS_DISCHARGING &&
                status != BatteryManager.BATTERY_STATUS_NOT_CHARGING)
        val voltage = intent.getIntExtra(BatteryManager.EXTRA_VOLTAGE, -1)
        val temp = intent.getIntExtra(BatteryManager.EXTRA_TEMPERATURE, Int.MIN_VALUE)
        val manager = context.getSystemService(BatteryManager::class.java)
        val currentUa = manager?.getLongProperty(BatteryManager.BATTERY_PROPERTY_CURRENT_NOW) ?: 0L
        BatterySample(
            levelPercent = pct,
            charging = charging,
            currentMicroAmps = currentUa,
            voltageMilliVolts = voltage,
            tempDeciC = temp,
            elapsedMs = SystemClock.elapsedRealtime(),
        )
    }.getOrNull()
}
