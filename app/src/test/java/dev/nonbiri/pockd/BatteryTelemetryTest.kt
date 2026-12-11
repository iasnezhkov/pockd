// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0
package dev.nonbiri.pockd

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import dev.nonbiri.pockd.protocol.ProtocolFrames
import dev.nonbiri.pockd.service.BatterySample
import dev.nonbiri.pockd.service.BatteryTelemetryCalculator
import dev.nonbiri.pockd.service.BatteryTelemetryTracker

class BatteryTelemetryTest {
    @Test
    fun parseContainerStatsValidatesStrictSchemaAndFields() {
        assertEquals("CONTAINER_STATS\n", ProtocolFrames.containerStatsLine())
        val reply = "OK {\"process_count\":6,\"cpu_cores\":8,\"cpu_tenths\":185," +
            "\"total_rss_bytes\":251658240,\"total_pss_bytes\":199229440," +
            "\"mem_total_bytes\":8589934592,\"mem_available_bytes\":3221225472," +
            "\"top\":[{\"pid\":101,\"comm\":\"claude\",\"rss_bytes\":150000000,\"cpu_tenths\":120}]}"
        val parsed = ProtocolFrames.parseContainerStats(reply)
        assertEquals(6, parsed.processCount)
        assertEquals(8, parsed.cpuCores)
        assertEquals(185, parsed.cpuTenths)
        assertEquals(251658240L, parsed.totalRssBytes)
        assertEquals(199229440L, parsed.totalPssBytes)
        assertEquals(1, parsed.top.size)
        assertEquals("claude", parsed.top[0].comm)

        assertTrue(
            runCatching {
                ProtocolFrames.parseContainerStats(
                    "OK {\"process_count\":1,\"cpu_cores\":1,\"cpu_tenths\":0,\"extra\":1}",
                )
            }.isFailure,
        )
        assertTrue(
            runCatching {
                ProtocolFrames.parseContainerStats(
                    "OK {\"process_count\":1,\"cpu_cores\":0,\"cpu_tenths\":0}",
                )
            }.isFailure,
        )
        assertTrue(
            runCatching {
                ProtocolFrames.parseContainerStats(
                    "OK {\"process_count\":1,\"cpu_cores\":4,\"cpu_tenths\":0,\"top\":[{\"pid\":1,\"comm\":null,\"rss_bytes\":0,\"cpu_tenths\":0}]}",
                )
            }.isFailure,
        )
    }

    @Test
    fun batteryPowerAndDrainCalculationsHandleSignAndWindowRules() {
        val wattsNeg = BatteryTelemetryCalculator.computePowerWatts(-500_000L, 4000)
        val wattsPos = BatteryTelemetryCalculator.computePowerWatts(500_000L, 4000)
        assertEquals(2.0, wattsNeg!!, 0.001)
        assertEquals(2.0, wattsPos!!, 0.001)
        assertNull(BatteryTelemetryCalculator.computePowerWatts(0L, 4000))
        assertNull(BatteryTelemetryCalculator.computePowerWatts(-500_000L, 0))
        assertEquals(35.4, BatteryTelemetryCalculator.computeTempC(354)!!, 0.01)
        assertNull(BatteryTelemetryCalculator.computeTempC(Int.MIN_VALUE))

        val tracker = BatteryTelemetryTracker()
        val first = tracker.record(BatterySample(80, false, -450_000L, 3900, 340, 10_000L))
        assertNull(first.drainPctPerHour)
        val second = tracker.record(BatterySample(79, false, -450_000L, 3900, 345, 610_000L))
        assertEquals(6.0, second.drainPctPerHour!!, 0.05)

        val plugged = tracker.record(BatterySample(80, true, 1_200_000L, 4200, 360, 700_000L))
        assertTrue(plugged.charging)
        assertNull(plugged.drainPctPerHour)

        val rapidTracker = BatteryTelemetryTracker()
        var lastRapid = rapidTracker.record(BatterySample(90, false, -400_000L, 3900, 330, 0L))
        for (step in 1..120) {
            val pct = if (step >= 120) 89 else 90
            lastRapid = rapidTracker.record(
                BatterySample(pct, false, -400_000L, 3900, 330, step * 3_000L),
            )
        }
        assertEquals(10.0, lastRapid.drainPctPerHour!!, 0.2)
    }

    @Test
    fun parseListeningPortsEnforcesAllowListAndBounds() {
        assertEquals("LIST_PORTS\n", ProtocolFrames.listPortsLine())
        assertEquals("http://127.0.0.1:5173", ProtocolFrames.localPortPreviewUrl(5173))
        assertEquals(
            "http://[::1]:5173",
            ProtocolFrames.localPortPreviewUrl(
                dev.nonbiri.pockd.protocol.ListeningPort(5173, "tcp6", "::1", true, 412, "node"),
            ),
        )
        assertEquals(
            "http://127.0.0.1:8000",
            ProtocolFrames.localPortPreviewUrl(
                dev.nonbiri.pockd.protocol.ListeningPort(8000, "tcp6", "::", false, 510, "python3"),
            ),
        )
        assertNull(ProtocolFrames.localPortPreviewUrl(0))
        assertNull(ProtocolFrames.localPortPreviewUrl(70000))

        val parsed = ProtocolFrames.parseListeningPorts(
            "OK {\"ports\":[{\"port\":5173,\"proto\":\"tcp\",\"bind\":\"127.0.0.1\",\"loopback\":true,\"pid\":412,\"comm\":\"node\"}," +
                "{\"port\":8000,\"proto\":\"tcp6\",\"bind\":\"::\",\"loopback\":false,\"pid\":510,\"comm\":\"python3\"}]}",
        )
        assertEquals(2, parsed.size)
        assertEquals(5173, parsed[0].port)
        assertTrue(parsed[0].loopback)
        assertEquals("node", parsed[0].comm)
        assertEquals(8000, parsed[1].port)
        assertEquals("::", parsed[1].bind)

        assertTrue(
            runCatching {
                ProtocolFrames.parseListeningPorts(
                    "OK {\"ports\":[{\"port\":0,\"proto\":\"tcp\",\"bind\":\"127.0.0.1\",\"loopback\":true,\"pid\":1,\"comm\":\"x\"}]}",
                )
            }.isFailure,
        )
        assertTrue(
            runCatching {
                ProtocolFrames.parseListeningPorts(
                    "OK {\"ports\":[{\"port\":80,\"proto\":\"udp\",\"bind\":\"127.0.0.1\",\"loopback\":true,\"pid\":1,\"comm\":\"x\"}]}",
                )
            }.isFailure,
        )
        assertTrue(
            runCatching {
                ProtocolFrames.parseListeningPorts(
                    "OK {\"ports\":[{\"port\":80,\"proto\":\"tcp\",\"bind\":\"127.0.0.1\",\"loopback\":true,\"pid\":1,\"comm\":\"x\",\"extra\":1}]}",
                )
            }.isFailure,
        )
    }
}
