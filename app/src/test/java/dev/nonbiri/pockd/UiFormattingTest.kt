// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0
package dev.nonbiri.pockd

import org.junit.Assert.assertEquals
import org.junit.Test
import dev.nonbiri.pockd.service.LinuxState
import dev.nonbiri.pockd.ui.ControlsTab
import dev.nonbiri.pockd.ui.defaultControlsTab
import dev.nonbiri.pockd.ui.formatDistroLabel
import dev.nonbiri.pockd.ui.formatUptime

class UiFormattingTest {
    @Test
    fun formatsUptimeAcrossUnits() {
        assertEquals("0s", formatUptime(-5))
        assertEquals("42s", formatUptime(42))
        assertEquals("1m 05s", formatUptime(65))
        assertEquals("2h 03m", formatUptime(2 * 3600 + 3 * 60 + 9))
        assertEquals("1d 4h", formatUptime(86400 + 4 * 3600 + 50))
    }

    @Test
    fun formatsDistroLabelsCleanly() {
        assertEquals("Debian", formatDistroLabel("debian"))
        assertEquals("Alpine", formatDistroLabel("  alpine  "))
        assertEquals("Linux", formatDistroLabel("   "))
    }

    @Test
    fun routesControlsTabBasedOnPairingAndUpgradeState() {
        assertEquals(ControlsTab.CONTAINER, defaultControlsTab(LinuxState(paired = true), openPairing = false))
        assertEquals(ControlsTab.SYSTEM, defaultControlsTab(LinuxState(paired = false), openPairing = false))
        assertEquals(
            ControlsTab.SYSTEM,
            defaultControlsTab(LinuxState(paired = true, daemonUpgradeRequired = true), openPairing = false),
        )
        assertEquals(ControlsTab.SYSTEM, defaultControlsTab(LinuxState(paired = true), openPairing = true))
    }
}
