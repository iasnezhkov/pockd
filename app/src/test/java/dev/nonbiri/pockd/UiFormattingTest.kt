// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0
package dev.nonbiri.pockd

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import dev.nonbiri.pockd.protocol.DaemonStatus
import dev.nonbiri.pockd.protocol.ProtocolFrames
import dev.nonbiri.pockd.protocol.UsbDeviceSummary
import dev.nonbiri.pockd.protocol.UsbGrantSummary
import dev.nonbiri.pockd.protocol.UsbTtySummary
import dev.nonbiri.pockd.service.LinuxState
import dev.nonbiri.pockd.service.UsbState
import dev.nonbiri.pockd.ui.ControlsTab
import dev.nonbiri.pockd.ui.containerTabFixedHeightDp
import dev.nonbiri.pockd.ui.defaultControlsTab
import dev.nonbiri.pockd.ui.formatDistroLabel
import dev.nonbiri.pockd.ui.formatUptime
import dev.nonbiri.pockd.ui.formatUsbDeviceTitle
import dev.nonbiri.pockd.ui.formatUsbSubtitle
import dev.nonbiri.pockd.ui.tabStripScrollTarget
import dev.nonbiri.pockd.ui.USB_CARD_HEIGHT_DP
import dev.nonbiri.pockd.ui.USB_CHIP_ROW_HEIGHT_DP

class UiFormattingTest {
    private val OLED_VIEWPORT_DP = 413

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

    @Test
    fun formatsUsbDeviceTitlesWithFallbacks() {
        val device = UsbDeviceSummary(
            id = "1-1",
            vendorId = "1a86",
            productId = "7523",
            vendor = "QinHeng",
            product = "USB Serial",
            serial = "",
            deviceClass = "ff",
            bus = 1,
            device = 9,
            speed = "12",
            driver = "ch341",
            kinds = listOf(ProtocolFrames.USB_KIND_USBFS, ProtocolFrames.USB_KIND_TTY),
            ttys = listOf(UsbTtySummary("ttyUSB0", 188, 0, "ch341")),
            fingerprint = "9f3a1c2d4e5f6a7b8c9d0e1f2a3b4c5d",
            granted = false,
        )
        assertEquals("USB Serial", formatUsbDeviceTitle(device))
        assertEquals("QinHeng", formatUsbDeviceTitle(device.copy(product = "")))
        assertEquals("1a86:7523", formatUsbDeviceTitle(device.copy(product = "", vendor = "")))
        assertEquals("ttyUSB0 \u00b7 1a86:7523", formatUsbSubtitle(device))
        assertEquals("1a86:7523 \u00b7 bus\u00A01:9", formatUsbSubtitle(device.copy(ttys = emptyList())))
    }

    @Test
    fun keepsTheUsbRowWithinOneCompactRowOfTheContainerTab() {
        val running = LinuxState(
            paired = true,
            reachable = true,
            status = DaemonStatus.UNKNOWN.copy(
                state = DaemonStatus.STATE_RUNNING,
                rootfsTotalBytes = 8L * 1024L * 1024L * 1024L,
                rootfsImageBytes = 8L * 1024L * 1024L * 1024L,
                dataFreeBytes = 40L * 1024L * 1024L * 1024L,
                usbSupported = true,
            ),
            usb = UsbState(supported = false),
        )
        val baseline = containerTabFixedHeightDp(running)
        val supported = running.copy(usb = UsbState(supported = true))
        assertEquals(USB_CARD_HEIGHT_DP, containerTabFixedHeightDp(supported) - baseline)

        val granted = supported.copy(
            usb = UsbState(
                supported = true,
                grants = listOf(
                    UsbGrantSummary(
                        id = "1-1",
                        kind = ProtocolFrames.USB_KIND_TTY,
                        node = "ttyUSB0",
                        vendorId = "1a86",
                        productId = "7523",
                        sinceSeconds = 4L,
                        label = "usb_device",
                    ),
                ),
            ),
        )
        assertEquals(
            USB_CARD_HEIGHT_DP + USB_CHIP_ROW_HEIGHT_DP,
            containerTabFixedHeightDp(granted) - baseline,
        )
        assertTrue(containerTabFixedHeightDp(granted) - baseline <= OLED_VIEWPORT_DP / 4)
    }

    @Test
    fun theTabStripScrollsTheActivePillIntoView() {
        val widths = listOf(120, 90, 140, 100)
        val gap = 18
        assertEquals(0, tabStripScrollTarget(widths, gap, 0, 400))
        assertEquals(138, tabStripScrollTarget(widths, gap, 1, 400))
        assertEquals(246, tabStripScrollTarget(widths, gap, 2, 400))
        assertEquals(400, tabStripScrollTarget(widths, gap, 3, 400))
    }

    @Test
    fun theTabStripNeverScrollsOnIncompleteMeasurements() {
        assertEquals(-1, tabStripScrollTarget(listOf(120, 0, 140), 18, 2, 400))
        assertEquals(-1, tabStripScrollTarget(listOf(120, 90), 18, -1, 400))
        assertEquals(-1, tabStripScrollTarget(listOf(120, 90), 18, 2, 400))
        assertEquals(-1, tabStripScrollTarget(listOf(120, 90), 18, 1, 0))
        assertEquals(-1, tabStripScrollTarget(emptyList(), 18, 0, 400))
    }
}
