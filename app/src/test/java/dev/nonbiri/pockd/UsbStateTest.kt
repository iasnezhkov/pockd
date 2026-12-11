// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0
package dev.nonbiri.pockd

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import dev.nonbiri.pockd.protocol.DaemonEvent
import dev.nonbiri.pockd.protocol.DaemonStatus
import dev.nonbiri.pockd.protocol.ProtocolFrames
import dev.nonbiri.pockd.protocol.UsbDeviceSummary
import dev.nonbiri.pockd.protocol.UsbGrantSummary
import dev.nonbiri.pockd.protocol.UsbInventory
import dev.nonbiri.pockd.protocol.UsbTtySummary
import dev.nonbiri.pockd.service.UsbState
import dev.nonbiri.pockd.service.UsbStateRules

class UsbStateTest {
    private fun serialDevice(
        id: String = "1-1",
        granted: Boolean = false,
        tty: String? = "ttyUSB0",
    ): UsbDeviceSummary = UsbDeviceSummary(
        id = id,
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
        kinds = if (tty == null) {
            listOf(ProtocolFrames.USB_KIND_USBFS)
        } else {
            listOf(ProtocolFrames.USB_KIND_USBFS, ProtocolFrames.USB_KIND_TTY)
        },
        ttys = if (tty == null) {
            emptyList()
        } else {
            listOf(UsbTtySummary(tty, 188, 0, "ch341"))
        },
        fingerprint = "9f3a1c2d4e5f6a7b8c9d0e1f2a3b4c5d",
        granted = granted,
    )

    private fun grant(id: String = "1-1", node: String = "ttyUSB0"): UsbGrantSummary =
        UsbGrantSummary(
            id = id,
            kind = ProtocolFrames.USB_KIND_TTY,
            node = node,
            vendorId = "1a86",
            productId = "7523",
            sinceSeconds = 12L,
            label = "usb_device",
        )

    private fun status(
        supported: Boolean = true,
        revision: Long = 4L,
        grants: Int = 0,
        policy: String = UsbInventory.POLICY_FULL,
    ): DaemonStatus = DaemonStatus.UNKNOWN.copy(
        state = DaemonStatus.STATE_RUNNING,
        usbSupported = supported,
        usbPolicy = policy,
        usbGrants = grants,
        usbRevision = revision,
    )

    @Test
    fun relistsOnlyWhenTheRevisionMovedOrNothingWasListedYet() {
        val fresh = UsbState(dialogOpen = true)
        assertTrue(UsbStateRules.needsRelist(fresh, status(revision = 4L)))
        val listed = fresh.copy(listed = true, revision = 4L)
        assertFalse(UsbStateRules.needsRelist(listed, status(revision = 4L)))
        assertTrue(UsbStateRules.needsRelist(listed, status(revision = 5L)))
        assertFalse(UsbStateRules.needsRelist(listed, status(supported = false)))
    }

    @Test
    fun aGrantNeverStopsTheAutoRelistWhileTheDialogIsOpen() {
        val open = UsbState(dialogOpen = true, listed = true, revision = 4L)
        val afterGrant = UsbStateRules.applyEvent(
            open,
            DaemonEvent.Usb(
                action = ProtocolFrames.USB_ACTION_GRANTED,
                id = "1-1",
                kind = ProtocolFrames.USB_KIND_TTY,
                revision = 5L,
                timestamp = 0L,
            ),
        )
        assertFalse(afterGrant.listed)
        assertTrue(UsbStateRules.needsRelist(afterGrant, status(revision = 5L)))
        assertTrue(UsbStateRules.needsRelist(afterGrant, status(revision = 6L)))
    }

    @Test
    fun theUnpluggedFeedbackUsesTheDeviceLabelNotTheRawSysfsId() {
        val state = UsbState(
            devices = listOf(serialDevice()),
            grants = listOf(grant()),
        )
        assertEquals("USB Serial", UsbStateRules.deviceLabel(state, "1-1"))
        assertEquals("1-9", UsbStateRules.deviceLabel(state, "1-9"))
        val grantOnly = UsbState(grants = listOf(grant()))
        assertEquals("ttyUSB0", UsbStateRules.deviceLabel(grantOnly, "1-1"))
        assertEquals("1-1", UsbStateRules.deviceLabel(UsbState(), "1-1"))
    }

    @Test
    fun theStatusCarriesWhetherKernelUeventsAreLive() {
        val live = ProtocolFrames.parseStatus(
            "OK {\"state\":\"running\",\"usb_supported\":true,\"usb_uevents\":true}",
        )
        assertTrue(live.usbUevents)
        val polling = ProtocolFrames.parseStatus(
            "OK {\"state\":\"running\",\"usb_supported\":true}",
        )
        assertFalse(polling.usbUevents)
    }

    @Test
    fun aClosedDialogIsNeverRelistedInTheBackground() {
        val closed = UsbState(dialogOpen = false)
        assertFalse(UsbStateRules.needsRelist(closed, status(revision = 4L)))
        assertFalse(
            UsbStateRules.needsRelist(
                closed.copy(listed = true, revision = 4L),
                status(revision = 9L),
            ),
        )
    }

    @Test
    fun appliesStatusWithoutInventingDevices() {
        val seeded = UsbState(
            supported = true,
            policy = UsbInventory.POLICY_FULL,
            devices = listOf(serialDevice(granted = true)),
            grants = listOf(grant()),
            listed = true,
        )
        val lockdown = UsbStateRules.applyStatus(
            seeded,
            status(grants = 1, policy = UsbInventory.POLICY_SERIAL),
        )
        assertEquals(UsbInventory.POLICY_SERIAL, lockdown.policy)
        assertTrue(lockdown.lockdown)
        assertEquals(1, lockdown.grants.size)

        val cleared = UsbStateRules.applyStatus(seeded, status(grants = 0))
        assertTrue(cleared.grants.isEmpty())
        assertEquals(1, cleared.devices.size)

        val unsupported = UsbStateRules.applyStatus(seeded, status(supported = false))
        assertFalse(unsupported.supported)
        assertTrue(unsupported.devices.isEmpty())
        assertTrue(unsupported.grants.isEmpty())
        assertFalse(unsupported.listed)
    }

    @Test
    fun appliesInventoryAndCountsSummaries() {
        val inventory = UsbInventory(
            supported = true,
            policy = UsbInventory.POLICY_FULL,
            revision = 9L,
            hidden = 3,
            devices = listOf(serialDevice(granted = true), serialDevice(id = "1-3", tty = null)),
            grants = listOf(grant()),
        )
        val applied = UsbStateRules.applyInventory(UsbState(), inventory)
        assertTrue(applied.listed)
        assertFalse(applied.listing)
        assertNull(applied.lastError)
        assertEquals(9L, applied.revision)
        assertEquals(3, applied.hidden)
        assertEquals(1, applied.grantedCount)
        assertEquals(1, applied.availableCount)
    }

    @Test
    fun unplugEventRemovesExactlyTheRightGrant() {
        val seeded = UsbState(
            supported = true,
            revision = 4L,
            devices = listOf(serialDevice(granted = true), serialDevice(id = "1-3", granted = true)),
            grants = listOf(grant(), grant(id = "1-3", node = "ttyUSB1")),
            listed = true,
        )
        val reduced = UsbStateRules.applyEvent(
            seeded,
            DaemonEvent.Usb(
                action = ProtocolFrames.USB_ACTION_UNPLUGGED,
                id = "1-3",
                kind = ProtocolFrames.USB_KIND_TTY,
                revision = 5L,
                timestamp = 0L,
            ),
        )
        assertEquals(5L, reduced.revision)
        assertEquals(listOf("1-1"), reduced.grants.map { it.id })
        assertEquals(listOf("1-1"), reduced.devices.map { it.id })
        assertFalse(reduced.listed)

        val revoked = UsbStateRules.applyEvent(
            seeded,
            DaemonEvent.Usb(
                action = ProtocolFrames.USB_ACTION_REVOKED,
                id = "1-1",
                kind = ProtocolFrames.USB_KIND_TTY,
                revision = 6L,
                timestamp = 0L,
            ),
        )
        assertEquals(listOf("1-3"), revoked.grants.map { it.id })
        assertTrue(revoked.listed)

        val added = UsbStateRules.applyEvent(
            seeded,
            DaemonEvent.Usb(
                action = ProtocolFrames.USB_ACTION_ADDED,
                id = "1-5",
                kind = ProtocolFrames.USB_KIND_USBFS,
                revision = 7L,
                timestamp = 0L,
            ),
        )
        assertEquals(7L, added.revision)
        assertEquals(2, added.grants.size)
        assertFalse(added.listed)

        val stale = UsbStateRules.applyEvent(
            seeded,
            DaemonEvent.Usb(
                action = ProtocolFrames.USB_ACTION_ADDED,
                id = "1-5",
                kind = ProtocolFrames.USB_KIND_USBFS,
                revision = 1L,
                timestamp = 0L,
            ),
        )
        assertEquals(4L, stale.revision)
    }

    @Test
    fun picksTheGrantKindFromTheDeviceAndThePolicy() {
        val serial = serialDevice()
        val rawOnly = serialDevice(id = "1-3", tty = null)
        assertEquals(
            ProtocolFrames.USB_KIND_TTY,
            UsbStateRules.grantKindFor(serial, UsbInventory.POLICY_FULL),
        )
        assertEquals(
            ProtocolFrames.USB_KIND_TTY,
            UsbStateRules.grantKindFor(serial, UsbInventory.POLICY_SERIAL),
        )
        assertEquals(
            ProtocolFrames.USB_KIND_USBFS,
            UsbStateRules.grantKindFor(rawOnly, UsbInventory.POLICY_FULL),
        )
        assertNull(UsbStateRules.grantKindFor(rawOnly, UsbInventory.POLICY_SERIAL))
        assertNull(UsbStateRules.grantKindFor(rawOnly, UsbInventory.POLICY_OFF))
        assertEquals("ttyUSB0", UsbStateRules.grantNodeFor(serial, ProtocolFrames.USB_KIND_TTY))
        assertNull(UsbStateRules.grantNodeFor(serial, ProtocolFrames.USB_KIND_USBFS))
        assertTrue(UsbStateRules.refusedByLockdown(rawOnly, UsbInventory.POLICY_SERIAL))
        assertFalse(UsbStateRules.refusedByLockdown(serial, UsbInventory.POLICY_SERIAL))
        assertFalse(UsbStateRules.refusedByLockdown(rawOnly, UsbInventory.POLICY_FULL))
    }

    @Test
    fun truncatesGrantChipLabels() {
        assertEquals("ttyUSB0", UsbStateRules.grantChipLabel(grant()))
        assertEquals(
            "1a86:7523",
            UsbStateRules.grantChipLabel(
                grant().copy(kind = ProtocolFrames.USB_KIND_USBFS, node = "bus/usb/001/009"),
            ),
        )
        val long = UsbStateRules.grantChipLabel(grant(node = "ttyUSB123456789012345"))
        assertEquals(UsbStateRules.CHIP_LABEL_LIMIT, long.length)
        assertTrue(long.endsWith("…"))
    }
}
