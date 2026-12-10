// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0
package dev.nonbiri.pockd.service

import dev.nonbiri.pockd.protocol.DaemonEvent
import dev.nonbiri.pockd.protocol.DaemonStatus
import dev.nonbiri.pockd.protocol.ProtocolFrames
import dev.nonbiri.pockd.protocol.UsbDeviceSummary
import dev.nonbiri.pockd.protocol.UsbGrantSummary
import dev.nonbiri.pockd.protocol.UsbInventory

data class UsbState(
    val supported: Boolean = false,
    val policy: String = UsbInventory.POLICY_OFF,
    val revision: Long = 0L,
    val hidden: Int = 0,
    val devices: List<UsbDeviceSummary> = emptyList(),
    val grants: List<UsbGrantSummary> = emptyList(),
    val listing: Boolean = false,
    val listed: Boolean = false,
    val dialogOpen: Boolean = false,
    val lastError: String? = null,
) {
    val lockdown: Boolean get() = policy == UsbInventory.POLICY_SERIAL

    val grantedCount: Int get() = grants.size

    val availableCount: Int get() = devices.count { !it.granted }
}

object UsbStateRules {
    fun needsRelist(state: UsbState, status: DaemonStatus): Boolean {
        if (!status.usbSupported || !state.dialogOpen) {
            return false
        }
        return !state.listed || state.revision != status.usbRevision
    }

    fun applyStatus(state: UsbState, status: DaemonStatus): UsbState {
        val cleared = !status.usbSupported || status.usbGrants == 0
        return state.copy(
            supported = status.usbSupported,
            policy = status.usbPolicy,
            grants = if (cleared) emptyList() else state.grants,
            devices = if (status.usbSupported) state.devices else emptyList(),
            listed = if (status.usbSupported) state.listed else false,
        )
    }

    fun applyInventory(state: UsbState, inventory: UsbInventory): UsbState = state.copy(
        supported = inventory.supported,
        policy = inventory.policy,
        revision = inventory.revision,
        hidden = inventory.hidden,
        devices = inventory.devices,
        grants = inventory.grants,
        listing = false,
        listed = true,
        lastError = null,
    )

    fun applyEvent(state: UsbState, event: DaemonEvent.Usb): UsbState {
        val revision = if (event.revision > state.revision) event.revision else state.revision
        return when (event.action) {
            ProtocolFrames.USB_ACTION_REVOKED -> state.copy(
                revision = revision,
                grants = state.grants.filterNot { it.id == event.id },
                devices = state.devices.map {
                    if (it.id == event.id) it.copy(granted = false) else it
                },
                listed = state.listed,
            )

            ProtocolFrames.USB_ACTION_UNPLUGGED -> state.copy(
                revision = revision,
                grants = state.grants.filterNot { it.id == event.id },
                devices = state.devices.filterNot { it.id == event.id },
                listed = false,
            )

            else -> state.copy(revision = revision, listed = false)
        }
    }

    fun deviceLabel(state: UsbState, id: String): String {
        val device = state.devices.firstOrNull { it.id == id }
        if (device != null) {
            val name = device.product.ifBlank { device.vendor }
            if (name.isNotBlank()) {
                return name
            }
            if (device.vendorId.isNotBlank() && device.productId.isNotBlank()) {
                return "${device.vendorId}:${device.productId}"
            }
        }
        val grant = state.grants.firstOrNull { it.id == id }
        if (grant != null) {
            if (grant.node.isNotBlank()) {
                return grant.node
            }
            if (grant.vendorId.isNotBlank() && grant.productId.isNotBlank()) {
                return "${grant.vendorId}:${grant.productId}"
            }
        }
        return id
    }

    fun grantKindFor(device: UsbDeviceSummary, policy: String): String? = when {
        device.supportsSerial -> ProtocolFrames.USB_KIND_TTY
        policy == UsbInventory.POLICY_FULL && device.supportsRaw -> ProtocolFrames.USB_KIND_USBFS
        else -> null
    }

    fun grantNodeFor(device: UsbDeviceSummary, kind: String): String? =
        if (kind == ProtocolFrames.USB_KIND_TTY) device.ttys.firstOrNull()?.name else null

    fun refusedByLockdown(device: UsbDeviceSummary, policy: String): Boolean =
        policy == UsbInventory.POLICY_SERIAL && !device.supportsSerial

    fun grantChipLabel(grant: UsbGrantSummary, limit: Int = CHIP_LABEL_LIMIT): String {
        val raw = if (grant.kind == ProtocolFrames.USB_KIND_TTY) {
            grant.node
        } else {
            "${grant.vendorId}:${grant.productId}"
        }
        if (raw.length <= limit) {
            return raw
        }
        return raw.take(limit - 1) + "…"
    }

    const val CHIP_LABEL_LIMIT: Int = 14
}
