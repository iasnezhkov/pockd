// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0
package dev.nonbiri.pockd

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import dev.nonbiri.pockd.protocol.DaemonStatus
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
}
