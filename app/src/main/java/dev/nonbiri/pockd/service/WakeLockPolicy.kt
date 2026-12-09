// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0
package dev.nonbiri.pockd.service

object WakeLockPolicy {
    fun desired(state: LinuxState): Boolean =
        state.keepAwake && state.paired && state.reachable && state.status.isRunning
}
