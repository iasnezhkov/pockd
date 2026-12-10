// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0
package dev.nonbiri.pockd.service

import dev.nonbiri.pockd.R

internal object KeepAwakeLabels {
    fun timeoutRes(timeout: KeepAwakeTimeout): Int = when (timeout) {
        KeepAwakeTimeout.OFF -> R.string.value_timeout_off
        KeepAwakeTimeout.M30 -> R.string.value_timeout_30m
        KeepAwakeTimeout.H1 -> R.string.value_timeout_1h
        KeepAwakeTimeout.H2 -> R.string.value_timeout_2h
        KeepAwakeTimeout.H4 -> R.string.value_timeout_4h
    }
}
