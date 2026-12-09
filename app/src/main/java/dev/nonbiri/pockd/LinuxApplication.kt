// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0
package dev.nonbiri.pockd

import android.app.Application
import dev.nonbiri.pockd.service.LinuxRepository

class LinuxApplication : Application() {
    lateinit var repository: LinuxRepository
        private set

    override fun onCreate() {
        super.onCreate()
        repository = LinuxRepository(this)
    }

    companion object {
        const val ACTION_PAIR_TOKEN: String = "dev.nonbiri.pockd.action.PAIR_TOKEN"
        const val EXTRA_TOKEN: String = "dev.nonbiri.pockd.extra.TOKEN"
    }
}
