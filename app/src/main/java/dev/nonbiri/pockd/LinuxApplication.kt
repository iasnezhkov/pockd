// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0
package dev.nonbiri.pockd

import android.app.Application
import dev.nonbiri.pockd.service.AppUpdater
import dev.nonbiri.pockd.service.LinuxRepository

class LinuxApplication : Application() {
    lateinit var repository: LinuxRepository
        private set

    override fun onCreate() {
        super.onCreate()
        repository = LinuxRepository(this)
        val application = this
        Thread({ runCatching { AppUpdater.pruneUpdatesCacheOnStartup(application) } }, PRUNE_THREAD)
            .apply { isDaemon = true }
            .start()
    }

    companion object {
        const val ACTION_PAIR_TOKEN: String = "dev.nonbiri.pockd.action.PAIR_TOKEN"
        const val EXTRA_TOKEN: String = "dev.nonbiri.pockd.extra.TOKEN"
        private const val PRUNE_THREAD: String = "pockd-update-cache-prune"
    }
}
