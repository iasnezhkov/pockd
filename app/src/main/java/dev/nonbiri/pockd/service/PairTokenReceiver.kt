// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0
package dev.nonbiri.pockd.service

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch
import dev.nonbiri.pockd.LinuxApplication
import dev.nonbiri.pockd.protocol.TokenStore

class PairTokenReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action != LinuxApplication.ACTION_PAIR_TOKEN) {
            return
        }
        val candidate = TokenStore.normalize(intent.getStringExtra(LinuxApplication.EXTRA_TOKEN)) ?: return
        val application = context.applicationContext as? LinuxApplication ?: return
        val repository = application.repository
        val pending = goAsync()
        CoroutineScope(SupervisorJob() + Dispatchers.IO).launch {
            try {
                repository.pair(candidate)
            } finally {
                pending.finish()
            }
        }
    }
}
