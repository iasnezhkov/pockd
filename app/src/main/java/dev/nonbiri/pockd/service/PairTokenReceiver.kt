// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0
package dev.nonbiri.pockd.service

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.os.Build
import android.os.Process
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeout
import dev.nonbiri.pockd.LinuxApplication
import dev.nonbiri.pockd.protocol.TokenStore

class PairTokenReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action != LinuxApplication.ACTION_PAIR_TOKEN) {
            return
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            val senderUid = sentFromUid
            if (senderUid != Process.INVALID_UID &&
                senderUid != 0 &&
                senderUid != SHELL_UID &&
                senderUid != Process.myUid()
            ) {
                return
            }
        }
        val candidate = TokenStore.normalize(intent.getStringExtra(LinuxApplication.EXTRA_TOKEN)) ?: return
        val application = context.applicationContext as? LinuxApplication ?: return
        val repository = application.repository
        val pending = goAsync()
        CoroutineScope(SupervisorJob() + Dispatchers.IO).launch {
            try {
                runCatching {
                    withTimeout(BROADCAST_TIMEOUT_MS) {
                        repository.pairFromBroadcast(candidate)
                    }
                }
            } finally {
                pending.finish()
            }
        }
    }

    companion object {
        private const val SHELL_UID = 2000
        private const val BROADCAST_TIMEOUT_MS = 7000L
    }
}
