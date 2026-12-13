// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0
package dev.nonbiri.pockd.service

import android.Manifest
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import androidx.core.content.ContextCompat
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeoutOrNull
import dev.nonbiri.pockd.LinuxApplication
import dev.nonbiri.pockd.R
import dev.nonbiri.pockd.ui.MainActivity

class BootRestoreReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action != Intent.ACTION_BOOT_COMPLETED) {
            return
        }
        val application = context.applicationContext as? LinuxApplication ?: return
        val repository = application.repository
        val initialState = repository.state.value
        if (!initialState.restoreOnBoot || !repository.tokenStore.isPaired()) {
            return
        }
        val pending = goAsync()
        CoroutineScope(SupervisorJob() + Dispatchers.IO).launch {
            try {
                val completed = runCatching {
                    withTimeoutOrNull(BOOT_TIMEOUT_MS) {
                        handleBootRestore(application, repository)
                        true
                    }
                }.getOrNull() == true
                if (!completed) {
                    postNotification(
                        context = application,
                        title = application.getString(R.string.notification_boot_offline_title),
                        body = application.getString(R.string.notification_boot_offline_body),
                    )
                }
            } finally {
                pending.finish()
            }
        }
    }

    private suspend fun handleBootRestore(context: Context, repository: LinuxRepository) {
        val client = repository.shortBudgetClient(
            connectTimeoutMs = BOOT_CONNECT_TIMEOUT_MS,
            readTimeoutMs = BOOT_READ_TIMEOUT_MS,
        )
        val initialStatus = client.status().getOrNull()
        if (initialStatus == null) {
            postNotification(
                context = context,
                title = context.getString(R.string.notification_boot_offline_title),
                body = context.getString(R.string.notification_boot_offline_body),
            )
            return
        }
        val runningStatus = if (initialStatus.isRunning) {
            initialStatus
        } else {
            client.start(timeoutMs = BOOT_START_TIMEOUT_MS).getOrNull()
        }
        if (runningStatus == null || !runningStatus.isRunning) {
            postNotification(
                context = context,
                title = context.getString(R.string.notification_boot_offline_title),
                body = context.getString(R.string.notification_boot_offline_body),
            )
            return
        }
        val state = repository.state.value
        val liveSessions = if (initialStatus.isRunning) {
            client.listSessions().getOrDefault(emptyList())
        } else {
            emptyList()
        }
        var restoredTabs = 0
        if (WorkspaceRestoreRules.shouldAutoRestoreOnConnect(
                restoreEnabled = state.restoreWorkspace,
                status = runningStatus,
                liveSessions = liveSessions,
                alreadyRestoredPid = -1L,
            )
        ) {
            val restored = repository.restoreSavedWorkspace(
                containerPid = runningStatus.pid,
                attachActive = false,
                clientOverride = client,
                timeoutMs = BOOT_RESTORE_TIMEOUT_MS,
            ).getOrNull()
            restoredTabs = restored?.restored?.size ?: 0
        }
        if (restoredTabs > 0) {
            postNotification(
                context = context,
                title = context.getString(R.string.notification_boot_restored_title),
                body = context.getString(R.string.notification_boot_restored_body, restoredTabs),
            )
        } else {
            postNotification(
                context = context,
                title = context.getString(R.string.notification_boot_ready_title),
                body = context.getString(R.string.notification_boot_ready_body),
            )
        }
    }

    private fun postNotification(context: Context, title: String, body: String) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            val granted = ContextCompat.checkSelfPermission(
                context,
                Manifest.permission.POST_NOTIFICATIONS,
            ) == PackageManager.PERMISSION_GRANTED
            if (!granted) {
                return
            }
        }
        val manager = context.getSystemService(NotificationManager::class.java)
        if (manager != null && manager.getNotificationChannel(LinuxContainerService.CHANNEL_ALERTS) == null) {
            val channel = NotificationChannel(
                LinuxContainerService.CHANNEL_ALERTS,
                context.getString(R.string.channel_alerts_name),
                NotificationManager.IMPORTANCE_HIGH,
            )
            channel.description = context.getString(R.string.channel_alerts_description)
            manager.createNotificationChannel(channel)
        }
        val openIntent = Intent(context, MainActivity::class.java).apply {
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP)
        }
        val pendingOpen = PendingIntent.getActivity(
            context,
            BOOT_REQUEST_CODE,
            openIntent,
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
        val notification = NotificationCompat.Builder(context, LinuxContainerService.CHANNEL_ALERTS)
            .setSmallIcon(R.drawable.ic_terminal)
            .setContentTitle(title)
            .setContentText(body)
            .setSilent(true)
            .setPriority(NotificationCompat.PRIORITY_DEFAULT)
            .setCategory(NotificationCompat.CATEGORY_STATUS)
            .setAutoCancel(true)
            .setContentIntent(pendingOpen)
            .build()
        runCatching { NotificationManagerCompat.from(context).notify(BOOT_NOTIFICATION_ID, notification) }
    }

    companion object {
        private const val BOOT_TIMEOUT_MS = 7500L
        private const val BOOT_CONNECT_TIMEOUT_MS = 1200
        private const val BOOT_READ_TIMEOUT_MS = 1500
        private const val BOOT_START_TIMEOUT_MS = 3000
        private const val BOOT_RESTORE_TIMEOUT_MS = 2000
        private const val BOOT_NOTIFICATION_ID = 3
        private const val BOOT_REQUEST_CODE = 13
    }
}
