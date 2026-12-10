// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0
package dev.nonbiri.pockd.service

import android.Manifest
import android.app.ForegroundServiceStartNotAllowedException
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.os.Build
import android.os.IBinder
import android.os.PowerManager
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import androidx.core.app.RemoteInput
import androidx.core.app.ServiceCompat
import androidx.core.content.ContextCompat
import kotlinx.coroutines.CoroutineExceptionHandler
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.collectLatest
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.launch
import dev.nonbiri.pockd.LinuxApplication
import dev.nonbiri.pockd.R
import dev.nonbiri.pockd.protocol.DaemonClient
import dev.nonbiri.pockd.protocol.DaemonEvent
import dev.nonbiri.pockd.protocol.DaemonStatus
import dev.nonbiri.pockd.protocol.EventStreamItem
import dev.nonbiri.pockd.protocol.ProtocolFrames
import dev.nonbiri.pockd.ui.MainActivity

class LinuxContainerService : Service() {
    private val exceptionHandler = CoroutineExceptionHandler { _, _ -> }
    private val scope = CoroutineScope(
        SupervisorJob() + kotlinx.coroutines.Dispatchers.Main.immediate + exceptionHandler,
    )
    private lateinit var repository: LinuxRepository
    private lateinit var notifications: NotificationManagerCompat
    private var wakeLock: PowerManager.WakeLock? = null
    private var eventJob: Job? = null
    private var alertSerial = ALERT_ID_BASE
    private var askRequestSerial = 0
    private val askNotificationIds = LinkedHashMap<String, Int>()
    private var promoted = false
    private var connectivityManager: ConnectivityManager? = null
    private var networkCallback: ConnectivityManager.NetworkCallback? = null

    override fun onCreate() {
        super.onCreate()
        repository = (application as LinuxApplication).repository
        notifications = NotificationManagerCompat.from(this)
        createChannels()
        registerNetworkDnsCallback()
        scope.launch {
            repository.state.collectLatest { state ->
                applyWakeLock(WakeLockPolicy.desired(state))
                if (promoted) {
                    notifications.notifySafely(STATUS_ID, buildStatusNotification(state))
                }
            }
        }
        scope.launch {
            repository.state
                .map { state -> state.paired }
                .distinctUntilChanged()
                .collectLatest { paired ->
                    if (paired) {
                        ensureEventStream()
                    } else {
                        cancelEventStream()
                    }
                }
        }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP || !repository.tokenStore.isPaired()) {
            if (!promoted) {
                promote()
            }
            stopEverything()
            return START_NOT_STICKY
        }
        val inForeground = promote()
        if (!inForeground && intent == null) {
            stopEverything()
            return START_NOT_STICKY
        }
        when (intent?.action) {
            ACTION_TOGGLE_KEEP_AWAKE -> scope.launch {
                repository.setKeepAwake(!repository.state.value.keepAwake)
            }

            ACTION_REFRESH -> scope.launch { repository.refresh() }

            ACTION_ASK_CHOICE -> handleAskChoiceIntent(intent)

            ACTION_ASK_TEXT_REPLY -> handleAskTextReplyIntent(intent)
        }
        ensureEventStream()
        return if (inForeground) START_STICKY else START_NOT_STICKY
    }

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onDestroy() {
        unregisterNetworkDnsCallback()
        clearAskNotifications()
        cancelEventStream()
        applyWakeLock(false)
        scope.cancel()
        promoted = false
        super.onDestroy()
    }

    private fun promote(): Boolean {
        val notification = buildStatusNotification(repository.state.value)
        return try {
            val foregroundType = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
            } else {
                0
            }
            ServiceCompat.startForeground(
                this,
                STATUS_ID,
                notification,
                foregroundType,
            )
            promoted = true
            true
        } catch (denied: ForegroundServiceStartNotAllowedException) {
            promoted = false
            false
        } catch (error: Throwable) {
            promoted = false
            false
        }
    }

    private fun stopEverything() {
        clearAskNotifications()
        cancelEventStream()
        applyWakeLock(false)
        repository.controller.detach()
        ServiceCompat.stopForeground(this, ServiceCompat.STOP_FOREGROUND_REMOVE)
        promoted = false
        stopSelf()
    }

    private fun ensureEventStream() {
        if (eventJob?.isActive == true) {
            return
        }
        if (!repository.tokenStore.isPaired()) {
            return
        }
        eventJob = scope.launch {
            DaemonClient.eventStream(clientProvider = { repository.client() }).collect { item ->
                handleStreamItem(item)
            }
        }
    }

    private fun cancelEventStream() {
        eventJob?.cancel()
        eventJob = null
    }

    private suspend fun handleStreamItem(item: EventStreamItem) {
        when (item) {
            is EventStreamItem.Connected -> {
                clearAskNotifications()
                repository.markReachable(true)
                repository.refresh()
                val dnsServers = repository.currentAndroidDnsServers()
                if (dnsServers.isNotEmpty() && repository.state.value.status.isRunning) {
                    repository.syncDnsBackground(dnsServers)
                }
            }

            is EventStreamItem.Disconnected -> {
                repository.markReachable(false, item.upgradeRequired)
                if (!repository.tokenStore.isPaired()) {
                    cancelEventStream()
                }
            }

            is EventStreamItem.Received -> handleEvent(item.event)
        }
    }

    private fun handleEvent(event: DaemonEvent) {
        repository.applyEvent(event)
        when (event) {
            is DaemonEvent.OpenUrl -> handleOpenUrl(event.url)
            is DaemonEvent.Notify -> handleNotify(event)
            is DaemonEvent.Ask -> handleAsk(event)
            is DaemonEvent.AskClosed -> handleAskClosed(event)
            is DaemonEvent.FocusApp -> bringTerminalToFront()
            is DaemonEvent.Ping -> {
                if (WakeLockPolicy.desired(repository.state.value)) {
                    applyWakeLock(true)
                }
            }

            else -> Unit
        }
    }

    private fun bringTerminalToFront() {
        val intent = Intent(this, MainActivity::class.java).apply {
            addFlags(
                Intent.FLAG_ACTIVITY_NEW_TASK or
                    Intent.FLAG_ACTIVITY_REORDER_TO_FRONT or
                    Intent.FLAG_ACTIVITY_SINGLE_TOP,
            )
        }
        runCatching { startActivity(intent) }
    }

    private fun registerNetworkDnsCallback() {
        val manager = getSystemService(ConnectivityManager::class.java) ?: return
        val callback = object : ConnectivityManager.NetworkCallback() {
            override fun onLinkPropertiesChanged(network: Network, linkProperties: LinkProperties) {
                val servers = repository.extractDnsAddresses(linkProperties)
                if (servers.isNotEmpty()) {
                    scope.launch {
                        if (repository.tokenStore.isPaired() && repository.state.value.status.isRunning) {
                            repository.syncDnsBackground(servers)
                        }
                    }
                }
            }
        }
        connectivityManager = manager
        networkCallback = callback
        runCatching { manager.registerDefaultNetworkCallback(callback) }
    }

    private fun unregisterNetworkDnsCallback() {
        val manager = connectivityManager
        val callback = networkCallback
        connectivityManager = null
        networkCallback = null
        if (manager != null && callback != null) {
            runCatching { manager.unregisterNetworkCallback(callback) }
        }
    }

    private fun handleOpenUrl(url: String) {
        val outcome = BrowserLauncher.launch(this, url, repository.foreground.value)
        if (outcome == BrowserLauncher.Outcome.LAUNCHED || outcome == BrowserLauncher.Outcome.REJECTED) {
            return
        }
        val builder = NotificationCompat.Builder(this, CHANNEL_ALERTS)
            .setSmallIcon(R.drawable.ic_terminal)
            .setContentTitle(getString(R.string.notification_open_url_title))
            .setContentText(url)
            .setStyle(NotificationCompat.BigTextStyle().bigText(url))
            .setPriority(NotificationCompat.PRIORITY_HIGH)
            .setCategory(NotificationCompat.CATEGORY_RECOMMENDATION)
            .setAutoCancel(true)
        chromePendingIntent(url)?.let { pending ->
            builder.setContentIntent(pending)
            builder.addAction(
                R.drawable.ic_open_in_new,
                getString(R.string.action_open_in_chrome),
                pending,
            )
        }
        notifications.notifySafely(nextAlertId(), builder.build())
    }

    private fun handleNotify(event: DaemonEvent.Notify) {
        val title = event.title.ifBlank { getString(R.string.app_name) }
        val builder = NotificationCompat.Builder(this, CHANNEL_ALERTS)
            .setSmallIcon(R.drawable.ic_terminal)
            .setContentTitle(title)
            .setContentText(event.body.lineSequence().firstOrNull().orEmpty())
            .setStyle(NotificationCompat.BigTextStyle().bigText(event.body))
            .setPriority(NotificationCompat.PRIORITY_HIGH)
            .setCategory(NotificationCompat.CATEGORY_MESSAGE)
            .setAutoCancel(true)
        val url = event.url
        val pending = url?.let(::chromePendingIntent)
        if (pending != null) {
            builder.setContentIntent(pending)
            builder.addAction(
                R.drawable.ic_open_in_new,
                getString(R.string.action_open_in_chrome),
                pending,
            )
        } else {
            builder.setContentIntent(activityPendingIntent())
        }
        val identifier = event.tag?.let { TAG_ID_BASE + (it.hashCode() and 0xFFFF) } ?: nextAlertId()
        notifications.notifySafely(identifier, builder.build())
    }

    private fun handleAsk(event: DaemonEvent.Ask) {
        val choices = event.choices.take(ProtocolFrames.MAX_CHOICES)
        if (!event.allowText && choices.isEmpty()) {
            return
        }
        val title = event.title.ifBlank { getString(R.string.app_name) }
        val identifier = nextAlertId()
        askNotificationIds[event.id] = identifier
        val builder = NotificationCompat.Builder(this, CHANNEL_ALERTS)
            .setSmallIcon(R.drawable.ic_terminal)
            .setContentTitle(title)
            .setContentText(event.body.lineSequence().firstOrNull().orEmpty())
            .setStyle(NotificationCompat.BigTextStyle().bigText(event.body))
            .setPriority(NotificationCompat.PRIORITY_HIGH)
            .setCategory(NotificationCompat.CATEGORY_MESSAGE)
            .setAutoCancel(false)
            .setContentIntent(activityPendingIntent())

        if (event.allowText) {
            val remoteInputBuilder = RemoteInput.Builder(KEY_TEXT_REPLY)
                .setLabel(getString(R.string.hint_reply))
            if (choices.isNotEmpty()) {
                remoteInputBuilder.setChoices(choices.toTypedArray())
            }
            builder.addAction(
                NotificationCompat.Action.Builder(
                    0,
                    getString(R.string.action_reply),
                    askRemoteInputPendingIntent(event.id, identifier),
                )
                    .addRemoteInput(remoteInputBuilder.build())
                    .setAllowGeneratedReplies(false)
                    .setShowsUserInterface(false)
                    .build(),
            )
        } else {
            for (choice in choices) {
                builder.addAction(
                    NotificationCompat.Action.Builder(
                        0,
                        choice,
                        askChoicePendingIntent(event.id, choice, identifier),
                    )
                        .setShowsUserInterface(false)
                        .build(),
                )
            }
        }
        notifications.notifySafely(identifier, builder.build())
    }

    private fun handleAskClosed(event: DaemonEvent.AskClosed) {
        val identifier = askNotificationIds.remove(event.id) ?: return
        runCatching { notifications.cancel(identifier) }
    }

    private fun handleAskChoiceIntent(intent: Intent) {
        val askId = intent.getStringExtra(EXTRA_ASK_ID)?.takeIf { it.isNotEmpty() } ?: return
        val reply = normalizeAskReply(intent.getStringExtra(EXTRA_ASK_REPLY).orEmpty()) ?: return
        val identifier = askNotificationIds.remove(askId)
            ?: intent.getIntExtra(EXTRA_NOTIFICATION_ID, -1)
        scope.launch {
            val delivered = repository.replyToAsk(askId, reply)
            if (identifier >= 0) {
                if (delivered.isSuccess) {
                    runCatching { notifications.cancel(identifier) }
                } else {
                    postAskFailure(identifier, delivered.exceptionOrNull()?.message)
                }
            }
        }
    }

    private fun handleAskTextReplyIntent(intent: Intent) {
        val askId = intent.getStringExtra(EXTRA_ASK_ID)?.takeIf { it.isNotEmpty() } ?: return
        val remoteReply = RemoteInput.getResultsFromIntent(intent)
            ?.getCharSequence(KEY_TEXT_REPLY)
            ?.toString()
            ?: return
        val identifier = askNotificationIds.remove(askId)
            ?: intent.getIntExtra(EXTRA_NOTIFICATION_ID, -1)
        val reply = normalizeAskReply(remoteReply)
        if (reply == null) {
            if (identifier >= 0) {
                postAskFailure(identifier, "reply was empty or invalid")
            }
            return
        }
        scope.launch {
            val delivered = repository.replyToAsk(askId, reply)
            if (identifier >= 0) {
                if (delivered.isSuccess) {
                    val ack = NotificationCompat.Builder(this@LinuxContainerService, CHANNEL_ALERTS)
                        .setSmallIcon(R.drawable.ic_terminal)
                        .setContentTitle(getString(R.string.notification_ask_replied, reply))
                        .setSilent(true)
                        .setOnlyAlertOnce(true)
                        .setAutoCancel(true)
                        .setTimeoutAfter(ASK_REPLY_ACK_TIMEOUT_MS)
                        .setContentIntent(activityPendingIntent())
                        .build()
                    notifications.notifySafely(identifier, ack)
                } else {
                    postAskFailure(identifier, delivered.exceptionOrNull()?.message)
                }
            }
        }
    }

    private fun normalizeAskReply(raw: String): String? {
        val cleaned = raw.replace("\r\n", "\n").replace('\r', '\n').replace('\t', ' ').trim()
        if (cleaned.isEmpty()) {
            return null
        }
        val filtered = buildString(cleaned.length) {
            for (ch in cleaned) {
                val code = ch.code
                if (ch == '\n' || (code >= 0x20 && code != 0x7F && code !in 0x80..0x9F &&
                        code !in 0x202A..0x202E && code !in 0x2066..0x2069)
                ) {
                    append(ch)
                }
            }
        }.trim()
        if (filtered.isEmpty()) {
            return null
        }
        val bounded = truncateUtf8(filtered, ProtocolFrames.MAX_REPLY_BYTES)
        return bounded.takeIf { ProtocolFrames.isValidReply(it) }
    }

    private fun truncateUtf8(text: String, maxBytes: Int): String {
        if (text.toByteArray(Charsets.UTF_8).size <= maxBytes) {
            return text
        }
        val out = StringBuilder()
        var total = 0
        var offset = 0
        while (offset < text.length) {
            val cp = text.codePointAt(offset)
            val step = Character.charCount(cp)
            val width = when {
                cp <= 0x7F -> 1
                cp <= 0x7FF -> 2
                cp <= 0xFFFF -> 3
                else -> 4
            }
            if (total + width > maxBytes) {
                break
            }
            out.appendCodePoint(cp)
            total += width
            offset += step
        }
        return out.toString()
    }

    private fun postAskFailure(identifier: Int, reason: String?) {
        val detail = reason?.takeIf { it.isNotBlank() } ?: "Could not deliver reply"
        val alert = NotificationCompat.Builder(this, CHANNEL_ALERTS)
            .setSmallIcon(R.drawable.ic_terminal)
            .setContentTitle(getString(R.string.app_name))
            .setContentText(detail)
            .setAutoCancel(true)
            .setTimeoutAfter(ASK_REPLY_ACK_TIMEOUT_MS * 3)
            .setContentIntent(activityPendingIntent())
            .build()
        notifications.notifySafely(identifier, alert)
    }

    private fun clearAskNotifications() {
        val ids = askNotificationIds.values.toList()
        askNotificationIds.clear()
        for (identifier in ids) {
            runCatching { notifications.cancel(identifier) }
        }
    }

    private fun buildStatusNotification(state: LinuxState): Notification {
        val headline = when {
            !state.paired -> getString(R.string.notification_unpaired)
            state.daemonUpgradeRequired -> getString(R.string.notification_update_daemon)
            !state.reachable -> getString(R.string.notification_offline)
            state.status.state == DaemonStatus.STATE_RUNNING ||
                state.status.state == DaemonStatus.STATE_HOST_PTY -> getString(R.string.notification_running)

            else -> getString(R.string.notification_stopped)
        }
        val detail = if (WakeLockPolicy.desired(state)) {
            getString(R.string.notification_keep_awake_on)
        } else {
            getString(R.string.notification_keep_awake_off)
        }
        return NotificationCompat.Builder(this, CHANNEL_STATUS)
            .setSmallIcon(R.drawable.ic_terminal)
            .setContentTitle(headline)
            .setContentText(detail)
            .setPriority(NotificationCompat.PRIORITY_LOW)
            .setCategory(NotificationCompat.CATEGORY_SERVICE)
            .setOngoing(true)
            .setShowWhen(false)
            .setOnlyAlertOnce(true)
            .setContentIntent(activityPendingIntent())
            .addAction(R.drawable.ic_terminal, getString(R.string.action_open), activityPendingIntent())
            .addAction(
                R.drawable.ic_keep_awake,
                getString(R.string.action_keep_awake),
                servicePendingIntent(ACTION_TOGGLE_KEEP_AWAKE, REQUEST_KEEP_AWAKE),
            )
            .addAction(
                R.drawable.ic_stop,
                getString(R.string.action_stop),
                servicePendingIntent(ACTION_STOP, REQUEST_STOP),
            )
            .build()
    }

    private fun applyWakeLock(desired: Boolean) {
        if (desired) {
            val existing = wakeLock
            if (existing != null) {
                runCatching { existing.acquire(WAKE_LOCK_TIMEOUT_MS) }
                return
            }
            val manager = getSystemService(PowerManager::class.java) ?: return
            val lock = manager.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, WAKE_LOCK_TAG)
            lock.setReferenceCounted(false)
            runCatching { lock.acquire(WAKE_LOCK_TIMEOUT_MS) }
            wakeLock = lock
            return
        }
        wakeLock?.let { lock ->
            if (lock.isHeld) {
                runCatching { lock.release() }
            }
        }
        wakeLock = null
    }

    private fun createChannels() {
        val manager = getSystemService(NotificationManager::class.java) ?: return
        val status = NotificationChannel(
            CHANNEL_STATUS,
            getString(R.string.channel_status_name),
            NotificationManager.IMPORTANCE_LOW,
        )
        status.description = getString(R.string.channel_status_description)
        status.setShowBadge(false)
        val alerts = NotificationChannel(
            CHANNEL_ALERTS,
            getString(R.string.channel_alerts_name),
            NotificationManager.IMPORTANCE_HIGH,
        )
        alerts.description = getString(R.string.channel_alerts_description)
        manager.createNotificationChannel(status)
        manager.createNotificationChannel(alerts)
    }

    private fun activityPendingIntent(): PendingIntent {
        val intent = Intent(this, MainActivity::class.java)
        intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP)
        return PendingIntent.getActivity(
            this,
            REQUEST_OPEN,
            intent,
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
    }

    private fun servicePendingIntent(action: String, requestCode: Int): PendingIntent {
        val intent = Intent(this, LinuxContainerService::class.java)
        intent.action = action
        return PendingIntent.getForegroundService(
            this,
            requestCode,
            intent,
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
    }

    private fun askChoicePendingIntent(askId: String, choice: String, notificationId: Int): PendingIntent {
        val intent = Intent(this, LinuxContainerService::class.java)
            .setAction(ACTION_ASK_CHOICE)
            .putExtra(EXTRA_ASK_ID, askId)
            .putExtra(EXTRA_ASK_REPLY, choice)
            .putExtra(EXTRA_NOTIFICATION_ID, notificationId)
        return PendingIntent.getForegroundService(
            this,
            nextAskRequestCode(),
            intent,
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
    }

    private fun askRemoteInputPendingIntent(askId: String, notificationId: Int): PendingIntent {
        val intent = Intent(this, LinuxContainerService::class.java)
            .setAction(ACTION_ASK_TEXT_REPLY)
            .putExtra(EXTRA_ASK_ID, askId)
            .putExtra(EXTRA_NOTIFICATION_ID, notificationId)
        return PendingIntent.getForegroundService(
            this,
            nextAskRequestCode(),
            intent,
            PendingIntent.FLAG_MUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
    }

    private fun nextAskRequestCode(): Int {
        askRequestSerial = (askRequestSerial + 1) % REQUEST_ASK_SPAN
        return REQUEST_ASK_BASE + askRequestSerial
    }

    private fun chromePendingIntent(url: String): PendingIntent? {
        val intent = BrowserLauncher.resolvedIntent(this, url) ?: return null
        return PendingIntent.getActivity(
            this,
            REQUEST_CHROME_BASE + (url.hashCode() and 0xFFFF),
            intent,
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
    }

    private fun nextAlertId(): Int {
        alertSerial += 1
        if (alertSerial > ALERT_ID_BASE + ALERT_ID_SPAN) {
            alertSerial = ALERT_ID_BASE
        }
        return alertSerial
    }

    private fun NotificationManagerCompat.notifySafely(identifier: Int, notification: Notification) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            val granted = ContextCompat.checkSelfPermission(
                this@LinuxContainerService,
                Manifest.permission.POST_NOTIFICATIONS,
            ) == PackageManager.PERMISSION_GRANTED
            if (!granted) {
                return
            }
        }
        runCatching { notify(identifier, notification) }
    }

    companion object {
        const val CHANNEL_STATUS: String = "linux_status"
        const val CHANNEL_ALERTS: String = "agent_alerts"
        const val ACTION_TOGGLE_KEEP_AWAKE: String = "dev.nonbiri.pockd.action.TOGGLE_KEEP_AWAKE"
        const val ACTION_STOP: String = "dev.nonbiri.pockd.action.STOP_SERVICE"
        const val ACTION_REFRESH: String = "dev.nonbiri.pockd.action.REFRESH"
        const val ACTION_ASK_CHOICE: String = "dev.nonbiri.pockd.action.ASK_CHOICE"
        const val ACTION_ASK_TEXT_REPLY: String = "dev.nonbiri.pockd.action.ASK_TEXT_REPLY"
        const val EXTRA_ASK_ID: String = "dev.nonbiri.pockd.extra.ASK_ID"
        const val EXTRA_ASK_REPLY: String = "dev.nonbiri.pockd.extra.ASK_REPLY"
        const val EXTRA_NOTIFICATION_ID: String = "dev.nonbiri.pockd.extra.NOTIFICATION_ID"
        const val KEY_TEXT_REPLY: String = "pockd_ask_reply"
        const val WAKE_LOCK_TAG: String = "Linux:AgentWakeLock"

        private const val STATUS_ID = 1
        private const val ALERT_ID_BASE = 1000
        private const val ALERT_ID_SPAN = 200
        private const val TAG_ID_BASE = 200000
        private const val REQUEST_OPEN = 10
        private const val REQUEST_KEEP_AWAKE = 11
        private const val REQUEST_STOP = 12
        private const val REQUEST_CHROME_BASE = 500000
        private const val REQUEST_ASK_BASE = 700000
        private const val REQUEST_ASK_SPAN = 100000
        private const val ASK_REPLY_ACK_TIMEOUT_MS = 1500L
        private const val WAKE_LOCK_TIMEOUT_MS = 6L * 60L * 60L * 1000L

        fun ensureRunning(context: Context) {
            val intent = Intent(context, LinuxContainerService::class.java)
            intent.action = ACTION_REFRESH
            try {
                context.startForegroundService(intent)
            } catch (denied: ForegroundServiceStartNotAllowedException) {
                runCatching { context.startService(intent) }
            } catch (error: Throwable) {
                runCatching { context.startService(intent) }
            }
        }

        fun stopService(context: Context) {
            runCatching {
                context.stopService(Intent(context, LinuxContainerService::class.java))
            }
        }
    }
}
