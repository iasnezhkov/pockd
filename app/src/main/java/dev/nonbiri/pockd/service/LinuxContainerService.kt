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
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.os.BatteryManager
import android.os.Build
import android.os.IBinder
import android.os.PowerManager
import android.os.SystemClock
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
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.collectLatest
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.drop
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import dev.nonbiri.pockd.LinuxApplication
import dev.nonbiri.pockd.R
import dev.nonbiri.pockd.protocol.DaemonClient
import dev.nonbiri.pockd.protocol.DaemonEvent
import dev.nonbiri.pockd.protocol.DaemonStatus
import dev.nonbiri.pockd.protocol.EventStreamItem
import dev.nonbiri.pockd.protocol.PhoneRpcRequestEvent
import dev.nonbiri.pockd.protocol.ProtocolFrames
import dev.nonbiri.pockd.service.phone.PhonePolicy
import dev.nonbiri.pockd.ui.ApprovalActivity
import dev.nonbiri.pockd.ui.MainActivity

private data class GuardTrigger(
    val desired: Boolean,
    val timeout: KeepAwakeTimeout,
    val floor: BatteryFloor,
) {
    constructor(state: LinuxState) : this(
        WakeLockPolicy.desired(state),
        state.keepAwakeTimeout,
        state.keepAwakeFloor,
    )
}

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
    private var batteryReceiver: BroadcastReceiver? = null
    private var screenOffReceiver: BroadcastReceiver? = null
    private val phoneRpcNotificationIds = LinkedHashMap<String, Int>()
    private var battery = BatteryReading()
    private var guard = GuardState()
    private var plan = WakeLockPlan()
    private var guardJob: Job? = null
    private val tabDoneTracker = TabDoneAlertTracker()

    override fun onCreate() {
        super.onCreate()
        repository = (application as LinuxApplication).repository
        guard = repository.restoreKeepAwakeGuard(
            SystemClock.elapsedRealtime(),
            System.currentTimeMillis(),
        )
        notifications = NotificationManagerCompat.from(this)
        createChannels()
        registerNetworkDnsCallback()
        registerBatteryReceiver()
        registerScreenOffReceiver()
        scope.launch {
            repository.state
                .map { state -> GuardTrigger(state) }
                .distinctUntilChanged()
                .collectLatest { evaluateGuard() }
        }
        scope.launch {
            repository.state.collectLatest { state ->
                if (promoted) {
                    notifications.notifySafely(STATUS_ID, buildStatusNotification(state))
                }
            }
        }
        scope.launch {
            repository.keepAwakeRearm.drop(1).collectLatest { rearmGuard() }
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
        scope.launch {
            repository.tabRenames.collect { (oldName, newName) ->
                tabDoneTracker.rename(oldName, newName)
                runCatching { notifications.cancel(tabDoneNotificationTag(oldName), TAB_DONE_ID) }
            }
        }
        scope.launch {
            var tick = 0
            while (isActive) {
                delay(TAB_DONE_POLL_MS)
                val initial = repository.state.value
                val initialRunning = initial.paired && initial.reachable && initial.status.isRunning
                if (!initialRunning) {
                    tabDoneTracker.reset()
                    continue
                }
                if (!repository.foreground.value && initial.notifyTabDone && tick % 2 == 0) {
                    repository.refreshSessionActivity()
                }
                tick += 1
                val current = repository.state.value
                val running = current.paired && current.reachable && current.status.isRunning
                if (!running) {
                    tabDoneTracker.reset()
                    continue
                }
                val fg = repository.foreground.value
                val finished = tabDoneTracker.evaluate(
                    signals = repository.tabActivity.value,
                    tabs = current.tabs,
                    foreground = fg,
                    enabled = current.notifyTabDone,
                    nowMs = MonotonicClock.nowMs(),
                )
                for (tabName in finished) {
                    postTabDoneNotification(tabName)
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
            ACTION_TOGGLE_KEEP_AWAKE -> handleToggleKeepAwake()

            ACTION_REFRESH -> scope.launch { repository.refresh() }

            ACTION_ASK_CHOICE -> handleAskChoiceIntent(intent)

            ACTION_ASK_TEXT_REPLY -> handleAskTextReplyIntent(intent)

            ACTION_PHONE_KILL -> scope.launch { repository.killPhoneControl() }
        }
        ensureEventStream()
        return if (inForeground) START_STICKY else START_NOT_STICKY
    }

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onDestroy() {
        unregisterNetworkDnsCallback()
        unregisterBatteryReceiver()
        unregisterScreenOffReceiver()
        stopGuardTick()
        tabDoneTracker.reset()
        clearAskNotifications()
        clearPhoneRpcNotifications()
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
        stopGuardTick()
        tabDoneTracker.reset()
        guard = GuardState(armedAtElapsedMs = guard.armedAtElapsedMs)
        plan = WakeLockPlan()
        repository.publishKeepAwakeGuard(GuardTrip.NONE, -1, -1)
        runCatching { notifications.cancel(GUARD_ALERT_ID) }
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
                val recovered = repository.recoverPendingPhoneRequests()
                for (req in recovered) {
                    handlePhoneRpc(req)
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
        val unpluggedGrantedLabel = if (event is DaemonEvent.Usb &&
            event.action == ProtocolFrames.USB_ACTION_UNPLUGGED
        ) {
            val usb = repository.state.value.usb
            if (usb.grants.any { it.id == event.id }) {
                UsbStateRules.deviceLabel(usb, event.id)
            } else {
                null
            }
        } else {
            null
        }
        repository.applyEvent(event)
        when (event) {
            is DaemonEvent.OpenUrl -> handleOpenUrl(event.url)
            is DaemonEvent.Notify -> handleNotify(event)
            is DaemonEvent.Ask -> handleAsk(event)
            is DaemonEvent.AskClosed -> handleAskClosed(event)
            is DaemonEvent.FocusApp -> bringTerminalToFront()
            is DaemonEvent.ShowQr -> handleShowQr(event)
            is DaemonEvent.Usb -> {
                if (unpluggedGrantedLabel != null && !repository.foreground.value) {
                    handleUsbUnplugged(unpluggedGrantedLabel)
                }
            }
            is DaemonEvent.PhoneRpc -> handlePhoneRpc(event.request)
            is DaemonEvent.PhoneRpcClosed -> {
                val id = phoneRpcNotificationIds.remove(event.id)
                if (id != null) {
                    runCatching { notifications.cancel(id) }
                }
            }
            is DaemonEvent.PhoneKill -> clearPhoneRpcNotifications()
            is DaemonEvent.PhoneCircuitBreaker -> {
                clearPhoneRpcNotifications()
                postCircuitBreakerAlert(event.targetPackage, event.callerComm)
            }
            else -> Unit
        }
    }

    private fun handleUsbUnplugged(label: String) {
        val builder = NotificationCompat.Builder(this, CHANNEL_ALERTS)
            .setSmallIcon(R.drawable.ic_terminal)
            .setContentTitle(getString(R.string.label_usb))
            .setContentText(getString(R.string.feedback_usb_unplugged, label))
            .setContentIntent(activityPendingIntent())
            .setAutoCancel(true)
            .setPriority(NotificationCompat.PRIORITY_DEFAULT)
            .setCategory(NotificationCompat.CATEGORY_STATUS)
        notifications.notifySafely(nextAlertId(), builder.build())
    }

    private fun handleShowQr(event: DaemonEvent.ShowQr) {
        repository.onShowQr(event)
        if (repository.foreground.value) {
            bringTerminalToFront()
            return
        }
        val builder = NotificationCompat.Builder(this, CHANNEL_ALERTS)
            .setSmallIcon(R.drawable.ic_terminal)
            .setContentTitle(getString(R.string.notification_handoff_qr_title))
            .setContentText(
                event.title.ifEmpty { getString(R.string.notification_handoff_qr_body) },
            )
            .setContentIntent(activityPendingIntent())
            .setAutoCancel(true)
            .setPriority(NotificationCompat.PRIORITY_HIGH)
            .setCategory(NotificationCompat.CATEGORY_RECOMMENDATION)
        notifications.notifySafely(nextAlertId(), builder.build())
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

    private fun handleToggleKeepAwake() {
        val latched = guard.trip != GuardTrip.NONE
        val next = latched || !repository.state.value.keepAwake
        if (next) {
            rearmGuard()
        }
        scope.launch {
            repository.setKeepAwake(next).onFailure { error ->
                postKeepAwakeFailure(error.message)
            }
        }
    }

    private fun rearmGuard() {
        armGuardAt(SystemClock.elapsedRealtime())
        runCatching { notifications.cancel(GUARD_ALERT_ID) }
        evaluateGuard()
    }

    private fun armGuardAt(nowElapsedMs: Long) {
        guard = WakeLockPolicy.arm(nowElapsedMs)
        repository.persistKeepAwakeArm(
            guard.armedAtElapsedMs,
            WakeLockPolicy.bootMarkerMs(System.currentTimeMillis(), nowElapsedMs),
        )
    }

    private fun registerBatteryReceiver() {
        val receiver = object : BroadcastReceiver() {
            override fun onReceive(context: Context?, intent: Intent?) {
                if (intent != null) {
                    onBatteryIntent(intent)
                }
            }
        }
        batteryReceiver = receiver
        val sticky = runCatching {
            ContextCompat.registerReceiver(
                this,
                receiver,
                IntentFilter(Intent.ACTION_BATTERY_CHANGED),
                ContextCompat.RECEIVER_NOT_EXPORTED,
            )
        }.getOrNull()
        if (sticky != null) {
            onBatteryIntent(sticky)
        }
    }

    private fun unregisterBatteryReceiver() {
        val receiver = batteryReceiver
        batteryReceiver = null
        if (receiver != null) {
            runCatching { unregisterReceiver(receiver) }
        }
    }

    private fun registerScreenOffReceiver() {
        val receiver = object : BroadcastReceiver() {
            override fun onReceive(context: Context?, intent: Intent?) {
                if (intent?.action == Intent.ACTION_SCREEN_OFF) {
                    scope.launch { repository.onScreenLocked() }
                }
            }
        }
        screenOffReceiver = receiver
        runCatching {
            ContextCompat.registerReceiver(
                this,
                receiver,
                IntentFilter(Intent.ACTION_SCREEN_OFF),
                ContextCompat.RECEIVER_NOT_EXPORTED,
            )
        }
    }

    private fun unregisterScreenOffReceiver() {
        val receiver = screenOffReceiver
        screenOffReceiver = null
        if (receiver != null) {
            runCatching { unregisterReceiver(receiver) }
        }
    }

    private fun handlePhoneRpc(request: PhoneRpcRequestEvent) {
        if (!request.requiresApproval) {
            scope.launch {
                repository.executePhoneRpcNow(
                    request = request,
                    isForeground = repository.foreground.value,
                )
            }
            return
        }
        repository.enqueuePendingPhoneApproval(request)
        if (!repository.foreground.value) {
            postPhoneApprovalNotification(request)
        }
    }

    private fun postPhoneApprovalNotification(request: PhoneRpcRequestEvent) {
        val identifier = phoneRpcNotificationIds[request.id] ?: nextAlertId().also {
            phoneRpcNotificationIds[request.id] = it
        }
        val intent = Intent(this, ApprovalActivity::class.java).apply {
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP)
            putExtra(ApprovalActivity.EXTRA_RPC_ID, request.id)
        }
        val pending = PendingIntent.getActivity(
            this,
            REQUEST_PHONE_APPROVAL_BASE + (request.id.hashCode() and 0xFFFF),
            intent,
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
        val callerLabel = PhonePolicy.sanitizeDisplay(request.caller.comm, 24, false)
        val body = getString(R.string.notification_phone_approval_body, callerLabel, request.op)
        val builder = NotificationCompat.Builder(this, CHANNEL_ALERTS)
            .setSmallIcon(R.drawable.ic_terminal)
            .setContentTitle(getString(R.string.notification_phone_approval_title))
            .setContentText(body)
            .setStyle(NotificationCompat.BigTextStyle().bigText(body))
            .setPriority(NotificationCompat.PRIORITY_HIGH)
            .setCategory(NotificationCompat.CATEGORY_CALL)
            .setAutoCancel(true)
            .setContentIntent(pending)
            .addAction(0, getString(R.string.phone_action_review), pending)
            .addAction(
                R.drawable.ic_stop,
                getString(R.string.phone_action_kill_short),
                servicePendingIntent(ACTION_PHONE_KILL, REQUEST_PHONE_KILL),
            )
        notifications.notifySafely(identifier, builder.build())
    }

    private fun postCircuitBreakerAlert(pkg: String, callerComm: String) {
        val body = getString(
            R.string.notification_phone_circuit_breaker_body,
            PhonePolicy.sanitizeDisplay(callerComm.ifEmpty { "agent" }, 24, false),
            PhonePolicy.sanitizeDisplay(pkg.ifEmpty { "protected app" }, 48, false),
        )
        val builder = NotificationCompat.Builder(this, CHANNEL_ALERTS)
            .setSmallIcon(R.drawable.ic_stop)
            .setContentTitle(getString(R.string.notification_phone_circuit_breaker_title))
            .setContentText(body)
            .setStyle(NotificationCompat.BigTextStyle().bigText(body))
            .setPriority(NotificationCompat.PRIORITY_HIGH)
            .setCategory(NotificationCompat.CATEGORY_ERROR)
            .setAutoCancel(true)
            .setContentIntent(activityPendingIntent())
        notifications.notifySafely(nextAlertId(), builder.build())
    }

    private fun clearPhoneRpcNotifications() {
        val ids = phoneRpcNotificationIds.values.toList()
        phoneRpcNotificationIds.clear()
        for (id in ids) {
            runCatching { notifications.cancel(id) }
        }
    }

    private fun onBatteryIntent(intent: Intent) {
        battery = WakeLockPolicy.reading(
            level = intent.getIntExtra(BatteryManager.EXTRA_LEVEL, -1),
            scale = intent.getIntExtra(BatteryManager.EXTRA_SCALE, -1),
            plugged = intent.getIntExtra(BatteryManager.EXTRA_PLUGGED, -1),
            status = intent.getIntExtra(BatteryManager.EXTRA_STATUS, 0),
        )
        evaluateGuard()
    }

    private fun evaluateGuard() {
        val state = repository.state.value
        val now = SystemClock.elapsedRealtime()
        val timeout = state.keepAwakeTimeout
        val floor = state.keepAwakeFloor
        val wanted = WakeLockPolicy.desired(state)

        if (WakeLockPolicy.selfRearmable(guard, battery, floor)) {
            armGuardAt(now)
            runCatching { notifications.cancel(GUARD_ALERT_ID) }
        }
        if (wanted && guard.armedAtElapsedMs == 0L) {
            armGuardAt(now)
        }
        if (!wanted && guard.trip == GuardTrip.NONE) {
            guard = WakeLockPolicy.relax(guard)
        }

        val evaluated = WakeLockPolicy.evaluate(state, timeout, floor, guard, battery, now)
        if (evaluated.fired != GuardTrip.NONE) {
            guard = guard.copy(trip = evaluated.fired, trippedAtPercent = battery.percent)
            applyWakeLock(false)
            postGuardAlert(evaluated.fired, timeout, guard.trippedAtPercent)
            scope.launch { repository.setKeepAwake(false) }
        } else if (evaluated.hold) {
            if (WakeLockPolicy.leaseDueForRenewal(guard, now)) {
                guard = guard.copy(leaseExpiresElapsedMs = WakeLockPolicy.leaseDeadlineMs(now))
            }
            applyWakeLock(true)
        } else {
            applyWakeLock(false)
            if (WakeLockPolicy.blocked(state, guard, evaluated) &&
                WakeLockPolicy.shouldEchoRefusal(guard, now)
            ) {
                guard = WakeLockPolicy.noteRefusal(guard, now)
                postBlockedAlert(battery.percent)
                scope.launch { repository.setKeepAwake(false) }
            }
        }
        plan = evaluated
        startOrStopGuardTick(evaluated.hold)
        repository.publishKeepAwakeGuard(
            trip = guard.trip,
            remainingMinutes = WakeLockPolicy.remainingMinutes(evaluated.remainingMs),
            trippedAtPercent = guard.trippedAtPercent,
        )
        if (promoted) {
            notifications.notifySafely(STATUS_ID, buildStatusNotification(repository.state.value))
        }
    }

    private fun startOrStopGuardTick(hold: Boolean) {
        if (!hold) {
            stopGuardTick()
            return
        }
        if (guardJob?.isActive == true) {
            return
        }
        guardJob = scope.launch {
            while (isActive) {
                delay(WakeLockPolicy.TICK_MS)
                evaluateGuard()
            }
        }
    }

    private fun stopGuardTick() {
        guardJob?.cancel()
        guardJob = null
    }

    private fun timeoutLabel(timeout: KeepAwakeTimeout): String =
        getString(KeepAwakeLabels.timeoutRes(timeout))

    private fun remainingLabel(remainingMs: Long): String {
        val (hours, minutes) = WakeLockPolicy.formatRemaining(remainingMs)
        return if (hours > 0) {
            getString(R.string.value_duration_hm, hours, minutes)
        } else {
            getString(R.string.value_duration_m, minutes)
        }
    }

    private fun postGuardAlert(trip: GuardTrip, timeout: KeepAwakeTimeout, percent: Int) {
        val body = when (trip) {
            GuardTrip.TIMEOUT -> getString(
                R.string.alert_keep_awake_guard_timeout_body,
                timeoutLabel(timeout),
            )

            GuardTrip.LOW_BATTERY -> getString(
                R.string.alert_keep_awake_guard_battery_body,
                percent.coerceAtLeast(0),
            )

            GuardTrip.NONE -> return
        }
        notifications.notifySafely(GUARD_ALERT_ID, buildGuardAlert(body))
    }

    private fun postBlockedAlert(percent: Int) {
        val body = getString(R.string.alert_keep_awake_blocked_body, percent.coerceAtLeast(0))
        notifications.notifySafely(GUARD_ALERT_ID, buildGuardAlert(body))
    }

    private fun buildGuardAlert(body: String): Notification =
        NotificationCompat.Builder(this, CHANNEL_ALERTS)
            .setSmallIcon(R.drawable.ic_keep_awake)
            .setContentTitle(getString(R.string.alert_keep_awake_guard_title))
            .setContentText(body)
            .setStyle(NotificationCompat.BigTextStyle().bigText(body))
            .setPriority(NotificationCompat.PRIORITY_HIGH)
            .setCategory(NotificationCompat.CATEGORY_SERVICE)
            .setAutoCancel(true)
            .setContentIntent(activityPendingIntent())
            .addAction(
                R.drawable.ic_keep_awake,
                getString(R.string.action_keep_awake_resume),
                servicePendingIntent(ACTION_TOGGLE_KEEP_AWAKE, REQUEST_KEEP_AWAKE),
            )
            .build()

    private fun postKeepAwakeFailure(reason: String?) {
        val detail = reason?.takeIf { it.isNotBlank() } ?: getString(R.string.notification_offline)
        repository.publishFeedback(Feedback.FAILED, detail)
        val alert = NotificationCompat.Builder(this, CHANNEL_ALERTS)
            .setSmallIcon(R.drawable.ic_keep_awake)
            .setContentTitle(getString(R.string.app_name))
            .setContentText(getString(R.string.feedback_failed, detail))
            .setPriority(NotificationCompat.PRIORITY_HIGH)
            .setCategory(NotificationCompat.CATEGORY_ERROR)
            .setAutoCancel(true)
            .setContentIntent(activityPendingIntent())
            .build()
        notifications.notifySafely(GUARD_ALERT_ID, alert)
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
        if (KitCatalog.isProgressTag(event.tag)) {
            return
        }
        if ((KitCatalog.doneTagToId(event.tag) != null ||
                KitCatalog.failTagToId(event.tag) != null) &&
            repository.foreground.value
        ) {
            return
        }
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
        val detail = keepAwakeDetail(state)
        val builder = NotificationCompat.Builder(this, CHANNEL_STATUS)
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
        if (state.phoneControl.enabled && state.phoneControl.leases.isNotEmpty()) {
            builder.addAction(
                R.drawable.ic_stop,
                getString(R.string.phone_action_kill_short),
                servicePendingIntent(ACTION_PHONE_KILL, REQUEST_PHONE_KILL),
            )
        } else {
            builder.addAction(
                R.drawable.ic_keep_awake,
                getString(R.string.action_keep_awake),
                servicePendingIntent(ACTION_TOGGLE_KEEP_AWAKE, REQUEST_KEEP_AWAKE),
            )
        }
        return builder
            .addAction(
                R.drawable.ic_stop,
                getString(R.string.action_stop),
                servicePendingIntent(ACTION_STOP, REQUEST_STOP),
            )
            .build()
    }

    private fun keepAwakeDetail(state: LinuxState): String = when {
        guard.trip == GuardTrip.TIMEOUT -> getString(
            R.string.notification_keep_awake_guard_timeout,
            timeoutLabel(state.keepAwakeTimeout),
        )

        guard.trip == GuardTrip.LOW_BATTERY -> getString(
            R.string.notification_keep_awake_guard_battery,
            guard.trippedAtPercent.coerceAtLeast(0),
        )

        plan.hold && plan.remainingMs >= 0L -> getString(
            if (state.keepScreenOn) {
                R.string.notification_keep_awake_screen_on_remaining
            } else {
                R.string.notification_keep_awake_on_remaining
            },
            remainingLabel(plan.remainingMs),
        )

        plan.hold && state.keepAwakeFloor != BatteryFloor.OFF -> getString(
            if (state.keepScreenOn) {
                R.string.notification_keep_awake_screen_on_floor
            } else {
                R.string.notification_keep_awake_on_floor
            },
            state.keepAwakeFloor.percent,
        )

        plan.hold -> getString(
            if (state.keepScreenOn) {
                R.string.notification_keep_awake_screen_on
            } else {
                R.string.notification_keep_awake_on
            },
        )
        else -> getString(R.string.notification_keep_awake_off)
    }

    private fun applyWakeLock(desired: Boolean) {
        if (desired) {
            val existing = wakeLock
            if (existing != null) {
                runCatching { existing.acquire(WakeLockPolicy.LEASE_MS) }
                return
            }
            val manager = getSystemService(PowerManager::class.java) ?: return
            val lock = manager.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, WAKE_LOCK_TAG)
            lock.setReferenceCounted(false)
            runCatching { lock.acquire(WakeLockPolicy.LEASE_MS) }
            wakeLock = lock
            return
        }
        val held = wakeLock ?: return
        if (!held.isHeld) {
            wakeLock = null
            return
        }
        if (runCatching { held.release() }.isSuccess) {
            wakeLock = null
        }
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

    private fun tabDoneNotificationTag(session: String): String = "tab-done:$session"

    private fun postTabDoneNotification(session: String) {
        val builder = NotificationCompat.Builder(this, CHANNEL_ALERTS)
            .setSmallIcon(R.drawable.ic_terminal)
            .setContentTitle(getString(R.string.notification_tab_done_title, session))
            .setContentText(getString(R.string.notification_tab_done_body))
            .setContentIntent(activityPendingIntentForSession(session))
            .setAutoCancel(true)
            .setPriority(NotificationCompat.PRIORITY_DEFAULT)
            .setCategory(NotificationCompat.CATEGORY_STATUS)
        notifications.notifySafely(tabDoneNotificationTag(session), TAB_DONE_ID, builder.build())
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

    private fun activityPendingIntentForSession(session: String): PendingIntent {
        val intent = Intent(this, MainActivity::class.java).apply {
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP or Intent.FLAG_ACTIVITY_SINGLE_TOP)
            putExtra(EXTRA_OPEN_SESSION, session)
        }
        return PendingIntent.getActivity(
            this,
            REQUEST_OPEN_SESSION_BASE + (session.hashCode() and 0xFFFF),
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

    private fun NotificationManagerCompat.notifySafely(
        tag: String,
        identifier: Int,
        notification: Notification,
    ) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            val granted = ContextCompat.checkSelfPermission(
                this@LinuxContainerService,
                Manifest.permission.POST_NOTIFICATIONS,
            ) == PackageManager.PERMISSION_GRANTED
            if (!granted) {
                return
            }
        }
        runCatching { notify(tag, identifier, notification) }
    }

    companion object {
        const val CHANNEL_STATUS: String = "linux_status"
        const val CHANNEL_ALERTS: String = "agent_alerts"
        const val ACTION_TOGGLE_KEEP_AWAKE: String = "dev.nonbiri.pockd.action.TOGGLE_KEEP_AWAKE"
        const val ACTION_STOP: String = "dev.nonbiri.pockd.action.STOP_SERVICE"
        const val ACTION_REFRESH: String = "dev.nonbiri.pockd.action.REFRESH"
        const val ACTION_ASK_CHOICE: String = "dev.nonbiri.pockd.action.ASK_CHOICE"
        const val ACTION_ASK_TEXT_REPLY: String = "dev.nonbiri.pockd.action.ASK_TEXT_REPLY"
        const val ACTION_PHONE_KILL: String = "dev.nonbiri.pockd.action.PHONE_KILL"
        const val EXTRA_ASK_ID: String = "dev.nonbiri.pockd.extra.ASK_ID"
        const val EXTRA_ASK_REPLY: String = "dev.nonbiri.pockd.extra.ASK_REPLY"
        const val EXTRA_NOTIFICATION_ID: String = "dev.nonbiri.pockd.extra.NOTIFICATION_ID"
        const val EXTRA_OPEN_SESSION: String = "dev.nonbiri.pockd.extra.OPEN_SESSION"
        const val KEY_TEXT_REPLY: String = "pockd_ask_reply"
        const val WAKE_LOCK_TAG: String = "Linux:AgentWakeLock"

        private const val STATUS_ID = 1
        private const val ALERT_ID_BASE = 1000
        private const val ALERT_ID_SPAN = 200
        private const val TAG_ID_BASE = 200000
        private const val TAB_DONE_ID = 300000
        private const val REQUEST_OPEN = 10
        private const val REQUEST_KEEP_AWAKE = 11
        private const val REQUEST_STOP = 12
        private const val REQUEST_PHONE_KILL = 13
        private const val REQUEST_PHONE_APPROVAL_BASE = 900000
        private const val REQUEST_CHROME_BASE = 500000
        private const val REQUEST_ASK_BASE = 700000
        private const val REQUEST_ASK_SPAN = 100000
        private const val REQUEST_OPEN_SESSION_BASE = 850000
        private const val TAB_DONE_POLL_MS = 2_000L
        private const val ASK_REPLY_ACK_TIMEOUT_MS = 1500L
        private const val GUARD_ALERT_ID = 2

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
