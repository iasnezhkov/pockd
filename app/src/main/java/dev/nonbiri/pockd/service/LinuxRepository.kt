// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0
package dev.nonbiri.pockd.service

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.net.ConnectivityManager
import android.net.LinkProperties
import androidx.core.content.edit
import java.io.File
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import dev.nonbiri.pockd.BuildConfig
import dev.nonbiri.pockd.R
import dev.nonbiri.pockd.protocol.DaemonClient
import dev.nonbiri.pockd.protocol.DaemonEndpoint
import dev.nonbiri.pockd.protocol.DaemonEvent
import dev.nonbiri.pockd.protocol.DaemonStatus
import dev.nonbiri.pockd.protocol.DaemonUpgradeRequiredException
import dev.nonbiri.pockd.protocol.HandoffCodec
import dev.nonbiri.pockd.protocol.HandoffPointer
import dev.nonbiri.pockd.protocol.HandoffCrypto
import dev.nonbiri.pockd.protocol.HandoffKind
import dev.nonbiri.pockd.protocol.HandoffLanClient
import dev.nonbiri.pockd.protocol.HandoffLaunch
import dev.nonbiri.pockd.protocol.HandoffPairingStore
import dev.nonbiri.pockd.protocol.HandoffPointerCodec
import dev.nonbiri.pockd.protocol.KeepAwakeAction
import dev.nonbiri.pockd.protocol.ProtocolFrames
import dev.nonbiri.pockd.protocol.ResizeResult
import dev.nonbiri.pockd.protocol.SessionInfo
import dev.nonbiri.pockd.protocol.TokenStore
import dev.nonbiri.pockd.protocol.UsbDeviceSummary
import dev.nonbiri.pockd.protocol.UsbGrantResult
import dev.nonbiri.pockd.protocol.UsbInventory
import dev.nonbiri.pockd.protocol.UsbRevokeResult
import dev.nonbiri.pockd.ui.formatBytes

enum class DaemonMode {
    LOOPBACK,
    UNIX,
}

enum class Feedback {
    PAIRED,
    PAIR_REJECTED,
    TOKEN_CLEARED,
    CONTAINER_STARTED,
    CONTAINER_STOPPED,
    DNS_SYNCED,
    CONTEXT_SYNCED,
    CONTEXT_SAVED,
    CLIPBOARD_EMPTY,
    COPIED,
    NOTHING_TO_COPY,
    VOICE_UNAVAILABLE,
    VOICE_NO_MATCH,
    SUDO_UPDATED,
    SUDO_RESTART_REQUIRED,
    UPDATE_UP_TO_DATE,
    UPDATE_PERMISSION_REQUIRED,
    DAEMON_UPDATED,
    ROOTFS_RESIZED,
    KIT_LAUNCHED,
    KIT_RELAUNCHED,
    KIT_ATTACHED,
    KIT_INSTALLED,
    USB_GRANTED,
    USB_REVOKED_HOLDERS,
    USB_REVOKED,
    USB_UNPLUGGED,
    USB_LOCKDOWN_REFUSED,
    HANDOFF_IMPORTED,
    HANDOFF_LAUNCHED,
    HANDOFF_PAIRED,
    HANDOFF_FORGOTTEN,
    HANDOFF_PUT_UNSUPPORTED,
    KEEP_AWAKE_OFF,
    KEEP_AWAKE_CPU,
    KEEP_AWAKE_SCREEN,
    FAILED,
}

data class LinuxState(
    val paired: Boolean = false,
    val mode: DaemonMode = DaemonMode.LOOPBACK,
    val endpoint: String = "",
    val reachable: Boolean = false,
    val daemonUpgradeRequired: Boolean = false,
    val status: DaemonStatus = DaemonStatus.UNKNOWN,
    val sessions: List<SessionInfo> = emptyList(),
    val tabs: List<String> = listOf(PtySessionController.DEFAULT_SESSION),
    val keepAwake: Boolean = false,
    val keepScreenOn: Boolean = false,
    val keepAwakeTimeout: KeepAwakeTimeout = KeepAwakeTimeout.OFF,
    val keepAwakeFloor: BatteryFloor = BatteryFloor.P15,
    val keepAwakeTrip: GuardTrip = GuardTrip.NONE,
    val keepAwakeRemainingMinutes: Int = -1,
    val keepAwakeTripPercent: Int = -1,
    val allowSudo: Boolean = true,
    val sudoRestartRequired: Boolean = false,
    val osc52Clipboard: Boolean = false,
    val busy: Boolean = false,
    val feedback: Feedback? = null,
    val feedbackDetail: String? = null,
    val fontSizeSp: Int = DEFAULT_FONT_SP,
    val softKeys: Boolean = true,
    val fullscreen: Boolean = true,
    val includeSystemContext: Boolean = true,
    val userContext: String = "",
    val update: UpdateState = UpdateState(),
    val kits: KitProbe? = null,
    val kitsRefreshing: Boolean = false,
    val kitsMessage: String? = null,
    val kitInstall: KitInstallState? = null,
    val usb: UsbState = UsbState(),
    val handoff: HandoffState = HandoffState(),
) {
    companion object {
        const val DEFAULT_FONT_SP: Int = 13
        const val MIN_FONT_SP: Int = 8
        const val MAX_FONT_SP: Int = 22
    }
}

class LinuxRepository(context: Context) {
    private val appContext = context.applicationContext
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
    private val preferences = appContext.getSharedPreferences(PREFERENCES, Context.MODE_PRIVATE)
    private val busyCounter = AtomicInteger(0)
    private val updateMutex = Mutex()
    private val keepAwakeMutex = Mutex()

    val tokenStore: TokenStore = TokenStore(File(appContext.filesDir, TokenStore.FILE_NAME))

    private val loopbackClient = DaemonClient(DaemonEndpoint.Tcp(), tokenStore::read)
    private val unixClient = DaemonClient(DaemonEndpoint.UnixSocket(), tokenStore::read)

    val controller: PtySessionController =
        PtySessionController(scope, ::client, ::onTerminalClipboardWrite, ::onSessionOutput)

    private val stateFlow = MutableStateFlow(
        LinuxState(
            fontSizeSp = preferences.getInt(KEY_FONT_SP, LinuxState.DEFAULT_FONT_SP),
            softKeys = preferences.getBoolean(KEY_SOFT_KEYS, true),
            fullscreen = preferences.getBoolean(KEY_FULLSCREEN, true),
            osc52Clipboard = preferences.getBoolean(KEY_OSC52_CLIPBOARD, false),
            keepAwakeTimeout = WakeLockPolicy.timeoutFromMinutes(
                preferences.getInt(KEY_KEEP_AWAKE_TIMEOUT_MIN, KeepAwakeTimeout.OFF.minutes),
            ),
            keepAwakeFloor = WakeLockPolicy.floorFromPercent(
                preferences.getInt(KEY_KEEP_AWAKE_FLOOR_PCT, BatteryFloor.P15.percent),
            ),
            includeSystemContext = preferences.getBoolean(KEY_INCLUDE_SYSTEM_CONTEXT, true),
            userContext = preferences.getString(KEY_USER_CONTEXT, "").orEmpty(),
            update = UpdateState(
                includePrereleases = preferences.getBoolean(KEY_INCLUDE_PRERELEASES, false),
            ),
        ),
    )
    val state: StateFlow<LinuxState> = stateFlow.asStateFlow()

    private val foregroundFlow = MutableStateFlow(false)
    val foreground: StateFlow<Boolean> = foregroundFlow.asStateFlow()

    private val rearmFlow = MutableStateFlow(0L)
    val keepAwakeRearm: StateFlow<Long> = rearmFlow.asStateFlow()

    private val tabActivityFlow = MutableStateFlow<Map<String, TabActivitySignals>>(emptyMap())
    val tabActivity: StateFlow<Map<String, TabActivitySignals>> = tabActivityFlow.asStateFlow()

    @Volatile
    private var pendingBundle: ByteArray? = null

    private val launchedKits: MutableSet<String> = ConcurrentHashMap.newKeySet()
    private val pendingAskIds: MutableSet<String> = ConcurrentHashMap.newKeySet()
    private val pendingAskSessions = ConcurrentHashMap<String, String>()
    private val kitDoneNotices = ConcurrentHashMap<String, Long>()
    private val kitInstallGeneration = AtomicLong(0L)
    private val updateCheckGeneration = AtomicLong(0L)
    private val kitsAutoProbed = AtomicBoolean(false)
    private val pendingAskSessionNames: Set<String> get() = pendingAskSessions.values.toSet()
    private val kitMutex = Mutex()
    private val usbMutex = Mutex()
    private val handoffMutex = Mutex()

    val pairingStore: HandoffPairingStore =
        HandoffPairingStore(File(appContext.filesDir, HandoffPairingStore.FILE_NAME))

    fun client(): DaemonClient =
        if (File(DaemonEndpoint.DEFAULT_UNIX_PATH).exists()) unixClient else loopbackClient

    fun mode(): DaemonMode =
        if (File(DaemonEndpoint.DEFAULT_UNIX_PATH).exists()) DaemonMode.UNIX else DaemonMode.LOOPBACK

    fun setForeground(value: Boolean) {
        foregroundFlow.value = value
    }

    fun ensureServiceRunning() {
        LinuxContainerService.ensureRunning(appContext)
    }

    fun setFontSize(sizeSp: Int) {
        val clamped = sizeSp.coerceIn(LinuxState.MIN_FONT_SP, LinuxState.MAX_FONT_SP)
        preferences.edit { putInt(KEY_FONT_SP, clamped) }
        stateFlow.update { current -> current.copy(fontSizeSp = clamped) }
    }

    fun setSoftKeys(enabled: Boolean) {
        preferences.edit { putBoolean(KEY_SOFT_KEYS, enabled) }
        stateFlow.update { current -> current.copy(softKeys = enabled) }
    }

    fun setFullscreen(enabled: Boolean) {
        preferences.edit { putBoolean(KEY_FULLSCREEN, enabled) }
        stateFlow.update { current -> current.copy(fullscreen = enabled) }
    }

    fun setOsc52Clipboard(enabled: Boolean) {
        preferences.edit { putBoolean(KEY_OSC52_CLIPBOARD, enabled) }
        stateFlow.update { current -> current.copy(osc52Clipboard = enabled) }
    }

    fun setKeepAwakeTimeout(timeout: KeepAwakeTimeout) {
        preferences.edit { putInt(KEY_KEEP_AWAKE_TIMEOUT_MIN, timeout.minutes) }
        stateFlow.update { current -> current.copy(keepAwakeTimeout = timeout) }
    }

    fun setKeepAwakeFloor(floor: BatteryFloor) {
        preferences.edit { putInt(KEY_KEEP_AWAKE_FLOOR_PCT, floor.percent) }
        stateFlow.update { current -> current.copy(keepAwakeFloor = floor) }
    }

    fun requestKeepAwakeRearm() {
        rearmFlow.update { current -> current + 1L }
    }

    fun persistKeepAwakeArm(armedAtElapsedMs: Long, bootMarkerMs: Long) {
        preferences.edit {
            putLong(KEY_KEEP_AWAKE_ARMED_AT, armedAtElapsedMs)
            putLong(KEY_KEEP_AWAKE_ARMED_BOOT, bootMarkerMs)
        }
    }

    fun restoreKeepAwakeGuard(nowElapsedMs: Long, nowWallClockMs: Long): GuardState =
        WakeLockPolicy.restore(
            storedArmedAtElapsedMs = preferences.getLong(KEY_KEEP_AWAKE_ARMED_AT, 0L),
            storedBootMarkerMs = preferences.getLong(KEY_KEEP_AWAKE_ARMED_BOOT, Long.MIN_VALUE),
            nowElapsedMs = nowElapsedMs,
            nowWallClockMs = nowWallClockMs,
        )

    fun publishKeepAwakeGuard(trip: GuardTrip, remainingMinutes: Int, trippedAtPercent: Int) {
        stateFlow.update { current ->
            val nextScreen = if (trip != GuardTrip.NONE) false else current.keepScreenOn
            if (current.keepAwakeTrip == trip &&
                current.keepAwakeRemainingMinutes == remainingMinutes &&
                current.keepAwakeTripPercent == trippedAtPercent &&
                current.keepScreenOn == nextScreen
            ) {
                current
            } else {
                current.copy(
                    keepScreenOn = nextScreen,
                    keepAwakeTrip = trip,
                    keepAwakeRemainingMinutes = remainingMinutes,
                    keepAwakeTripPercent = trippedAtPercent,
                )
            }
        }
    }

    fun cancelUpdateDownload() {
        AppUpdater.cancelDownload()
    }

    fun setIncludePrereleases(enabled: Boolean) {
        if (stateFlow.value.update.includePrereleases == enabled) {
            return
        }
        preferences.edit { putBoolean(KEY_INCLUDE_PRERELEASES, enabled) }
        updateCheckGeneration.incrementAndGet()
        stateFlow.update { current ->
            current.copy(
                update = current.update.copy(
                    includePrereleases = enabled,
                    latestRelease = null,
                    releases = emptyList(),
                    appUpdateAvailable = false,
                    daemonUpdateAvailable = false,
                    cachedApkReady = false,
                    message = null,
                    isError = false,
                ),
            )
        }
        val active = stateFlow.value.update
        if (!active.downloading && !active.updatingDaemon && active.updateAllStage == UpdateAllStage.NONE) {
            scope.launch { checkForUpdates(quiet = true) }
        }
    }

    fun clearUpdateMessage() {
        stateFlow.update { current ->
            current.copy(update = current.update.copy(message = null, isError = false))
        }
    }

    fun setUsbDialogOpen(open: Boolean) {
        stateFlow.update { current ->
            if (current.usb.dialogOpen == open) {
                current
            } else {
                current.copy(usb = current.usb.copy(dialogOpen = open))
            }
        }
    }

    fun clearFeedback() {
        stateFlow.update { current ->
            if (current.feedback == null) current else current.copy(feedback = null, feedbackDetail = null)
        }
    }

    fun publishFeedback(kind: Feedback, detail: String? = null) {
        stateFlow.update { current -> current.copy(feedback = kind, feedbackDetail = detail) }
    }

    private fun nowMs(): Long = System.nanoTime() / 1_000_000L

    private fun onSessionOutput(session: String, atMs: Long) {
        tabActivityFlow.update { current ->
            TabActivityState.update(current, session) { TabActivityState.onOutput(it, atMs) }
        }
    }

    fun noteTabFocus(session: String) {
        if (session.isEmpty()) {
            return
        }
        val at = nowMs()
        tabActivityFlow.update { current ->
            val cleared = TabActivityState.update(current, session) {
                TabActivityState.onCleared(it, at)
            }
            if (pendingAskSessionNames.contains(session)) {
                TabActivityState.reassert(cleared, session, at)
            } else {
                cleared
            }
        }
    }

    fun noteTabInput() {
        noteTabFocus(controller.session.value)
    }

    private fun applySessionActivity(sessions: List<SessionInfo>) {
        val activity = sessions
            .filter { it.activityEpochSeconds > 0L }
            .associate { it.name to it.activityEpochSeconds }
        if (activity.isEmpty()) {
            return
        }
        val wallClock = System.currentTimeMillis()
        val monotonic = nowMs()
        tabActivityFlow.update { current ->
            TabActivityState.applyActivity(current, activity, wallClock, monotonic)
        }
    }

    private fun raiseTabAttention(at: Long, askSession: String): String {
        val current = stateFlow.value
        val target = TabActivityState.attentionTarget(
            tabActivityFlow.value,
            current.tabs,
            controller.session.value,
            askSession,
        ) ?: return ""
        tabActivityFlow.update { signals ->
            TabActivityState.update(signals, target) { TabActivityState.onAttention(it, at) }
        }
        return target
    }

    private fun clearAllTabAttention() {
        val at = nowMs()
        tabActivityFlow.update { signals ->
            var next = signals
            for (name in signals.keys) {
                next = TabActivityState.update(next, name) {
                    TabActivityState.onCleared(it, at)
                }
            }
            next
        }
    }

    suspend fun refreshKits(): Result<KitProbe> = kitMutex.withLock {
        val current = stateFlow.value
        if (!current.paired || !current.reachable || !current.status.isRunning) {
            stateFlow.update { it.copy(kits = null, kitsRefreshing = false) }
            return@withLock Result.failure(IllegalStateException("container is not running"))
        }
        stateFlow.update { it.copy(kitsRefreshing = true, kitsMessage = null) }
        val reply = withContext(Dispatchers.IO) { client().probeKits() }
        val parsed = reply.mapCatching { json -> KitProbeParser.parse(json).getOrThrow() }
        parsed.fold(
            onSuccess = { probe ->
                stateFlow.update {
                    it.copy(kits = probe, kitsRefreshing = false, kitsMessage = null)
                }
            },
            onFailure = { error ->
                stateFlow.update {
                    it.copy(
                        kits = null,
                        kitsRefreshing = false,
                        kitsMessage = error.message ?: "kit probe failed",
                    )
                }
            },
        )
        parsed
    }

    fun launchKit(
        id: String,
        pendingHandoff: PendingHandoffContinuation? = null,
        forceRestart: Boolean = false,
    ): KitLaunchOutcome? {
        val kit = KitCatalog.byId(id) ?: return null
        val command = KitCatalog.installCommand(id) ?: return null
        val session = KitCatalog.sessionName(id)
        val handoffStepLabel = runCatching {
            appContext.getString(R.string.kit_step_launch_handoff)
        }.getOrDefault("Launch transferred session")
        val existingInstall = stateFlow.value.kitInstall
        val existingProbe = stateFlow.value.kits
        val existingHelperSupportsProgress = existingProbe == null || existingProbe.helperVersion >= 5
        if (!forceRestart &&
            existingInstall != null &&
            existingInstall.kitId == id &&
            existingInstall.active
        ) {
            stateFlow.update { current ->
                val base = current.kitInstall ?: existingInstall
                val updated = if (pendingHandoff != null) {
                    KitInstallReducer.attachPendingHandoff(base, pendingHandoff, handoffStepLabel)
                } else {
                    base
                }
                val keepMinimized = (!existingHelperSupportsProgress || pendingHandoff == null || kit.requiresSudo) &&
                    updated.minimized
                current.copy(
                    kitInstall = updated.copy(minimized = keepMinimized),
                )
            }
            return KitLaunchOutcome(session, KitLaunchKind.ATTACHED)
        }
        kitDoneNotices.remove(id)
        ensureServiceRunning()
        val probe = stateFlow.value.kits
        val needsNode22 = probe != null && KitRules.canBootstrapNode22(kit, probe)
        val helperSupportsProgress = probe == null || probe.helperVersion >= 5
        val known = stateFlow.value.sessions.any { it.name == session } ||
            launchedKits.contains(session)
        val signals = tabActivityFlow.value[session]
        val kind = if (forceRestart && known) {
            KitLaunchKind.RESTARTED
        } else {
            KitRules.launchKind(
                sessionKnown = known,
                lastOutputAtMs = signals?.lastOutputAtMs ?: TabActivitySignals.NEVER,
                nowMs = nowMs(),
            )
        }
        val generation = kitInstallGeneration.incrementAndGet()
        val initial = KitInstallReducer.initial(
            kit = kit,
            needsNode22 = needsNode22,
            pendingHandoff = pendingHandoff,
            handoffStepLabel = handoffStepLabel,
            minimized = pendingHandoff == null || kit.requiresSudo || !helperSupportsProgress,
            generation = generation,
            acceptingEvents = kind != KitLaunchKind.RESTARTED,
        )
        stateFlow.update { current -> current.copy(kitInstall = initial) }

        val cols = controller.currentCols()
        val rows = controller.currentRows()
        if (kind == KitLaunchKind.RESTARTED) {
            launchedKits.add(session)
            scope.launch {
                withContext(Dispatchers.IO) { client().killSession(session) }
                stateFlow.update { current ->
                    val active = current.kitInstall
                    if (active != null && active.generation == generation) {
                        current.copy(kitInstall = active.copy(acceptingEvents = true))
                    } else {
                        current
                    }
                }
                if (stateFlow.value.kitInstall?.generation != generation) {
                    return@launch
                }
                attachSession(session, cols, rows)
                controller.sendText(command)
            }
            return KitLaunchOutcome(session, kind)
        }
        attachSession(session, cols, rows)
        if (kind != KitLaunchKind.ATTACHED) {
            launchedKits.add(session)
            controller.sendText(command)
        }
        return KitLaunchOutcome(session, kind)
    }

    fun minimizeKitInstallToTerminal() {
        val currentInstall = stateFlow.value.kitInstall ?: return
        stateFlow.update { current ->
            current.copy(kitInstall = currentInstall.copy(minimized = true))
        }
        attachSession(currentInstall.sessionName, controller.currentCols(), controller.currentRows())
    }

    fun restoreKitInstallDialog() {
        stateFlow.update { current ->
            val install = current.kitInstall ?: return@update current
            current.copy(kitInstall = install.copy(minimized = false))
        }
    }

    fun dismissKitInstall() {
        stateFlow.update { current -> current.copy(kitInstall = null) }
    }

    fun cancelKitInstall() {
        val currentInstall = stateFlow.value.kitInstall ?: return
        if (controller.session.value == currentInstall.sessionName) {
            controller.sendBytes(byteArrayOf(0x03))
        } else {
            scope.launch {
                withContext(Dispatchers.IO) { client().killSession(currentInstall.sessionName) }
            }
        }
        val cancelledText = runCatching {
            appContext.getString(R.string.body_kit_install_cancelled)
        }.getOrDefault("Cancelled")
        stateFlow.update { current ->
            val install = current.kitInstall ?: return@update current
            current.copy(kitInstall = KitInstallReducer.applyFailed(install, cancelledText))
        }
    }

    fun retryKitInstall() {
        val currentInstall = stateFlow.value.kitInstall ?: return
        launchKit(
            id = currentInstall.kitId,
            pendingHandoff = currentInstall.pendingHandoff,
            forceRestart = true,
        )
    }

    fun fallbackPendingHandoffToShell(): Result<String> {
        val continuation = stateFlow.value.kitInstall?.pendingHandoff
            ?: return Result.failure(IllegalStateException("no pending handoff"))
        val session = runCatching {
            HandoffLaunch.allocateTabName(stateFlow.value.tabs.toSet())
        }.getOrElse { error -> return Result.failure(error) }
        attachSession(session, controller.currentCols(), controller.currentRows())
        controller.sendText(continuation.shellFallbackCommand)
        stateFlow.update { current -> current.copy(kitInstall = null) }
        publishFeedback(Feedback.HANDOFF_LAUNCHED, session)
        return Result.success(session)
    }

    private fun onTerminalClipboardWrite(text: String) {
        if (!stateFlow.value.osc52Clipboard || !foregroundFlow.value) {
            return
        }
        scope.launch(Dispatchers.Main.immediate) {
            if (!stateFlow.value.osc52Clipboard || !foregroundFlow.value) {
                return@launch
            }
            val wrote = runCatching {
                val clipboard = appContext.getSystemService(ClipboardManager::class.java)
                    ?: return@runCatching false
                clipboard.setPrimaryClip(ClipData.newPlainText(CLIP_LABEL, text))
                true
            }.getOrDefault(false)
            if (wrote && foregroundFlow.value) {
                publishFeedback(Feedback.COPIED)
            }
        }
    }

    suspend fun refresh(syncService: Boolean = false) {
        val active = client()
        val paired = tokenStore.isPaired()
        if (!paired) {
            stateFlow.update { current ->
                current.copy(
                    paired = false,
                    mode = mode(),
                    endpoint = active.endpoint.label,
                    reachable = false,
                    daemonUpgradeRequired = false,
                    status = DaemonStatus.UNKNOWN,
                    sessions = emptyList(),
                    keepAwake = false,
                    keepScreenOn = false,
                )
            }
            return
        }
        val status = withContext(Dispatchers.IO) { active.status() }
        val sessions = if (status.isSuccess) {
            withContext(Dispatchers.IO) { active.listSessions() }.getOrDefault(emptyList())
        } else {
            emptyList()
        }
        val parsed = status.getOrDefault(DaemonStatus.UNKNOWN)
        val upgradeRequired = status.exceptionOrNull() is DaemonUpgradeRequiredException
        stateFlow.update { current ->
            val mergedTabs = if (status.isSuccess && parsed.isRunning) {
                mergeTabs(current.tabs, sessions.map { it.name }, controller.session.value)
            } else {
                listOf(PtySessionController.DEFAULT_SESSION)
            }
            current.copy(
                paired = true,
                mode = mode(),
                endpoint = active.endpoint.label,
                reachable = status.isSuccess,
                daemonUpgradeRequired = upgradeRequired,
                status = parsed,
                sessions = sessions,
                tabs = mergedTabs,
                keepAwake = status.getOrNull()?.keepAwake ?: current.keepAwake,
                keepScreenOn = if (status.isSuccess && parsed.isRunning &&
                    (status.getOrNull()?.keepAwake ?: current.keepAwake)
                ) {
                    current.keepScreenOn
                } else {
                    false
                },
                allowSudo = status.getOrNull()?.allowSudo ?: current.allowSudo,
                sudoRestartRequired = status.getOrNull()?.let {
                    it.isRunning && it.allowSudo != it.activeAllowSudo
                } ?: false,
                usb = UsbStateRules.applyStatus(current.usb, parsed),
            )
        }
        val liveTabs = stateFlow.value.tabs
        launchedKits.retainAll(liveTabs.toSet())
        tabActivityFlow.update { current -> TabActivityState.retain(current, liveTabs) }
        if (!status.isSuccess || !parsed.isRunning) {
            kitsAutoProbed.set(false)
            return
        }
        applySessionActivity(sessions)
        if (syncService) {
            ensureServiceRunning()
        }
        syncContextIfNeeded()
        if (UsbStateRules.needsRelist(stateFlow.value.usb, parsed)) {
            refreshUsb()
        }
        if (stateFlow.value.kits == null && !stateFlow.value.kitsRefreshing &&
            kitsAutoProbed.compareAndSet(false, true)
        ) {
            refreshKits()
        }
    }

    suspend fun pair(token: String): Result<Unit> {
        val normalized = TokenStore.normalize(token)
            ?: return Result.failure(IllegalArgumentException("token must be 64 hex characters"))
        val verified = withContext(Dispatchers.IO) { client().pingWithToken(normalized) }
        if (verified.isFailure) {
            return verified
        }
        val stored = withContext(Dispatchers.IO) {
            runCatching { tokenStore.store(normalized) }
        }
        if (stored.isFailure) {
            return stored
        }
        preferences.edit { remove(KEY_SYNCED_CONTEXT_HASH) }
        refresh(syncService = true)
        return Result.success(Unit)
    }

    suspend fun pairFromBroadcast(token: String): Result<Unit> {
        val normalized = TokenStore.normalize(token)
            ?: return Result.failure(IllegalArgumentException("token must be 64 hex characters"))
        val verified = withContext(Dispatchers.IO) { client().pingWithToken(normalized) }
        if (verified.isFailure) {
            return verified
        }
        val stored = withContext(Dispatchers.IO) {
            runCatching { tokenStore.store(normalized) }
        }
        if (stored.isFailure) {
            return stored
        }
        preferences.edit { remove(KEY_SYNCED_CONTEXT_HASH) }
        stateFlow.update { current -> current.copy(paired = true, reachable = true) }
        scope.launch { refresh(syncService = true) }
        return Result.success(Unit)
    }

    fun forgetToken() {
        tokenStore.clear()
        preferences.edit { remove(KEY_SYNCED_CONTEXT_HASH) }
        controller.detach()
        LinuxContainerService.stopService(appContext)
        stateFlow.update { current ->
            current.copy(
                paired = false,
                reachable = false,
                daemonUpgradeRequired = false,
                status = DaemonStatus.UNKNOWN,
                keepAwake = false,
                keepScreenOn = false,
                sessions = emptyList(),
                kitInstall = null,
            )
        }
    }

    suspend fun startContainer(): Result<DaemonStatus> = guarded {
        val outcome = withContext(Dispatchers.IO) { client().start() }
        outcome.onSuccess {
            ensureServiceRunning()
            syncContext(force = true)
        }
    }

    suspend fun stopContainer(): Result<Unit> = guarded {
        controller.detach()
        val outcome = withContext(Dispatchers.IO) { client().stop() }
        outcome.onSuccess {
            preferences.edit { remove(KEY_SYNCED_CONTEXT_HASH) }
            launchedKits.clear()
            pendingAskIds.clear()
            pendingAskSessions.clear()
            tabActivityFlow.value = emptyMap()
            stateFlow.update { current ->
                val stoppedMessage = runCatching {
                    appContext.getString(R.string.body_kit_install_container_stopped)
                }.getOrDefault("Linux container stopped")
                val nextInstall = current.kitInstall?.let { active ->
                    if (active.active) {
                        KitInstallReducer.applyFailed(active, stoppedMessage)
                    } else {
                        active
                    }
                }
                current.copy(
                    tabs = listOf(PtySessionController.DEFAULT_SESSION),
                    kits = null,
                    kitsRefreshing = false,
                    kitsMessage = null,
                    kitInstall = nextInstall,
                    usb = current.usb.copy(grants = emptyList(), listed = false),
                )
            }
            LinuxContainerService.stopService(appContext)
        }
    }

    suspend fun syncDns(servers: List<String> = emptyList()): Result<Unit> = guarded {
        val resolved = if (servers.isNotEmpty()) servers else currentAndroidDnsServers()
        withContext(Dispatchers.IO) { client().syncDns(resolved) }
    }

    suspend fun syncDnsBackground(servers: List<String>): Result<Unit> {
        val resolved = if (servers.isNotEmpty()) servers else currentAndroidDnsServers()
        return withContext(Dispatchers.IO) { client().syncDns(resolved) }
    }

    fun currentAndroidDnsServers(): List<String> = runCatching {
        val manager = appContext.getSystemService(ConnectivityManager::class.java) ?: return emptyList()
        val network = manager.activeNetwork ?: return emptyList()
        extractDnsAddresses(manager.getLinkProperties(network))
    }.getOrDefault(emptyList())

    fun extractDnsAddresses(linkProperties: LinkProperties?): List<String> {
        if (linkProperties == null) {
            return emptyList()
        }
        return linkProperties.dnsServers
            .mapNotNull { it.hostAddress?.substringBefore('%') }
            .filter { it.isNotEmpty() }
            .distinct()
    }

    suspend fun setKeepAwake(enabled: Boolean, keepScreenOn: Boolean = false): Result<Boolean> {
        val action = if (enabled) KeepAwakeAction.ON else KeepAwakeAction.OFF
        val result = withContext(Dispatchers.IO) { client().keepAwake(action) }
        result.getOrNull()?.let { value ->
            stateFlow.update { current ->
                current.copy(
                    keepAwake = value,
                    keepScreenOn = if (value) keepScreenOn else false,
                )
            }
        }
        return result
    }

    suspend fun setKeepAwakeMode(mode: KeepAwakeMode): Result<KeepAwakeMode> =
        keepAwakeMutex.withLock { applyKeepAwakeMode(mode) }

    suspend fun cycleKeepAwakeMode(): Result<KeepAwakeMode> = keepAwakeMutex.withLock {
        val next = WakeLockPolicy.nextMode(WakeLockPolicy.mode(stateFlow.value))
        applyKeepAwakeMode(next)
    }

    private suspend fun applyKeepAwakeMode(mode: KeepAwakeMode): Result<KeepAwakeMode> {
        val wantAwake = mode != KeepAwakeMode.OFF
        val wantScreen = mode == KeepAwakeMode.SCREEN
        if (wantAwake && (!stateFlow.value.keepAwake || stateFlow.value.keepAwakeTrip != GuardTrip.NONE)) {
            requestKeepAwakeRearm()
        }
        val result = setKeepAwake(wantAwake, keepScreenOn = wantScreen)
        return result.map { value ->
            val resolved = when {
                !value -> KeepAwakeMode.OFF
                wantScreen -> KeepAwakeMode.SCREEN
                else -> KeepAwakeMode.CPU
            }
            if (value) {
                stateFlow.update { current ->
                    if (current.keepAwakeTrip == GuardTrip.NONE) {
                        current
                    } else {
                        current.copy(keepAwakeTrip = GuardTrip.NONE, keepAwakeTripPercent = -1)
                    }
                }
            }
            resolved
        }
    }

    suspend fun setAllowSudo(enabled: Boolean): Result<Boolean> {
        val action = if (enabled) KeepAwakeAction.ON else KeepAwakeAction.OFF
        val result = withContext(Dispatchers.IO) { client().setSudo(action) }
        return result.map { status ->
            stateFlow.update { current ->
                current.copy(
                    allowSudo = status.allowSudo,
                    sudoRestartRequired = status.restartRequired,
                )
            }
            status.restartRequired
        }
    }

    suspend fun resizeRootfs(targetMb: Long): Result<ResizeResult> = guarded {
        withContext(Dispatchers.IO) { client().resizeRootfs(targetMb) }
    }

    suspend fun refreshUsb(): Result<UsbInventory> = usbMutex.withLock {
        val current = stateFlow.value
        if (!current.paired || !current.reachable || !current.status.usbSupported) {
            stateFlow.update { it.copy(usb = it.usb.copy(listing = false, listed = false)) }
            return@withLock Result.failure(IllegalStateException("usb passthrough is not supported"))
        }
        stateFlow.update { it.copy(usb = it.usb.copy(listing = true, lastError = null)) }
        val reply = withContext(Dispatchers.IO) { client().usbList() }
        reply.fold(
            onSuccess = { inventory ->
                stateFlow.update { it.copy(usb = UsbStateRules.applyInventory(it.usb, inventory)) }
            },
            onFailure = { error ->
                stateFlow.update {
                    it.copy(
                        usb = it.usb.copy(
                            listing = false,
                            lastError = error.message ?: "usb list failed",
                        ),
                    )
                }
            },
        )
        reply
    }

    suspend fun grantUsb(
        device: UsbDeviceSummary,
        kindOverride: String? = null,
        nodeOverride: String? = null,
    ): Result<UsbGrantResult> = guarded {
        val policy = stateFlow.value.usb.policy
        val kind = kindOverride ?: UsbStateRules.grantKindFor(device, policy)
            ?: return@guarded Result.failure(
                IllegalStateException("raw usb access is refused in lockdown mode"),
            )
        val node = nodeOverride ?: UsbStateRules.grantNodeFor(device, kind)
        val outcome = withContext(Dispatchers.IO) {
            client().usbGrant(device.id, device.fingerprint, kind, node)
        }
        outcome.onSuccess { refreshUsb() }
        outcome.onFailure { error ->
            stateFlow.update {
                it.copy(usb = it.usb.copy(lastError = error.message ?: "usb grant failed"))
            }
        }
        outcome
    }

    suspend fun revokeUsb(id: String): Result<UsbRevokeResult> = guarded {
        val outcome = withContext(Dispatchers.IO) { client().usbRevoke(id) }
        outcome.onSuccess { refreshUsb() }
        outcome.onFailure { error ->
            stateFlow.update {
                it.copy(usb = it.usb.copy(lastError = error.message ?: "usb revoke failed"))
            }
        }
        outcome
    }

    suspend fun checkForUpdates(quiet: Boolean = false) {
        val generation = updateCheckGeneration.incrementAndGet()
        val includePre = stateFlow.value.update.includePrereleases
        stateFlow.update { current ->
            current.copy(update = current.update.copy(checking = true, message = null, isError = false))
        }
        val fetched = withContext(Dispatchers.IO) {
            runCatching { AppUpdater.fetchReleases(BuildConfig.GITHUB_REPO, includePre) }
        }
        if (generation != updateCheckGeneration.get() ||
            includePre != stateFlow.value.update.includePrereleases
        ) {
            return
        }
        fetched.fold(
            onSuccess = { releases ->
                val release = releases.firstOrNull()
                val daemonVer = stateFlow.value.status.version
                val appNewer = release != null &&
                    AppUpdater.compareVersions(release.version, BuildConfig.VERSION_NAME) > 0 &&
                    release.apkUrl != null && release.sumsUrl != null
                val daemonNewer = release != null && (
                    (stateFlow.value.daemonUpgradeRequired && release.daemonUrl != null) ||
                        (daemonVer.isNotEmpty() && AppUpdater.compareVersions(release.version, daemonVer) > 0)
                    )
                val cachedApk = appNewer && AppUpdater.hasCachedApk(appContext, release)
                stateFlow.update { current ->
                    current.copy(
                        update = current.update.copy(
                            checking = false,
                            latestRelease = release,
                            releases = releases,
                            appUpdateAvailable = appNewer,
                            daemonUpdateAvailable = daemonNewer,
                            cachedApkReady = cachedApk,
                            lastCheckedAtMs = System.currentTimeMillis(),
                            message = if (release == null) "No releases published yet" else null,
                            isError = false,
                        ),
                    )
                }
                if (!quiet && release != null && !appNewer && !daemonNewer) {
                    publishFeedback(Feedback.UPDATE_UP_TO_DATE)
                }
            },
            onFailure = { error ->
                stateFlow.update { current ->
                    current.copy(
                        update = current.update.copy(
                            checking = false,
                            message = AppUpdater.friendlyError(error, "Update check failed"),
                            isError = true,
                        ),
                    )
                }
            },
        )
    }

    fun startAppUpdate(target: PockdRelease? = null) {
        scope.launch { downloadAndInstallUpdate(target) }
    }

    suspend fun downloadAndInstallUpdate(target: PockdRelease? = null): Boolean {
        if (!updateMutex.tryLock()) {
            return false
        }
        return try {
            downloadAndInstallUpdateLocked(target)
        } finally {
            updateMutex.unlock()
        }
    }

    private suspend fun downloadAndInstallUpdateLocked(target: PockdRelease? = null): Boolean {
        return try {
            val release = target ?: stateFlow.value.update.latestRelease ?: return false
            AppUpdater.resetCancellation()
            stateFlow.update { current ->
                current.copy(
                    update = current.update.copy(
                        downloading = true,
                        activeReleaseTag = release.tag,
                        downloadBytes = 0L,
                        downloadTotalBytes = release.apkSizeBytes,
                        message = null,
                        isError = false,
                    ),
                )
            }
            val downloaded = withContext(Dispatchers.IO) {
                runCatching {
                    AppUpdater.downloadVerifiedApk(appContext, release) { bytes, total ->
                        stateFlow.update { current ->
                            current.copy(
                                update = current.update.copy(
                                    downloadBytes = bytes,
                                    downloadTotalBytes = if (total > 0L) total else release.apkSizeBytes,
                                ),
                            )
                        }
                    }
                }
            }
            downloaded.fold(
                onSuccess = { apkFile ->
                    val outcome = withContext(Dispatchers.Main) {
                        AppUpdater.installApk(appContext, apkFile)
                    }
                    val failedReason = (outcome as? AppInstallOutcome.Failed)?.reason
                    val isLatest = release.tag == stateFlow.value.update.latestRelease?.tag
                    stateFlow.update { current ->
                        current.copy(
                            update = current.update.copy(
                                downloading = false,
                                activeReleaseTag = null,
                                downloadBytes = 0L,
                                downloadTotalBytes = -1L,
                                cachedApkReady = if (isLatest) failedReason == null else current.update.cachedApkReady,
                                message = failedReason,
                                isError = failedReason != null,
                            ),
                        )
                    }
                    if (outcome is AppInstallOutcome.PermissionRequested) {
                        publishFeedback(Feedback.UPDATE_PERMISSION_REQUIRED)
                    }
                    failedReason == null
                },
                onFailure = { error ->
                    val msg = if (error is UpdateCancelledException) {
                        null
                    } else {
                        AppUpdater.friendlyError(error, "Download failed")
                    }
                    stateFlow.update { current ->
                        current.copy(
                            update = current.update.copy(
                                downloading = false,
                                activeReleaseTag = null,
                                downloadBytes = 0L,
                                downloadTotalBytes = -1L,
                                message = msg,
                                isError = msg != null,
                            ),
                        )
                    }
                    false
                },
            )
        } finally {
            stateFlow.update { current ->
                if (current.update.downloading || current.update.downloadBytes != 0L) {
                    current.copy(
                        update = current.update.copy(
                            downloading = false,
                            activeReleaseTag = null,
                            downloadBytes = 0L,
                            downloadTotalBytes = -1L,
                        ),
                    )
                } else {
                    current
                }
            }
        }
    }

    fun startDaemonUpdate(target: PockdRelease? = null) {
        scope.launch { updateDaemon(target) }
    }

    fun startUpdateAll() {
        scope.launch { updateAll() }
    }

    suspend fun updateAll() {
        if (!updateMutex.tryLock()) {
            return
        }
        try {
            val current = stateFlow.value
            val release = current.update.latestRelease ?: return
            val canSelfUpdateDaemon = current.update.daemonUpdateAvailable &&
                current.status.selfUpdateSupported &&
                !current.daemonUpgradeRequired &&
                release.daemonUrl != null &&
                release.daemonSigUrl != null &&
                release.sumsUrl != null
            if (canSelfUpdateDaemon) {
                stateFlow.update { st ->
                    st.copy(update = st.update.copy(updateAllStage = UpdateAllStage.DAEMON))
                }
                val daemonOk = updateDaemonLocked(release)
                if (!daemonOk || AppUpdater.isCancellationRequested()) {
                    return
                }
            }
            if (stateFlow.value.update.appUpdateAvailable) {
                stateFlow.update { st ->
                    st.copy(update = st.update.copy(updateAllStage = UpdateAllStage.APP))
                }
                downloadAndInstallUpdateLocked(release)
            }
        } finally {
            stateFlow.update { st ->
                if (st.update.updateAllStage != UpdateAllStage.NONE) {
                    st.copy(update = st.update.copy(updateAllStage = UpdateAllStage.NONE))
                } else {
                    st
                }
            }
            updateMutex.unlock()
        }
    }

    suspend fun updateDaemon(target: PockdRelease? = null): Boolean {
        if (!updateMutex.tryLock()) {
            return false
        }
        return try {
            updateDaemonLocked(target)
        } finally {
            updateMutex.unlock()
        }
    }

    private suspend fun updateDaemonLocked(target: PockdRelease? = null): Boolean {
        val acquiredBusy = busyCounter.incrementAndGet() == 1
        if (acquiredBusy) {
            stateFlow.update { current -> current.copy(busy = true) }
        }
        return try {
            val current = stateFlow.value
            val release = target ?: current.update.latestRelease ?: return false
            if (!current.status.selfUpdateSupported) {
                stateFlow.update { st ->
                    st.copy(
                        update = st.update.copy(
                            message = "In-app daemon update is not supported on this installation",
                            isError = true,
                        ),
                    )
                }
                return false
            }
            AppUpdater.resetCancellation()
            stateFlow.update { st ->
                st.copy(
                    update = st.update.copy(
                        updatingDaemon = true,
                        activeReleaseTag = release.tag,
                        downloadBytes = 0L,
                        downloadTotalBytes = release.daemonSizeBytes,
                        message = null,
                        isError = false,
                    ),
                )
            }
            val bundle = withContext(Dispatchers.IO) {
                runCatching {
                    AppUpdater.downloadVerifiedDaemonBundle(appContext, release) { bytes, total ->
                        stateFlow.update { st ->
                            st.copy(
                                update = st.update.copy(
                                    downloadBytes = bytes,
                                    downloadTotalBytes = if (total > 0L) total else release.daemonSizeBytes,
                                ),
                            )
                        }
                    }
                }
            }.getOrElse { error ->
                val msg = if (error is UpdateCancelledException) {
                    null
                } else {
                    AppUpdater.friendlyError(error, "Daemon download failed")
                }
                stateFlow.update { st ->
                    st.copy(
                        update = st.update.copy(
                            updatingDaemon = false,
                            activeReleaseTag = null,
                            downloadBytes = 0L,
                            downloadTotalBytes = -1L,
                            message = msg,
                            isError = msg != null,
                        ),
                    )
                }
                if (msg != null) {
                    publishFeedback(Feedback.FAILED, msg)
                }
                return false
            }
            val result = withContext(Dispatchers.IO) { client().selfUpdate(bundle.binaryFile, bundle.sigBytes) }
            runCatching { bundle.binaryFile.delete() }
            result.fold(
                onSuccess = { outcome ->
                    controller.detach()
                    launchedKits.clear()
                    pendingAskIds.clear()
                    pendingAskSessions.clear()
                    tabActivityFlow.value = emptyMap()
                    kitsAutoProbed.set(false)
                    preferences.edit { remove(KEY_SYNCED_CONTEXT_HASH) }
                    LinuxContainerService.stopService(appContext)
                    var restored = false
                    for (attempt in 0 until DAEMON_RESTART_POLL_ATTEMPTS) {
                        delay(DAEMON_RESTART_POLL_DELAY_MS)
                        val probe = withContext(Dispatchers.IO) { client().status() }.getOrNull()
                        if (probe != null && probe.version == outcome.version) {
                            restored = true
                            break
                        }
                    }
                    stateFlow.update { st ->
                        st.copy(
                            kits = null,
                            kitsRefreshing = false,
                            kitsMessage = null,
                            kitInstall = null,
                            usb = st.usb.copy(grants = emptyList(), listed = false),
                        )
                    }
                    refresh(syncService = true)
                    val refreshed = stateFlow.value
                    val verifiedUp = restored || (refreshed.reachable && refreshed.status.version == outcome.version)
                    val latestVer = refreshed.update.latestRelease?.version
                    val nowDaemonVer = refreshed.status.version
                    val stillNeedsDaemon = latestVer != null && nowDaemonVer.isNotEmpty() &&
                        AppUpdater.compareVersions(latestVer, nowDaemonVer) > 0
                    stateFlow.update { st ->
                        st.copy(
                            tabs = listOf(PtySessionController.DEFAULT_SESSION),
                            update = st.update.copy(
                                updatingDaemon = false,
                                activeReleaseTag = null,
                                downloadBytes = 0L,
                                downloadTotalBytes = -1L,
                                daemonUpdateAvailable = if (verifiedUp) stillNeedsDaemon else st.update.daemonUpdateAvailable,
                                message = if (verifiedUp) null else "Daemon restarted; waiting for reconnection",
                                isError = !verifiedUp,
                            ),
                        )
                    }
                    if (verifiedUp) {
                        publishFeedback(Feedback.DAEMON_UPDATED, outcome.version)
                    } else {
                        publishFeedback(Feedback.FAILED, "daemon did not reconnect within 6s")
                    }
                    verifiedUp
                },
                onFailure = { error ->
                    refresh(syncService = true)
                    val msg = AppUpdater.friendlyError(error, "Daemon update failed")
                    stateFlow.update { st ->
                        st.copy(
                            update = st.update.copy(
                                updatingDaemon = false,
                                activeReleaseTag = null,
                                downloadBytes = 0L,
                                downloadTotalBytes = -1L,
                                message = msg,
                                isError = true,
                            ),
                        )
                    }
                    publishFeedback(Feedback.FAILED, msg)
                    false
                },
            )
        } finally {
            stateFlow.update { current ->
                if (current.update.updatingDaemon || current.update.downloadBytes != 0L) {
                    current.copy(
                        update = current.update.copy(
                            updatingDaemon = false,
                            activeReleaseTag = null,
                            downloadBytes = 0L,
                            downloadTotalBytes = -1L,
                        ),
                    )
                } else {
                    current
                }
            }
            if (busyCounter.decrementAndGet() == 0) {
                stateFlow.update { current -> current.copy(busy = false) }
            }
        }
    }

    suspend fun replyToAsk(id: String, reply: String): Result<Unit> {
        val delivered = withContext(Dispatchers.IO) { client().bridgeReply(id, reply) }
        if (delivered.isSuccess) {
            resolveAsk(id)
        }
        return delivered
    }

    private fun acceptKitDoneNotice(kitId: String, atMs: Long): Boolean {
        val previous = kitDoneNotices.put(kitId, atMs)
        if (previous != null && atMs - previous < KIT_DONE_DEBOUNCE_MS) {
            kitDoneNotices[kitId] = previous
            return false
        }
        return true
    }

    private fun resolveAsk(id: String) {
        pendingAskIds.remove(id)
        val session = pendingAskSessions.remove(id)
        val at = nowMs()
        if (session != null) {
            tabActivityFlow.update { signals ->
                TabActivityState.update(signals, session) { TabActivityState.onCleared(it, at) }
            }
        }
        if (pendingAskIds.isEmpty()) {
            clearAllTabAttention()
        }
    }

    suspend fun saveAgentContext(includeSystem: Boolean, userPrompt: String): Result<Boolean> {
        preferences.edit {
            putBoolean(KEY_INCLUDE_SYSTEM_CONTEXT, includeSystem)
            putString(KEY_USER_CONTEXT, userPrompt)
        }
        stateFlow.update { current ->
            current.copy(includeSystemContext = includeSystem, userContext = userPrompt)
        }
        val current = stateFlow.value
        if (!current.paired || !current.reachable || !current.status.isRunning) {
            return Result.success(false)
        }
        return syncContext(force = true).map { true }
    }

    private suspend fun syncContextIfNeeded() {
        syncContext(force = false)
    }

    private suspend fun syncContext(force: Boolean): Result<Unit> {
        val current = stateFlow.value
        val composed = AgentContext.compose(
            current.includeSystemContext,
            current.userContext,
            setOf(AgentCapability.HANDOFF),
        )
        val digest = AgentContext.syncFingerprint(composed, current.status.version)
        if (!force && preferences.getString(KEY_SYNCED_CONTEXT_HASH, "") == digest) {
            return Result.success(Unit)
        }
        val outcome = withContext(Dispatchers.IO) { client().syncContext(composed) }
        outcome.onSuccess {
            preferences.edit { putString(KEY_SYNCED_CONTEXT_HASH, digest) }
        }
        return outcome
    }

    fun attachSession(session: String, cols: Int, rows: Int) {
        stateFlow.update { current ->
            val updated = if (current.tabs.contains(session)) {
                current.tabs
            } else {
                current.tabs + session
            }
            current.copy(tabs = updated)
        }
        noteTabFocus(session)
        controller.attach(session, cols, rows)
    }

    fun createQuickTab(): String {
        val existing = stateFlow.value.tabs.toSet()
        val candidate = if (!existing.contains(PtySessionController.DEFAULT_SESSION)) {
            PtySessionController.DEFAULT_SESSION
        } else {
            var index = 2
            while (existing.contains("tab$index")) {
                index += 1
            }
            "tab$index"
        }
        attachSession(candidate, controller.currentCols(), controller.currentRows())
        return candidate
    }

    suspend fun closeTab(name: String): Result<Unit> {
        val currentTabs = stateFlow.value.tabs
        val index = currentTabs.indexOf(name)
        val remaining = currentTabs.filterNot { it == name }
        val wasActive = controller.session.value == name
        val nextSession = when {
            remaining.isEmpty() -> PtySessionController.DEFAULT_SESSION
            index > 0 -> remaining[(index - 1).coerceAtMost(remaining.lastIndex)]
            else -> remaining.first()
        }
        if (wasActive) {
            if (remaining.isNotEmpty()) {
                controller.attach(nextSession, controller.currentCols(), controller.currentRows())
            } else {
                controller.detach()
            }
        }
        val outcome = withContext(Dispatchers.IO) { client().killSession(name) }
        if (outcome.isFailure) {
            if (wasActive && stateFlow.value.status.isRunning) {
                controller.attach(name, controller.currentCols(), controller.currentRows())
            }
            return outcome
        }
        val updatedTabs = if (remaining.isEmpty()) listOf(nextSession) else remaining
        stateFlow.update { current ->
            current.copy(
                tabs = updatedTabs,
                sessions = current.sessions.filterNot { it.name == name },
            )
        }
        if (wasActive && remaining.isEmpty() && stateFlow.value.status.isRunning) {
            controller.attach(nextSession, controller.currentCols(), controller.currentRows())
        }
        return outcome
    }

    fun onSessionExited(name: String) {
        val currentTabs = stateFlow.value.tabs
        if (currentTabs.size <= 1 || !currentTabs.contains(name)) {
            return
        }
        val index = currentTabs.indexOf(name)
        val remaining = currentTabs.filterNot { it == name }
        val nextSession = remaining[(index - 1).coerceAtLeast(0).coerceAtMost(remaining.lastIndex)]
        stateFlow.update { current ->
            current.copy(
                tabs = remaining,
                sessions = current.sessions.filterNot { it.name == name },
            )
        }
        controller.attach(nextSession, controller.currentCols(), controller.currentRows())
    }

    private fun mergeTabs(existing: List<String>, reported: List<String>, active: String?): List<String> {
        val out = LinkedHashSet<String>()
        out.addAll(existing)
        out.addAll(reported)
        if (!active.isNullOrEmpty()) {
            out.add(active)
        }
        if (out.isEmpty()) {
            out.add(PtySessionController.DEFAULT_SESSION)
        }
        return out.toList()
    }

    fun applyEvent(event: DaemonEvent) {
        when (event) {
            is DaemonEvent.KeepAwake ->
                stateFlow.update { current ->
                    current.copy(
                        keepAwake = event.keepAwake,
                        keepScreenOn = if (event.keepAwake) current.keepScreenOn else false,
                    )
                }

            is DaemonEvent.State ->
                stateFlow.update { current ->
                    val nextStatus = current.status.copy(state = event.state)
                    val nextInstall = if (!nextStatus.isRunning && current.kitInstall?.active == true) {
                        val stoppedMessage = runCatching {
                            appContext.getString(R.string.body_kit_install_container_stopped)
                        }.getOrDefault("Linux container stopped")
                        KitInstallReducer.applyFailed(current.kitInstall, stoppedMessage)
                    } else {
                        current.kitInstall
                    }
                    current.copy(
                        reachable = true,
                        status = nextStatus,
                        keepScreenOn = if (nextStatus.isRunning) current.keepScreenOn else false,
                        kitInstall = nextInstall,
                    )
                }

            is DaemonEvent.Ask -> {
                pendingAskIds.add(event.id)
                val flagged = raiseTabAttention(nowMs(), event.session)
                if (flagged.isNotEmpty()) {
                    pendingAskSessions[event.id] = flagged
                }
            }

            is DaemonEvent.AskClosed -> {
                resolveAsk(event.id)
            }

            is DaemonEvent.Usb -> {
                val previous = stateFlow.value.usb
                val wasGranted = previous.grants.any { it.id == event.id }
                val label = UsbStateRules.deviceLabel(previous, event.id)
                stateFlow.update { current ->
                    current.copy(usb = UsbStateRules.applyEvent(current.usb, event))
                }
                if (event.action == ProtocolFrames.USB_ACTION_UNPLUGGED && wasGranted) {
                    publishFeedback(Feedback.USB_UNPLUGGED, label)
                }
                if (previous.dialogOpen || previous.listed) {
                    scope.launch { refreshUsb() }
                }
            }

            is DaemonEvent.Notify -> {
                val progressEvent = KitProgressParser.parse(event.tag, event.body)
                if (progressEvent != null) {
                    stateFlow.update { current ->
                        val activeInstall = current.kitInstall
                        if (activeInstall != null &&
                            activeInstall.kitId == progressEvent.kitId &&
                            activeInstall.acceptingEvents
                        ) {
                            current.copy(
                                kitInstall = KitInstallReducer.applyProgress(
                                    activeInstall,
                                    progressEvent,
                                ),
                            )
                        } else {
                            current
                        }
                    }
                    return
                }
                val failKitId = KitCatalog.failTagToId(event.tag)
                if (failKitId != null) {
                    stateFlow.update { current ->
                        val activeInstall = current.kitInstall
                        if (activeInstall != null &&
                            activeInstall.kitId == failKitId &&
                            activeInstall.acceptingEvents
                        ) {
                            current.copy(
                                kitInstall = KitInstallReducer.applyFailed(
                                    activeInstall,
                                    event.body,
                                ),
                            )
                        } else {
                            current
                        }
                    }
                    return
                }
                val kitId = KitCatalog.doneTagToId(event.tag)
                if (kitId != null && acceptKitDoneNotice(kitId, nowMs())) {
                    val label = KitCatalog.byId(kitId)?.titleRes
                        ?.let { runCatching { appContext.getString(it) }.getOrNull() }
                        ?: kitId
                    val matchedInstall = stateFlow.value.kitInstall
                        ?.takeIf { it.kitId == kitId && it.acceptingEvents }
                    val installGeneration = matchedInstall?.generation
                    val pendingContinuation = matchedInstall?.pendingHandoff
                    stateFlow.update { current ->
                        val activeInstall = current.kitInstall
                        if (activeInstall != null &&
                            activeInstall.kitId == kitId &&
                            activeInstall.acceptingEvents
                        ) {
                            current.copy(kitInstall = KitInstallReducer.applyDone(activeInstall))
                        } else {
                            current
                        }
                    }
                    scope.launch {
                        val synced = syncContext(force = true)
                        val refreshed = refreshKits().getOrNull()
                        val installedVersion = refreshed?.entry(kitId)?.version
                        if (pendingContinuation != null) {
                            val liveInstall = stateFlow.value.kitInstall
                            if (liveInstall == null ||
                                liveInstall.kitId != kitId ||
                                liveInstall.generation != installGeneration ||
                                liveInstall.phase != KitInstallPhase.APPLYING_HANDOFF
                            ) {
                                return@launch
                            }
                            val session = runCatching {
                                HandoffLaunch.allocateTabName(stateFlow.value.tabs.toSet())
                            }.getOrNull()
                            if (session != null) {
                                attachSession(
                                    session,
                                    controller.currentCols(),
                                    controller.currentRows(),
                                )
                                controller.sendText(pendingContinuation.launchCommand)
                                stateFlow.update { current ->
                                    if (current.kitInstall?.generation == installGeneration) {
                                        current.copy(kitInstall = null)
                                    } else {
                                        current
                                    }
                                }
                                publishFeedback(Feedback.HANDOFF_LAUNCHED, session)
                            } else {
                                stateFlow.update { current ->
                                    val activeInstall = current.kitInstall ?: return@update current
                                    if (activeInstall.generation == installGeneration) {
                                        current.copy(
                                            kitInstall = KitInstallReducer.applyFailed(
                                                activeInstall,
                                                "no free handoff tab slot",
                                            ),
                                        )
                                    } else {
                                        current
                                    }
                                }
                            }
                        } else {
                            stateFlow.update { current ->
                                val activeInstall = current.kitInstall
                                if (activeInstall != null &&
                                    activeInstall.kitId == kitId &&
                                    activeInstall.generation == installGeneration
                                ) {
                                    current.copy(
                                        kitInstall = KitInstallReducer.applyDone(
                                            activeInstall,
                                            installedVersion,
                                        ),
                                    )
                                } else {
                                    current
                                }
                            }
                            if (synced.isSuccess) {
                                if (stateFlow.value.kitInstall == null ||
                                    stateFlow.value.kitInstall?.minimized == true
                                ) {
                                    publishFeedback(Feedback.KIT_INSTALLED, label)
                                }
                            } else {
                                publishFeedback(
                                    Feedback.FAILED,
                                    synced.exceptionOrNull()?.message ?: label,
                                )
                            }
                        }
                    }
                }
            }

            else -> Unit
        }
    }


    fun openHandoffScan() {
        stateFlow.update { current ->
            current.copy(
                handoff = current.handoff.copy(
                    scanOpen = true,
                    pasteOpen = false,
                    message = null,
                    notice = null,
                    senders = pairingStore.senders(),
                ),
            )
        }
    }

    fun openHandoffPaste() {
        stateFlow.update { current ->
            current.copy(
                handoff = current.handoff.copy(
                    scanOpen = false,
                    pasteOpen = true,
                    message = null,
                    notice = null,
                ),
            )
        }
    }

    fun noteHandoffCameraDenied() {
        stateFlow.update { current ->
            current.copy(handoff = current.handoff.copy(cameraDenied = true))
        }
    }

    fun closeHandoffScan() {
        stateFlow.update { current ->
            current.copy(handoff = current.handoff.copy(scanOpen = false, pasteOpen = false))
        }
    }

    fun dismissHandoffPreview() {
        stateFlow.update { current ->
            current.copy(handoff = current.handoff.copy(preview = null, stage = HandoffStage.IDLE))
        }
    }

    fun dismissHandoffQr() {
        stateFlow.update { current -> current.copy(handoff = current.handoff.copy(qr = null)) }
    }

    fun dismissHandoffPairing() {
        stateFlow.update { current -> current.copy(handoff = current.handoff.copy(pairing = null)) }
    }

    fun refreshHandoffSenders() {
        stateFlow.update { current ->
            current.copy(handoff = current.handoff.copy(senders = pairingStore.senders()))
        }
    }

    fun markHandoffReviewed() {
        stateFlow.update { current ->
            val preview = current.handoff.preview ?: return@update current
            current.copy(handoff = current.handoff.copy(preview = preview.copy(reviewed = true)))
        }
    }

    fun selectHandoffTarget(target: String) {
        stateFlow.update { current ->
            val preview = current.handoff.preview ?: return@update current
            current.copy(
                handoff = current.handoff.copy(preview = preview.copy(selectedTarget = target)),
            )
        }
    }

    fun selectHandoffAgent(agent: String) {
        stateFlow.update { current ->
            val preview = current.handoff.preview ?: return@update current
            current.copy(handoff = current.handoff.copy(preview = preview.copy(agent = agent)))
        }
    }

    fun forgetHandoffSender(kidHex: String) {
        pairingStore.forget(kidHex)
        refreshHandoffSenders()
        publishFeedback(Feedback.HANDOFF_FORGOTTEN)
    }

    fun trustHandoffSender() {
        val offer = stateFlow.value.handoff.pairing ?: return
        runCatching { pairingStore.adopt(offer.label, offer.key) }.fold(
            onSuccess = {
                stateFlow.update { current ->
                    current.copy(
                        handoff = current.handoff.copy(
                            pairing = null,
                            senders = pairingStore.senders(),
                        ),
                    )
                }
                publishFeedback(Feedback.HANDOFF_PAIRED, offer.label)
            },
            onFailure = { error -> publishFeedback(Feedback.FAILED, error.message) },
        )
    }

    fun importHandoffPayload(raw: String) {
        if (stateFlow.value.handoff.busy) {
            return
        }
        val outcome = runCatching { HandoffReader.classify(raw, pairingStore.keys()) }
        outcome.fold(
            onSuccess = { scan ->
                when (scan) {
                    is HandoffScan.Pairing -> {
                        val kidHex = HandoffCrypto.toHex(HandoffCrypto.deriveKid(scan.key))
                        stateFlow.update { current ->
                            current.copy(
                                handoff = current.handoff.copy(
                                    scanOpen = false,
                                    pasteOpen = false,
                                    message = null,
                                    notice = null,
                                    pairing = HandoffPairingOffer(
                                        label = scan.label,
                                        kidHex = kidHex,
                                        key = scan.key,
                                        replacedLabel = pairingStore.labelFor(kidHex),
                                        conflictingKid = pairingStore
                                            .kidForLabel(scan.label)
                                            ?.takeIf { it != kidHex },
                                    ),
                                ),
                            )
                        }
                    }

                    is HandoffScan.Brief -> {
                        stateFlow.update { current ->
                            current.copy(
                                handoff = current.handoff.copy(
                                    scanOpen = false,
                                    pasteOpen = false,
                                    message = null,
                                    notice = null,
                                    preview = HandoffReader.briefPreview(
                                        scan,
                                        pairingStore.labelFor(scan.kidHex),
                                        System.currentTimeMillis() / 1000L,
                                    ),
                                ),
                            )
                        }
                        if (stateFlow.value.status.isRunning && !stateFlow.value.kitsRefreshing) {
                            scope.launch { refreshKits() }
                        }
                    }

                    is HandoffScan.Pointer -> {
                        val senderLabel = pairingStore.labelFor(scan.pointer.kidHex)
                        val autoFetch = scan.pointer.verified && senderLabel != null
                        stateFlow.update { current ->
                            current.copy(
                                handoff = current.handoff.copy(
                                    scanOpen = false,
                                    pasteOpen = false,
                                    stage = if (autoFetch) HandoffStage.FETCHING else HandoffStage.IDLE,
                                    message = null,
                                    notice = null,
                                    preview = HandoffReader.pointerPreview(
                                        scan.pointer,
                                        senderLabel,
                                    ),
                                ),
                            )
                        }
                        if (stateFlow.value.status.isRunning && !stateFlow.value.kitsRefreshing) {
                            scope.launch { refreshKits() }
                        }
                        if (autoFetch) {
                            scope.launch { fetchHandoffBundle(expectedPointer = scan.pointer) }
                        }
                    }
                }
            },
            onFailure = { error ->
                val unsupported = error is HandoffDirectionException
                val keepPaste = stateFlow.value.handoff.pasteOpen && !unsupported
                stateFlow.update { current ->
                    current.copy(
                        handoff = current.handoff.copy(
                            scanOpen = false,
                            pasteOpen = keepPaste,
                            notice = if (unsupported) HandoffNotice.PUT_UNSUPPORTED else null,
                            message = if (unsupported) {
                                null
                            } else {
                                error.message ?: "the handoff payload was refused"
                            },
                        ),
                    )
                }
                if (unsupported) {
                    publishFeedback(Feedback.HANDOFF_PUT_UNSUPPORTED)
                } else if (!keepPaste) {
                    publishFeedback(Feedback.FAILED, error.message)
                }
            },
        )
    }

    suspend fun fetchHandoffBundle(expectedPointer: HandoffPointer? = null): Result<Unit> = handoffMutex.withLock {
        val preview = stateFlow.value.handoff.preview
            ?: return@withLock Result.failure(IllegalStateException("no handoff is pending"))
        val pointer = preview.pointer
            ?: return@withLock Result.failure(IllegalStateException("no handoff pointer is pending"))
        if (expectedPointer != null && pointer != expectedPointer) {
            return@withLock Result.success(Unit)
        }
        if (preview.fetched) {
            stateFlow.update { current ->
                current.copy(handoff = current.handoff.copy(stage = HandoffStage.IDLE))
            }
            return@withLock Result.success(Unit)
        }
        if (pointer.expired(System.currentTimeMillis() / 1000L,
                HandoffPointerCodec.CLOCK_SKEW_SECONDS)
        ) {
            val expiredMsg = "this handoff pointer expired"
            stateFlow.update { current ->
                if (current.handoff.preview?.pointer == pointer) {
                    current.copy(
                        handoff = current.handoff.copy(
                            stage = HandoffStage.IDLE,
                            message = expiredMsg,
                        ),
                    )
                } else {
                    current
                }
            }
            return@withLock Result.failure(IllegalStateException(expiredMsg))
        }
        stateFlow.update { current ->
            current.copy(
                handoff = current.handoff.copy(
                    stage = HandoffStage.FETCHING,
                    message = null,
                ),
            )
        }
        val outcome = withContext(Dispatchers.IO) {
            runCatching {
                val blob = HandoffLanClient.fetch(pointer)
                HandoffPointerCodec.openServedBundle(blob, pointer)
            }
        }
        outcome.fold(
            onSuccess = { tar ->
                var applied = false
                stateFlow.update { current ->
                    if (current.handoff.preview?.pointer == pointer) {
                        applied = true
                        current.copy(
                            handoff = current.handoff.copy(
                                stage = HandoffStage.IDLE,
                                message = null,
                                preview = HandoffReader.bundlePreview(
                                    pointer,
                                    tar,
                                    pairingStore.labelFor(pointer.kidHex),
                                ),
                            ),
                        )
                    } else {
                        current
                    }
                }
                if (applied) {
                    pendingBundle = tar
                    if (stateFlow.value.status.isRunning && !stateFlow.value.kitsRefreshing) {
                        scope.launch { refreshKits() }
                    }
                }
                Result.success(Unit)
            },
            onFailure = { error ->
                stateFlow.update { current ->
                    if (current.handoff.preview?.pointer == pointer) {
                        current.copy(
                            handoff = current.handoff.copy(
                                stage = HandoffStage.IDLE,
                                message = error.message,
                            ),
                        )
                    } else {
                        current
                    }
                }
                Result.failure(error)
            },
        )
    }

    suspend fun applyHandoff(): Result<String> = handoffMutex.withLock {
        val preview = stateFlow.value.handoff.preview
            ?: return@withLock Result.failure(IllegalStateException("no handoff is pending"))
        if (!preview.reviewed) {
            return@withLock Result.failure(IllegalStateException("review the handoff first"))
        }
        if (!stateFlow.value.status.isRunning) {
            stateFlow.update { current ->
                current.copy(handoff = current.handoff.copy(stage = HandoffStage.WRITING))
            }
            val started = startContainer()
            if (started.isFailure) {
                stateFlow.update { current ->
                    current.copy(
                        handoff = current.handoff.copy(
                            stage = HandoffStage.IDLE,
                            message = started.exceptionOrNull()?.message,
                        ),
                    )
                }
                return@withLock Result.failure(
                    started.exceptionOrNull() ?: IllegalStateException("container did not start"),
                )
            }
            refreshKits()
        } else if (stateFlow.value.kits == null) {
            refreshKits()
        }
        val currentSnapshot = stateFlow.value
        val envStatus = HandoffReadiness.evaluate(
            status = currentSnapshot.status,
            probe = currentSnapshot.kits,
            kitsRefreshing = false,
            kitsMessage = currentSnapshot.kitsMessage,
            agent = preview.agent,
        )
        val envBlockMessage = when (envStatus) {
            HandoffEnvStatus.ContainerStopped -> "Linux container is not running"
            HandoffEnvStatus.Checking -> runCatching {
                appContext.getString(R.string.handoff_env_probe_failed)
            }.getOrDefault("Could not check Linux environment")

            is HandoffEnvStatus.ProbeFailed -> envStatus.message
            HandoffEnvStatus.MissingHandoffHelper -> runCatching {
                appContext.getString(R.string.error_handoff_helper_missing)
            }.getOrDefault("pockd-handoff is missing in Linux; update the pockd daemon first")

            is HandoffEnvStatus.MissingAgentKit -> {
                val blocked = envStatus.eligibility as? KitEligibility.Blocked
                if (blocked != null) {
                    formatKitBlockedMessage(envStatus.kit, currentSnapshot.kits, blocked)
                } else {
                    null
                }
            }

            is HandoffEnvStatus.Ready -> null
        }
        if (envBlockMessage != null) {
            stateFlow.update { current ->
                current.copy(
                    handoff = current.handoff.copy(stage = HandoffStage.IDLE, message = envBlockMessage),
                )
            }
            return@withLock Result.failure(IllegalStateException(envBlockMessage))
        }
        val identifier = HandoffLaunch.newId()
        val body = runCatching {
            when (preview.kind) {
                HandoffKind.BRIEF ->
                    HandoffReader.confirmedBriefJson(preview).toByteArray(Charsets.UTF_8)

                HandoffKind.BUNDLE -> HandoffCodec.deflateRaw(
                    pendingBundle ?: throw IllegalStateException("the bundle was not fetched"),
                )
            }
        }.getOrElse { error ->
            stateFlow.update { current ->
                current.copy(handoff = current.handoff.copy(stage = HandoffStage.IDLE))
            }
            return@withLock Result.failure(error)
        }
        stateFlow.update { current ->
            current.copy(handoff = current.handoff.copy(stage = HandoffStage.WRITING))
        }
        val written = withContext(Dispatchers.IO) {
            client().handoffWrite(identifier, preview.kind, body)
        }
        if (written.isFailure) {
            stateFlow.update { current ->
                current.copy(
                    handoff = current.handoff.copy(
                        stage = HandoffStage.IDLE,
                        message = written.exceptionOrNull()?.message,
                    ),
                )
            }
            return@withLock Result.failure(
                written.exceptionOrNull() ?: IllegalStateException("the handoff write failed"),
            )
        }
        if (envStatus is HandoffEnvStatus.MissingAgentKit) {
            val continuation = PendingHandoffContinuation(
                id = identifier,
                kind = preview.kind,
                target = preview.selectedTarget,
                agent = preview.agent,
                launchCommand = HandoffReader.launchCommand(preview, identifier),
                shellFallbackCommand = HandoffReader.shellFallbackCommand(preview, identifier),
                title = preview.brief?.title?.takeIf { it.isNotEmpty() }
                    ?: preview.bundle?.manifestRepo?.takeIf { it.isNotEmpty() }
                    ?: preview.brief?.repo?.takeIf { it.isNotEmpty() }
                    ?: preview.agent,
            )
            pendingBundle = null
            stateFlow.update { current ->
                current.copy(
                    handoff = current.handoff.copy(
                        stage = HandoffStage.IDLE,
                        preview = null,
                        message = null,
                        notice = null,
                    ),
                )
            }
            launchKit(envStatus.kit.id, pendingHandoff = continuation)
            return@withLock Result.success("")
        }
        stateFlow.update { current ->
            current.copy(handoff = current.handoff.copy(stage = HandoffStage.LAUNCHING))
        }
        val session = runCatching {
            HandoffLaunch.allocateTabName(stateFlow.value.tabs.toSet())
        }.getOrElse { error ->
            stateFlow.update { current ->
                current.copy(handoff = current.handoff.copy(stage = HandoffStage.IDLE))
            }
            return@withLock Result.failure(error)
        }
        attachSession(session, controller.currentCols(), controller.currentRows())
        controller.sendText(HandoffReader.launchCommand(preview, identifier))
        pendingBundle = null
        stateFlow.update { current ->
            current.copy(
                handoff = current.handoff.copy(
                    stage = HandoffStage.IDLE,
                    preview = null,
                    message = null,
                    notice = null,
                ),
            )
        }
        Result.success(session)
    }

    fun onShowQr(event: DaemonEvent.ShowQr) {
        stateFlow.update { current ->
            current.copy(
                handoff = current.handoff.copy(
                    qr = HandoffQrRequest(
                        mode = event.mode,
                        payload = event.payload,
                        title = event.title,
                        expiresSeconds = event.expiresSeconds,
                        receivedAtSeconds = System.currentTimeMillis() / 1000L,
                    ),
                ),
            )
        }
    }

    private fun formatKitBlockedMessage(
        kit: Kit,
        probe: KitProbe?,
        blocked: KitEligibility.Blocked,
    ): String = runCatching {
        when {
            blocked.reasonRes == R.string.kit_block_space -> appContext.getString(
                R.string.kit_block_space,
                formatBytes(KitRules.requiredBytes(kit, probe)),
            )

            blocked.arg != null -> appContext.getString(blocked.reasonRes, blocked.arg)
            else -> appContext.getString(blocked.reasonRes)
        }
    }.getOrDefault("the chosen agent kit cannot be installed right now")

    fun markReachable(reachable: Boolean, upgradeRequired: Boolean = false) {
        stateFlow.update { current ->
            val nextUpgrade = if (reachable) false else upgradeRequired
            val nextInstall = if (!reachable && current.kitInstall?.active == true) {
                val disconnected = runCatching {
                    appContext.getString(R.string.body_kit_install_disconnected)
                }.getOrDefault("Connection to pockd daemon lost")
                KitInstallReducer.applyFailed(current.kitInstall, disconnected)
            } else {
                current.kitInstall
            }
            if (current.reachable == reachable &&
                current.daemonUpgradeRequired == nextUpgrade &&
                current.kitInstall == nextInstall
            ) {
                current
            } else {
                current.copy(
                    reachable = reachable,
                    daemonUpgradeRequired = nextUpgrade,
                    kitInstall = nextInstall,
                )
            }
        }
    }

    private suspend fun <T> guarded(block: suspend () -> Result<T>): Result<T> {
        if (busyCounter.incrementAndGet() == 1) {
            stateFlow.update { current -> current.copy(busy = true) }
        }
        return try {
            val outcome = block()
            refresh()
            outcome
        } finally {
            if (busyCounter.decrementAndGet() == 0) {
                stateFlow.update { current -> current.copy(busy = false) }
            }
        }
    }

    companion object {
        const val PREFERENCES: String = "pockd"
        const val KEY_FONT_SP: String = "font_sp"
        const val KEY_SOFT_KEYS: String = "soft_keys"
        const val KEY_FULLSCREEN: String = "fullscreen"
        const val KEY_OSC52_CLIPBOARD: String = "osc52_clipboard"
        const val KEY_KEEP_AWAKE_TIMEOUT_MIN: String = "keep_awake_timeout_min"
        const val KEY_KEEP_AWAKE_FLOOR_PCT: String = "keep_awake_floor_pct"
        const val KIT_DONE_DEBOUNCE_MS: Long = 30_000L
        const val KEY_KEEP_AWAKE_ARMED_AT: String = "keep_awake_armed_at"
        const val KEY_KEEP_AWAKE_ARMED_BOOT: String = "keep_awake_armed_boot"
        const val KEY_INCLUDE_PRERELEASES: String = "include_prereleases"
        const val KEY_INCLUDE_SYSTEM_CONTEXT: String = "include_system_context"
        const val KEY_USER_CONTEXT: String = "user_context"
        const val KEY_SYNCED_CONTEXT_HASH: String = "synced_context_hash"
        private const val CLIP_LABEL: String = "terminal"
        private const val DAEMON_RESTART_POLL_ATTEMPTS: Int = 24
        private const val DAEMON_RESTART_POLL_DELAY_MS: Long = 250L
    }
}
