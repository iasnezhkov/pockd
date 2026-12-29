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
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import dev.nonbiri.pockd.BuildConfig
import dev.nonbiri.pockd.R
import dev.nonbiri.pockd.protocol.ContainerStats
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
import dev.nonbiri.pockd.protocol.ListeningPort
import dev.nonbiri.pockd.protocol.PhoneAuditTail
import dev.nonbiri.pockd.protocol.PhoneControlStatus
import dev.nonbiri.pockd.protocol.PhoneRpcRequestEvent
import dev.nonbiri.pockd.protocol.PhoneStageKind
import dev.nonbiri.pockd.protocol.PhoneStageWriteResult
import dev.nonbiri.pockd.protocol.ProtocolFrames
import dev.nonbiri.pockd.service.phone.PhoneControlDispatcher
import dev.nonbiri.pockd.service.phone.PockdAccessibilityService
import dev.nonbiri.pockd.service.phone.PockdNotificationListener
import org.json.JSONObject
import dev.nonbiri.pockd.protocol.ResizeResult
import dev.nonbiri.pockd.protocol.SessionInfo
import dev.nonbiri.pockd.protocol.TokenStore
import dev.nonbiri.pockd.protocol.UsbDeviceSummary
import dev.nonbiri.pockd.protocol.UsbGrantResult
import dev.nonbiri.pockd.protocol.UsbInventory
import dev.nonbiri.pockd.protocol.UsbRevokeResult
import dev.nonbiri.pockd.protocol.WorkspaceRestoreResult
import dev.nonbiri.pockd.protocol.WorkspaceTab
import dev.nonbiri.pockd.terminal.TerminalCursorStyle
import dev.nonbiri.pockd.terminal.TerminalFont
import dev.nonbiri.pockd.terminal.TerminalTheme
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
    CONTAINER_RESTARTED,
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
    WORKSPACE_RESTORED,
    WORKSPACE_CLEARED,
    AGENT_RESUMED,
    TAB_RENAMED,
    PHONE_CONTROL_KILLED,
    PHONE_LEASE_GRANTED,
    PHONE_LEASE_REVOKED,
    FAILED,
}

data class StartContainerOutcome(
    val status: DaemonStatus,
    val restoredTabs: Int,
)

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
    val restoreWorkspace: Boolean = true,
    val restoreScrollback: Boolean = true,
    val autoResumeAgents: Boolean = false,
    val restoreOnBoot: Boolean = false,
    val restoringWorkspace: Boolean = false,
    val restoredActiveTab: String? = null,
    val restoredBanners: Map<String, RestoredTabBanner> = emptyMap(),
    val busy: Boolean = false,
    val feedback: Feedback? = null,
    val feedbackDetail: String? = null,
    val fontSizeSp: Int = DEFAULT_FONT_SP,
    val terminalTheme: TerminalTheme = TerminalTheme.OLED,
    val terminalCursorStyle: TerminalCursorStyle = TerminalCursorStyle.BLOCK,
    val terminalFont: TerminalFont = TerminalFont.NERD,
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
    val containerStats: ContainerStats? = null,
    val listeningPorts: List<ListeningPort> = emptyList(),
    val batteryPower: BatteryPowerSummary? = null,
    val tabColors: Map<String, TabColor> = emptyMap(),
    val notifyTabDone: Boolean = true,
    val pendingOpenSession: String? = null,
    val phoneControl: PhoneControlStatus = PhoneControlStatus(),
    val phoneAuditTail: PhoneAuditTail = PhoneAuditTail(),
    val pendingPhoneApprovals: List<PhoneRpcRequestEvent> = emptyList(),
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
            terminalTheme = TerminalTheme.fromWire(preferences.getString(KEY_TERMINAL_THEME, null)),
            terminalCursorStyle = TerminalCursorStyle.fromWire(preferences.getString(KEY_TERMINAL_CURSOR, null)),
            terminalFont = TerminalFont.fromWire(preferences.getString(KEY_TERMINAL_FONT, null)),
            softKeys = preferences.getBoolean(KEY_SOFT_KEYS, true),
            fullscreen = preferences.getBoolean(KEY_FULLSCREEN, true),
            osc52Clipboard = preferences.getBoolean(KEY_OSC52_CLIPBOARD, false),
            restoreWorkspace = preferences.getBoolean(KEY_RESTORE_WORKSPACE, true),
            restoreScrollback = preferences.getBoolean(KEY_RESTORE_SCROLLBACK, true),
            autoResumeAgents = preferences.getBoolean(KEY_AUTO_RESUME_AGENTS, false),
            restoreOnBoot = preferences.getBoolean(KEY_RESTORE_ON_BOOT, false),
            tabColors = TabColorStore.decode(preferences.getString(KEY_TAB_COLORS, null)),
            notifyTabDone = preferences.getBoolean(KEY_NOTIFY_TAB_DONE, true),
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

    private val tabRenamesFlow = MutableSharedFlow<Pair<String, String>>(extraBufferCapacity = 16)
    val tabRenames: SharedFlow<Pair<String, String>> = tabRenamesFlow.asSharedFlow()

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
    private val workspaceMutex = Mutex()
    private val statsMutex = Mutex()
    private val batteryTracker = BatteryTelemetryTracker()
    private val pendingScrollbackTabs = ConcurrentHashMap<String, WorkspaceTab>()
    private val autoResumedTabs: MutableSet<String> = ConcurrentHashMap.newKeySet()
    private val restoredContainerPid = AtomicLong(-1L)
    private val restoredWithoutPid = AtomicBoolean(false)
    private val hostPtyExplicitStop = AtomicBoolean(false)
    private val tabMutationGeneration = AtomicLong(0L)
    private val lifecycleTransitionInFlight = AtomicBoolean(false)

    @Volatile
    private var autoResumeArmedForBatch: Boolean = false

    val pairingStore: HandoffPairingStore =
        HandoffPairingStore(File(appContext.filesDir, HandoffPairingStore.FILE_NAME))

    val phoneDispatcher: PhoneControlDispatcher = PhoneControlDispatcher(appContext) { id, kind, bytes ->
        client().phoneStageWrite(id, kind, bytes)
    }
    private val phoneMutex = Mutex()
    private val approvalVisible = AtomicBoolean(false)

    fun client(): DaemonClient =
        if (File(DaemonEndpoint.DEFAULT_UNIX_PATH).exists()) unixClient else loopbackClient

    fun shortBudgetClient(connectTimeoutMs: Int, readTimeoutMs: Int): DaemonClient {
        val endpoint = if (File(DaemonEndpoint.DEFAULT_UNIX_PATH).exists()) {
            DaemonEndpoint.UnixSocket()
        } else {
            DaemonEndpoint.Tcp()
        }
        return DaemonClient(
            endpoint = endpoint,
            tokenProvider = tokenStore::read,
            connectTimeoutMs = connectTimeoutMs,
            readTimeoutMs = readTimeoutMs,
        )
    }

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

    fun setTerminalTheme(theme: TerminalTheme) {
        preferences.edit { putString(KEY_TERMINAL_THEME, theme.wire) }
        stateFlow.update { current -> current.copy(terminalTheme = theme) }
    }

    fun setTerminalCursorStyle(style: TerminalCursorStyle) {
        preferences.edit { putString(KEY_TERMINAL_CURSOR, style.wire) }
        stateFlow.update { current -> current.copy(terminalCursorStyle = style) }
    }

    fun setTerminalFont(font: TerminalFont) {
        preferences.edit { putString(KEY_TERMINAL_FONT, font.wire) }
        stateFlow.update { current -> current.copy(terminalFont = font) }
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

    fun setRestoreWorkspace(enabled: Boolean) {
        preferences.edit { putBoolean(KEY_RESTORE_WORKSPACE, enabled) }
        stateFlow.update { current -> current.copy(restoreWorkspace = enabled) }
    }

    fun setRestoreScrollback(enabled: Boolean) {
        preferences.edit { putBoolean(KEY_RESTORE_SCROLLBACK, enabled) }
        stateFlow.update { current -> current.copy(restoreScrollback = enabled) }
    }

    fun setNotifyTabDone(enabled: Boolean) {
        preferences.edit { putBoolean(KEY_NOTIFY_TAB_DONE, enabled) }
        stateFlow.update { current -> current.copy(notifyTabDone = enabled) }
    }

    fun setTabColor(session: String, color: TabColor) {
        if (!ProtocolFrames.isValidSessionName(session)) {
            return
        }
        var updated: Map<String, TabColor> = emptyMap()
        stateFlow.update { current ->
            val next = if (color == TabColor.DEFAULT) {
                current.tabColors - session
            } else {
                current.tabColors + (session to color)
            }
            updated = next
            current.copy(tabColors = next)
        }
        preferences.edit { putString(KEY_TAB_COLORS, TabColorStore.encode(updated)) }
    }

    fun requestOpenSession(session: String) {
        if (!ProtocolFrames.isValidSessionName(session)) {
            return
        }
        stateFlow.update { current -> current.copy(pendingOpenSession = session) }
    }

    fun consumePendingOpenSession() {
        stateFlow.update { current ->
            if (current.pendingOpenSession == null) current else current.copy(pendingOpenSession = null)
        }
    }

    suspend fun refreshSessionActivity() {
        val current = stateFlow.value
        if (!current.paired || !current.reachable || !current.status.isRunning) {
            return
        }
        val sessions = withContext(Dispatchers.IO) { client().listSessions() }.getOrNull() ?: return
        applySessionActivity(sessions)
    }

    fun setAutoResumeAgents(enabled: Boolean) {
        preferences.edit { putBoolean(KEY_AUTO_RESUME_AGENTS, enabled) }
        stateFlow.update { current -> current.copy(autoResumeAgents = enabled) }
    }

    fun setRestoreOnBoot(enabled: Boolean) {
        preferences.edit { putBoolean(KEY_RESTORE_ON_BOOT, enabled) }
        stateFlow.update { current -> current.copy(restoreOnBoot = enabled) }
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

    private fun nowMs(): Long = MonotonicClock.nowMs()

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
        val activeSession = controller.session.value
        noteTabFocus(activeSession)
        if (activeSession.isEmpty()) {
            return
        }
        autoResumedTabs.add(activeSession)
        if (stateFlow.value.restoredBanners.containsKey(activeSession)) {
            stateFlow.update { current ->
                current.copy(restoredBanners = current.restoredBanners - activeSession)
            }
            updatePersistedBannerState()
        }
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
        val startTabGen = tabMutationGeneration.get()
        val status = withContext(Dispatchers.IO) { active.status() }
        val sessions = if (status.isSuccess) {
            withContext(Dispatchers.IO) { active.listSessions() }.getOrDefault(emptyList())
        } else {
            emptyList()
        }
        val parsed = status.getOrDefault(DaemonStatus.UNKNOWN)
        val upgradeRequired = status.exceptionOrNull() is DaemonUpgradeRequiredException
        val rehydrated = if (status.isSuccess && parsed.isRunning) {
            tryRehydrateRestoredCache(parsed, sessions)
        } else {
            null
        }
        val needsAutoRestore = status.isSuccess && parsed.isRunning && rehydrated == null &&
            !hostPtyExplicitStop.get() &&
            (parsed.pid > 0L || !restoredWithoutPid.get()) &&
            WorkspaceRestoreRules.shouldAutoRestoreOnConnect(
                restoreEnabled = stateFlow.value.restoreWorkspace,
                status = parsed,
                liveSessions = sessions,
                alreadyRestoredPid = restoredContainerPid.get(),
            )
        stateFlow.update { current ->
            val activeControllerSession = controller.session.value.takeIf {
                controller.state.value !is PtyState.Detached
            }
            val mergedTabs = if (status.isSuccess && parsed.isRunning) {
                if (tabMutationGeneration.get() != startTabGen) {
                    current.tabs
                } else {
                    mergeTabs(rehydrated?.tabs ?: current.tabs, sessions.map { it.name }, activeControllerSession)
                }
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
                restoringWorkspace = needsAutoRestore || current.restoringWorkspace,
                restoredActiveTab = if (rehydrated != null) rehydrated.activeTab else current.restoredActiveTab,
                restoredBanners = if (rehydrated != null) rehydrated.banners else current.restoredBanners,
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
            clearWorkspaceRestoreState(clearCache = status.isSuccess)
            stateFlow.update { current ->
                if (current.containerStats == null && current.listeningPorts.isEmpty()) {
                    current
                } else {
                    current.copy(containerStats = null, listeningPorts = emptyList())
                }
            }
            return
        }
        applySessionActivity(sessions)
        if (needsAutoRestore) {
            try {
                restoreSavedWorkspace(parsed.pid, attachActive = foregroundFlow.value)
            } finally {
                stateFlow.update { current ->
                    if (current.restoringWorkspace) current.copy(restoringWorkspace = false) else current
                }
            }
        }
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
        clearWorkspaceRestoreState(clearCache = true)
        stateFlow.update { current ->
            current.copy(
                paired = false,
                reachable = false,
                daemonUpgradeRequired = false,
                status = DaemonStatus.UNKNOWN,
                keepAwake = false,
                keepScreenOn = false,
                sessions = emptyList(),
                tabs = listOf(PtySessionController.DEFAULT_SESSION),
                kitInstall = null,
            )
        }
    }

    private fun clearWorkspaceRestoreState(clearCache: Boolean = true) {
        pendingScrollbackTabs.clear()
        autoResumedTabs.clear()
        autoResumeArmedForBatch = false
        restoredContainerPid.set(-1L)
        restoredWithoutPid.set(false)
        if (clearCache) {
            preferences.edit { remove(KEY_RESTORED_WORKSPACE_CACHE) }
        }
        val keepRestoringFlag = lifecycleTransitionInFlight.get()
        stateFlow.update { current ->
            val nextRestoring = if (keepRestoringFlag) current.restoringWorkspace else false
            if (current.restoredBanners.isEmpty() &&
                current.restoredActiveTab == null &&
                current.restoringWorkspace == nextRestoring
            ) {
                current
            } else {
                current.copy(
                    restoringWorkspace = nextRestoring,
                    restoredActiveTab = null,
                    restoredBanners = emptyMap(),
                )
            }
        }
    }

    private fun persistRestoredCache(
        pid: Long,
        activeTab: String?,
        tabs: List<String>,
        banners: Map<String, RestoredTabBanner>,
        autoResumeArmed: Boolean,
    ) {
        if (pid <= 0L || tabs.isEmpty()) {
            return
        }
        val encoded = WorkspaceRestoreRules.encodeRestoredCache(
            RestoredWorkspaceCache(
                pid = pid,
                activeTab = activeTab,
                tabs = tabs,
                banners = banners,
                autoResumeArmed = autoResumeArmed,
            ),
        )
        preferences.edit { putString(KEY_RESTORED_WORKSPACE_CACHE, encoded) }
    }

    private fun updatePersistedBannerState() {
        val pid = restoredContainerPid.get()
        if (pid <= 0L) {
            return
        }
        val current = stateFlow.value
        persistRestoredCache(
            pid = pid,
            activeTab = current.restoredActiveTab,
            tabs = current.tabs,
            banners = current.restoredBanners,
            autoResumeArmed = autoResumeArmedForBatch,
        )
    }

    private fun tryRehydrateRestoredCache(
        parsed: DaemonStatus,
        liveSessions: List<SessionInfo>,
    ): RestoredWorkspaceCache? {
        if (parsed.pid <= 0L || restoredContainerPid.get() == parsed.pid) {
            return null
        }
        val cached = WorkspaceRestoreRules.decodeRestoredCache(
            preferences.getString(KEY_RESTORED_WORKSPACE_CACHE, null),
        ) ?: return null
        if (cached.pid != parsed.pid) {
            preferences.edit { remove(KEY_RESTORED_WORKSPACE_CACHE) }
            return null
        }
        val liveNames = liveSessions.map { it.name }.toSet()
        val effectiveTabs = if (liveNames.isNotEmpty()) {
            val ordered = cached.tabs.filter { liveNames.contains(it) } +
                liveSessions.map { it.name }.filterNot { cached.tabs.contains(it) }
            ordered.ifEmpty { cached.tabs }
        } else {
            cached.tabs
        }
        val effectiveBanners = cached.banners.filterKeys { effectiveTabs.contains(it) }
        val effectiveActive = cached.activeTab?.takeIf { effectiveTabs.contains(it) }
        restoredContainerPid.set(parsed.pid)
        autoResumeArmedForBatch = cached.autoResumeArmed
        return RestoredWorkspaceCache(
            pid = cached.pid,
            activeTab = effectiveActive,
            tabs = effectiveTabs,
            banners = effectiveBanners,
            autoResumeArmed = cached.autoResumeArmed,
        )
    }

    suspend fun refreshContainerStats() = statsMutex.withLock {
        val sample = BatteryTelemetryCalculator.readSample(appContext)
        val batterySummary = sample?.let { batteryTracker.record(it) }
        val current = stateFlow.value
        val stats = if (current.paired && current.reachable && current.status.isRunning) {
            withContext(Dispatchers.IO) { client().containerStats() }.getOrNull()
        } else {
            null
        }
        val ports = if (current.paired && current.reachable && current.status.isRunning) {
            withContext(Dispatchers.IO) { client().listPorts() }.getOrNull()
        } else {
            emptyList()
        }
        stateFlow.update { st ->
            st.copy(
                containerStats = if (st.status.isRunning) stats ?: st.containerStats else null,
                listeningPorts = if (st.status.isRunning) ports ?: st.listeningPorts else emptyList(),
                batteryPower = batterySummary ?: st.batteryPower,
            )
        }
    }

    suspend fun clearWorkspaceSnapshot(): Result<Unit> = guarded {
        val outcome = withContext(Dispatchers.IO) { client().workspaceSnapshotClear() }
        outcome.onSuccess {
            clearWorkspaceRestoreState(clearCache = true)
        }
        outcome
    }

    suspend fun restartContainer(): Result<StartContainerOutcome> = guarded {
        lifecycleTransitionInFlight.set(true)
        try {
            val preState = stateFlow.value
            if (preState.status.isRunning) {
                val boundedTabs = WorkspaceRestoreRules.boundTabOrder(
                    preState.tabs,
                    controller.session.value,
                )
                val wireColors = TabColorStore.toWireMap(preState.tabColors, boundedTabs)
                withContext(Dispatchers.IO) {
                    client().workspaceSnapshotSave(controller.session.value, boundedTabs, wireColors)
                }
            }
            controller.detach()
            val stopped = withContext(Dispatchers.IO) { client().stop() }
            if (stopped.isFailure) {
                return@guarded Result.failure(
                    stopped.exceptionOrNull() ?: IllegalStateException("container did not stop"),
                )
            }
            preferences.edit { remove(KEY_SYNCED_CONTEXT_HASH) }
            launchedKits.clear()
            pendingAskIds.clear()
            pendingAskSessions.clear()
            clearWorkspaceRestoreState(clearCache = true)
            tabActivityFlow.value = emptyMap()
            hostPtyExplicitStop.set(false)
            tabMutationGeneration.incrementAndGet()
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
                    restoringWorkspace = true,
                    containerStats = null,
                    listeningPorts = emptyList(),
                    kits = null,
                    kitsRefreshing = false,
                    kitsMessage = null,
                    kitInstall = nextInstall,
                    usb = current.usb.copy(grants = emptyList(), listed = false),
                )
            }
            val started = withContext(Dispatchers.IO) { client().start() }
            started.map { st ->
                syncContext(force = true)
                var restoredTabs = 0
                if (stateFlow.value.restoreWorkspace && st.workspaceTabs > 0) {
                    val restored = restoreSavedWorkspace(st.pid, attachActive = true).getOrNull()
                    restoredTabs = restored?.restored?.size ?: 0
                }
                ensureServiceRunning()
                StartContainerOutcome(status = st, restoredTabs = restoredTabs)
            }
        } finally {
            lifecycleTransitionInFlight.set(false)
            stateFlow.update { current ->
                if (current.restoringWorkspace) current.copy(restoringWorkspace = false) else current
            }
        }
    }

    suspend fun startContainer(): Result<StartContainerOutcome> = guarded {
        hostPtyExplicitStop.set(false)
        lifecycleTransitionInFlight.set(true)
        stateFlow.update { current -> current.copy(restoringWorkspace = true) }
        try {
            val outcome = withContext(Dispatchers.IO) { client().start() }
            outcome.map { started ->
                syncContext(force = true)
                var restoredTabs = 0
                if (stateFlow.value.restoreWorkspace && started.workspaceTabs > 0) {
                    val restored = restoreSavedWorkspace(started.pid, attachActive = true).getOrNull()
                    restoredTabs = restored?.restored?.size ?: 0
                }
                ensureServiceRunning()
                StartContainerOutcome(status = started, restoredTabs = restoredTabs)
            }
        } finally {
            lifecycleTransitionInFlight.set(false)
            stateFlow.update { current ->
                if (current.restoringWorkspace) current.copy(restoringWorkspace = false) else current
            }
        }
    }

    suspend fun restoreSavedWorkspace(
        containerPid: Long = stateFlow.value.status.pid,
        attachActive: Boolean = true,
        clientOverride: DaemonClient? = null,
        timeoutMs: Int = DaemonClient.WORKSPACE_TIMEOUT_MS,
    ): Result<WorkspaceRestoreResult> = workspaceMutex.withLock {
        if ((containerPid > 0L && restoredContainerPid.get() == containerPid) ||
            (containerPid <= 0L && restoredWithoutPid.get())
        ) {
            return@withLock Result.success(WorkspaceRestoreResult())
        }
        val current = stateFlow.value
        val activeClient = clientOverride ?: client()
        val outcome = withContext(Dispatchers.IO) {
            activeClient.workspaceRestore(scrollback = current.restoreScrollback, timeoutMs = timeoutMs)
        }
        outcome.onSuccess { restored ->
            if (containerPid > 0L) {
                restoredContainerPid.set(containerPid)
            } else {
                restoredWithoutPid.set(true)
            }
            if (restored.restored.isEmpty()) {
                return@onSuccess
            }
            pendingScrollbackTabs.clear()
            autoResumedTabs.clear()
            autoResumeArmedForBatch = current.autoResumeAgents
            if (current.restoreScrollback) {
                for (tab in restored.restored) {
                    if (tab.scrollback.isNotEmpty()) {
                        pendingScrollbackTabs[tab.session] = tab
                    }
                }
            }
            val banners = WorkspaceRestoreRules.bannersFromRestored(restored.restored)
            val orderedNames = restored.restored.map { it.session }
            val target = restored.activeTab.takeIf { it.isNotEmpty() && orderedNames.contains(it) }
                ?: orderedNames.first()
            val pendingActive = if (attachActive) null else target
            persistRestoredCache(
                pid = containerPid,
                activeTab = pendingActive,
                tabs = orderedNames,
                banners = banners,
                autoResumeArmed = autoResumeArmedForBatch,
            )
            val restoredColors = LinkedHashMap(stateFlow.value.tabColors)
            for (tab in restored.restored) {
                val parsedColor = TabColor.fromWire(tab.color)
                if (parsedColor != TabColor.DEFAULT) {
                    restoredColors[tab.session] = parsedColor
                }
            }
            preferences.edit { putString(KEY_TAB_COLORS, TabColorStore.encode(restoredColors)) }
            stateFlow.update { st ->
                st.copy(
                    tabs = orderedNames,
                    tabColors = restoredColors,
                    restoredActiveTab = pendingActive,
                    restoredBanners = banners,
                )
            }
            if (attachActive) {
                attachSession(target, controller.currentCols(), controller.currentRows())
                publishFeedback(Feedback.WORKSPACE_RESTORED, restored.restored.size.toString())
            }
        }
        outcome
    }

    fun resumeRestoredAgent(session: String): Boolean {
        val banner = stateFlow.value.restoredBanners[session] ?: return false
        val command = WorkspaceRestoreRules.buildResumeCommand(banner.agent, banner.agentSessionId)
            ?: return false
        autoResumedTabs.add(session)
        stateFlow.update { current ->
            current.copy(restoredBanners = current.restoredBanners - session)
        }
        updatePersistedBannerState()
        val alreadyTargeting = controller.session.value == session &&
            (controller.state.value is PtyState.Attaching || controller.isAttached)
        if (!alreadyTargeting) {
            attachSession(session, controller.currentCols(), controller.currentRows())
        }
        controller.sendText("$command\n")
        publishFeedback(Feedback.AGENT_RESUMED, WorkspaceRestoreRules.agentLabel(banner.agent))
        return true
    }

    fun dismissRestoredBanner(session: String) {
        autoResumedTabs.add(session)
        stateFlow.update { current ->
            if (!current.restoredBanners.containsKey(session)) {
                current
            } else {
                current.copy(restoredBanners = current.restoredBanners - session)
            }
        }
        updatePersistedBannerState()
    }

    suspend fun stopContainer(): Result<Unit> = guarded {
        val snapshotState = stateFlow.value
        if (snapshotState.status.isRunning) {
            val boundedTabs = WorkspaceRestoreRules.boundTabOrder(
                snapshotState.tabs,
                controller.session.value,
            )
            val wireColors = TabColorStore.toWireMap(snapshotState.tabColors, boundedTabs)
            withContext(Dispatchers.IO) {
                client().workspaceSnapshotSave(controller.session.value, boundedTabs, wireColors)
            }
        }
        val wasHostPty = snapshotState.status.state == DaemonStatus.STATE_HOST_PTY
        controller.detach()
        val outcome = withContext(Dispatchers.IO) { client().stop() }
        outcome.onSuccess {
            if (wasHostPty) {
                hostPtyExplicitStop.set(true)
            }
            preferences.edit { remove(KEY_SYNCED_CONTEXT_HASH) }
            launchedKits.clear()
            pendingAskIds.clear()
            pendingAskSessions.clear()
            clearWorkspaceRestoreState(clearCache = true)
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
            val preUpdateState = stateFlow.value
            if (preUpdateState.status.isRunning) {
                val boundedTabs = WorkspaceRestoreRules.boundTabOrder(
                    preUpdateState.tabs,
                    controller.session.value,
                )
                val wireColors = TabColorStore.toWireMap(preUpdateState.tabColors, boundedTabs)
                withContext(Dispatchers.IO) {
                    client().workspaceSnapshotSave(controller.session.value, boundedTabs, wireColors)
                }
            }
            val result = withContext(Dispatchers.IO) { client().selfUpdate(bundle.binaryFile, bundle.sigBytes) }
            runCatching { bundle.binaryFile.delete() }
            result.fold(
                onSuccess = { outcome ->
                    controller.detach()
                    launchedKits.clear()
                    pendingAskIds.clear()
                    pendingAskSessions.clear()
                    clearWorkspaceRestoreState(clearCache = true)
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
                            tabs = listOf(PtySessionController.DEFAULT_SESSION),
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
        val capabilities = LinkedHashSet<AgentCapability>().apply {
            add(AgentCapability.HANDOFF)
            if (current.phoneControl.enabled && current.phoneControl.categories.isNotEmpty()) {
                add(AgentCapability.PHONE_CONTROL)
            }
        }
        val composed = AgentContext.compose(
            current.includeSystemContext,
            current.userContext,
            capabilities,
            phoneControlCategories = if (current.phoneControl.enabled) current.phoneControl.categories else emptySet(),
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
            current.copy(tabs = updated, restoredActiveTab = null)
        }
        noteTabFocus(session)
        val pendingTab = pendingScrollbackTabs.remove(session)
        val snapshotState = stateFlow.value
        val previewBytes = if (pendingTab != null &&
            snapshotState.restoreScrollback &&
            snapshotState.status.state == DaemonStatus.STATE_HOST_PTY
        ) {
            WorkspaceRestoreRules.formatRestoredScrollbackBytes(pendingTab.scrollback)
        } else {
            null
        }
        controller.attach(session, cols, rows, previewBytes)
        if (autoResumeArmedForBatch && snapshotState.autoResumeAgents) {
            val banner = snapshotState.restoredBanners[session]
            if (banner != null && !autoResumedTabs.contains(session)) {
                val cmd = WorkspaceRestoreRules.buildResumeCommand(banner.agent, banner.agentSessionId)
                if (cmd != null) {
                    scheduleAutoResume(session, banner, cmd)
                }
            }
        }
    }

    private fun scheduleAutoResume(session: String, banner: RestoredTabBanner, command: String) {
        val initialRevision = controller.revision.value
        scope.launch {
            val attached = withTimeoutOrNull(AUTO_RESUME_ATTACH_TIMEOUT_MS) {
                controller.state.first { st ->
                    (st is PtyState.Attached && st.session == session) ||
                        st is PtyState.Failed ||
                        st is PtyState.Exited ||
                        st is PtyState.Detached
                }
            }
            if (attached !is PtyState.Attached || attached.session != session) {
                return@launch
            }
            withTimeoutOrNull(AUTO_RESUME_SETTLE_MS) {
                controller.revision.first { rev -> rev != initialRevision }
            }
            delay(AUTO_RESUME_POST_OUTPUT_DELAY_MS)
            val current = stateFlow.value
            if (!autoResumeArmedForBatch ||
                !current.autoResumeAgents ||
                controller.session.value != session ||
                controller.state.value !is PtyState.Attached ||
                current.restoredBanners[session] != banner ||
                !autoResumedTabs.add(session)
            ) {
                return@launch
            }
            stateFlow.update { st -> st.copy(restoredBanners = st.restoredBanners - session) }
            updatePersistedBannerState()
            controller.sendText("$command\n")
            publishFeedback(Feedback.AGENT_RESUMED, WorkspaceRestoreRules.agentLabel(banner.agent))
        }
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

    suspend fun renameTab(oldName: String, newName: String): Result<String> {
        if (!ProtocolFrames.isValidSessionName(oldName) || !ProtocolFrames.isValidSessionName(newName)) {
            return Result.failure(IllegalArgumentException("invalid session name"))
        }
        if (oldName == newName) {
            return Result.success(newName)
        }
        if (stateFlow.value.tabs.contains(newName)) {
            return Result.failure(IllegalStateException("session already exists"))
        }
        val wasActive = controller.session.value == oldName
        val wasAttached = controller.state.value !is PtyState.Detached
        if (wasActive && wasAttached) {
            controller.detach()
        }
        val outcome = withContext(Dispatchers.IO) { client().renameSession(oldName, newName) }
        if (outcome.isFailure) {
            if (wasActive && wasAttached && stateFlow.value.status.isRunning) {
                controller.attach(oldName, controller.currentCols(), controller.currentRows(), null)
            }
            return Result.failure(outcome.exceptionOrNull() ?: IllegalStateException("rename failed"))
        }
        tabMutationGeneration.incrementAndGet()
        pendingScrollbackTabs.remove(oldName)?.let { tab ->
            pendingScrollbackTabs[newName] = tab.copy(session = newName)
        }
        if (autoResumedTabs.remove(oldName)) {
            autoResumedTabs.add(newName)
        }
        if (launchedKits.remove(oldName)) {
            launchedKits.add(newName)
        }
        for ((askId, sess) in pendingAskSessions.entries) {
            if (sess == oldName) {
                pendingAskSessions[askId] = newName
            }
        }
        tabActivityFlow.update { current ->
            val existing = current[oldName] ?: return@update current
            (current - oldName) + (newName to existing)
        }
        var updatedColors: Map<String, TabColor> = emptyMap()
        stateFlow.update { current ->
            val renamedTabs = LinkedHashSet<String>()
            for (tab in current.tabs) {
                renamedTabs.add(if (tab == oldName) newName else tab)
            }
            val nextColors = if (current.tabColors.containsKey(oldName)) {
                (current.tabColors - oldName) + (newName to current.tabColors.getValue(oldName))
            } else {
                current.tabColors
            }
            updatedColors = nextColors
            val nextBanners = if (current.restoredBanners.containsKey(oldName)) {
                val moved = current.restoredBanners.getValue(oldName).copy(session = newName)
                (current.restoredBanners - oldName) + (newName to moved)
            } else {
                current.restoredBanners
            }
            current.copy(
                tabs = renamedTabs.toList(),
                sessions = current.sessions.map { sess ->
                    if (sess.name == oldName) sess.copy(name = newName) else sess
                },
                tabColors = nextColors,
                restoredBanners = nextBanners,
                restoredActiveTab = if (current.restoredActiveTab == oldName) newName else current.restoredActiveTab,
                pendingOpenSession = if (current.pendingOpenSession == oldName) newName else current.pendingOpenSession,
            )
        }
        preferences.edit { putString(KEY_TAB_COLORS, TabColorStore.encode(updatedColors)) }
        updatePersistedBannerState()
        tabRenamesFlow.tryEmit(oldName to newName)
        if (wasActive && wasAttached && stateFlow.value.status.isRunning) {
            controller.attach(newName, controller.currentCols(), controller.currentRows(), null)
        }
        return Result.success(newName)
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
                attachSession(nextSession, controller.currentCols(), controller.currentRows())
            } else {
                controller.detach()
            }
        }
        val outcome = withContext(Dispatchers.IO) { client().killSession(name) }
        if (outcome.isFailure) {
            if (wasActive && stateFlow.value.status.isRunning) {
                attachSession(name, controller.currentCols(), controller.currentRows())
            }
            return outcome
        }
        tabMutationGeneration.incrementAndGet()
        pendingScrollbackTabs.remove(name)
        autoResumedTabs.remove(name)
        val updatedTabs = if (remaining.isEmpty()) listOf(nextSession) else remaining
        var updatedColors: Map<String, TabColor> = emptyMap()
        stateFlow.update { current ->
            val nextColors = current.tabColors - name
            updatedColors = nextColors
            current.copy(
                tabs = updatedTabs,
                sessions = current.sessions.filterNot { it.name == name },
                tabColors = nextColors,
                restoredBanners = current.restoredBanners - name,
                pendingOpenSession = if (current.pendingOpenSession == name) null else current.pendingOpenSession,
            )
        }
        preferences.edit { putString(KEY_TAB_COLORS, TabColorStore.encode(updatedColors)) }
        updatePersistedBannerState()
        if (wasActive && remaining.isEmpty() && stateFlow.value.status.isRunning) {
            attachSession(nextSession, controller.currentCols(), controller.currentRows())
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
        tabMutationGeneration.incrementAndGet()
        pendingScrollbackTabs.remove(name)
        autoResumedTabs.remove(name)
        var updatedColors: Map<String, TabColor> = emptyMap()
        stateFlow.update { current ->
            val nextColors = current.tabColors - name
            updatedColors = nextColors
            current.copy(
                tabs = remaining,
                sessions = current.sessions.filterNot { it.name == name },
                tabColors = nextColors,
                restoredBanners = current.restoredBanners - name,
                pendingOpenSession = if (current.pendingOpenSession == name) null else current.pendingOpenSession,
            )
        }
        preferences.edit { putString(KEY_TAB_COLORS, TabColorStore.encode(updatedColors)) }
        updatePersistedBannerState()
        attachSession(nextSession, controller.currentCols(), controller.currentRows())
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

            is DaemonEvent.State -> {
                var stoppedNow = false
                stateFlow.update { current ->
                    val nextStatus = current.status.copy(state = event.state)
                    stoppedNow = !nextStatus.isRunning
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
                if (stoppedNow) {
                    clearWorkspaceRestoreState(clearCache = true)
                }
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

            is DaemonEvent.PhoneRpcClosed -> {
                stateFlow.update { current ->
                    current.copy(
                        pendingPhoneApprovals = current.pendingPhoneApprovals.filterNot { it.id == event.id },
                    )
                }
            }

            is DaemonEvent.PhoneKill -> {
                stateFlow.update { current ->
                    current.copy(
                        pendingPhoneApprovals = emptyList(),
                        phoneControl = current.phoneControl.copy(leases = emptyList(), pendingCount = 0),
                    )
                }
                scope.launch { refreshPhoneControl() }
            }

            is DaemonEvent.PhoneCircuitBreaker -> {
                stateFlow.update { current ->
                    current.copy(pendingPhoneApprovals = emptyList())
                }
                scope.launch { refreshPhoneControl() }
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
        val launchCommand = runCatching {
            HandoffReader.launchCommand(preview, identifier)
        }.getOrElse { error ->
            stateFlow.update { current ->
                current.copy(
                    handoff = current.handoff.copy(
                        stage = HandoffStage.IDLE,
                        message = error.message,
                    ),
                )
            }
            return@withLock Result.failure(error)
        }
        val shellFallbackCommand = runCatching {
            HandoffReader.shellFallbackCommand(preview, identifier)
        }.getOrElse { error ->
            stateFlow.update { current ->
                current.copy(
                    handoff = current.handoff.copy(
                        stage = HandoffStage.IDLE,
                        message = error.message,
                    ),
                )
            }
            return@withLock Result.failure(error)
        }
        if (envStatus is HandoffEnvStatus.MissingAgentKit) {
            val continuation = PendingHandoffContinuation(
                id = identifier,
                kind = preview.kind,
                target = preview.selectedTarget,
                agent = preview.agent,
                launchCommand = launchCommand,
                shellFallbackCommand = shellFallbackCommand,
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
        controller.sendText(launchCommand)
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

    suspend fun refreshPhoneControl(): Result<PhoneControlStatus> = phoneMutex.withLock {
        val current = stateFlow.value
        if (!current.paired || !current.reachable) {
            return@withLock Result.failure(IllegalStateException("daemon offline"))
        }
        val statusRes = withContext(Dispatchers.IO) { client().phoneControlStatus() }
        statusRes.onSuccess { status ->
            stateFlow.update { st -> st.copy(phoneControl = status) }
            syncUiOverlay(status)
        }
        val auditRes = withContext(Dispatchers.IO) { client().phoneControlAuditTail(50) }
        auditRes.onSuccess { tail ->
            stateFlow.update { st -> st.copy(phoneAuditTail = tail) }
        }
        statusRes
    }

    suspend fun setPhoneControlEnabled(
        enabled: Boolean,
        categories: Set<String>? = null,
    ): Result<PhoneControlStatus> = phoneMutex.withLock {
        val res = withContext(Dispatchers.IO) { client().phoneControlEnable(enabled, categories) }
        res.onSuccess { status ->
            stateFlow.update { st ->
                st.copy(
                    phoneControl = status,
                    pendingPhoneApprovals = if (enabled) st.pendingPhoneApprovals else emptyList(),
                )
            }
            syncUiOverlay(status)
            if (stateFlow.value.status.isRunning) {
                syncContext(force = true)
            }
        }
        res
    }

    suspend fun grantPhoneLease(
        categories: Set<String>,
        packages: Set<String>,
        ttlSec: Int = 900,
        maxCalls: Int = 60,
        revokeOnScreenLock: Boolean = true,
        chatScope: JSONObject? = null,
        locationPrecision: String? = null,
    ): Result<Unit> {
        val res = withContext(Dispatchers.IO) {
            client().phoneControlGrantLease(
                categories = categories,
                packages = packages,
                ttlSec = ttlSec,
                maxCalls = maxCalls,
                revokeOnScreenLock = revokeOnScreenLock,
                chatScope = chatScope,
                locationPrecision = locationPrecision,
            )
        }
        return res.map {
            refreshPhoneControl()
            publishFeedback(Feedback.PHONE_LEASE_GRANTED, it.id)
        }
    }

    suspend fun revokePhoneLease(id: String?): Result<Unit> {
        val res = withContext(Dispatchers.IO) { client().phoneControlRevokeLease(id) }
        return res.map {
            refreshPhoneControl()
            publishFeedback(Feedback.PHONE_LEASE_REVOKED)
        }
    }

    suspend fun killPhoneControl(): Result<Unit> {
        PockdNotificationListener.clearAll()
        PockdAccessibilityService.onKillSwitch()
        val res = withContext(Dispatchers.IO) { client().phoneControlKill() }
        stateFlow.update { st ->
            st.copy(
                pendingPhoneApprovals = emptyList(),
                phoneControl = st.phoneControl.copy(leases = emptyList(), pendingCount = 0),
            )
        }
        refreshPhoneControl()
        res.onSuccess { publishFeedback(Feedback.PHONE_CONTROL_KILLED) }
        return res.map { Unit }
    }

    suspend fun onScreenLocked() {
        val current = stateFlow.value
        if (!current.paired || !current.reachable) {
            return
        }
        withContext(Dispatchers.IO) { client().phoneControlScreenLock() }
        refreshPhoneControl()
    }

    fun setApprovalActivityVisible(visible: Boolean) {
        approvalVisible.set(visible)
        PockdAccessibilityService.setApprovalUiActive(visible)
        scope.launch {
            withContext(Dispatchers.IO) { client().phoneControlApprovalState(visible) }
        }
    }

    private fun syncUiOverlay(status: PhoneControlStatus) {
        val activeUiLease = status.enabled &&
            status.categories.contains("ui") &&
            status.leases.any { it.categories.contains("ui") }
        PockdAccessibilityService.setLeaseOverlayVisible(activeUiLease)
    }

    fun enqueuePendingPhoneApproval(request: PhoneRpcRequestEvent) {
        stateFlow.update { current ->
            if (current.pendingPhoneApprovals.any { it.id == request.id }) {
                current
            } else {
                current.copy(pendingPhoneApprovals = current.pendingPhoneApprovals + request)
            }
        }
    }

    suspend fun recoverPendingPhoneRequests(): List<PhoneRpcRequestEvent> {
        val pending = withContext(Dispatchers.IO) { client().pendingRequests() }.getOrDefault(emptyList())
        if (pending.isNotEmpty()) {
            stateFlow.update { current ->
                val merged = LinkedHashMap<String, PhoneRpcRequestEvent>()
                current.pendingPhoneApprovals.forEach { merged[it.id] = it }
                pending.filter { it.requiresApproval }.forEach { merged[it.id] = it }
                current.copy(pendingPhoneApprovals = merged.values.toList())
            }
        }
        refreshPhoneControl()
        return pending
    }

    suspend fun executePhoneRpcNow(
        request: PhoneRpcRequestEvent,
        isForeground: Boolean,
        attestation: JSONObject? = null,
    ) {
        val outcome = withContext(Dispatchers.IO) {
            phoneDispatcher.execute(request, isAppForeground = isForeground, attestation = attestation)
        }
        withContext(Dispatchers.IO) {
            client().bridgeRpcReply(
                id = request.id,
                status = outcome.status,
                code = outcome.code,
                error = outcome.error,
                data = outcome.data,
                attestation = outcome.attestation,
            )
        }
    }

    suspend fun approvePhoneRpc(
        request: PhoneRpcRequestEvent,
        isForeground: Boolean,
        attestation: JSONObject? = null,
    ) {
        approvalVisible.set(false)
        PockdAccessibilityService.setApprovalUiActive(false)
        stateFlow.update { current ->
            current.copy(pendingPhoneApprovals = current.pendingPhoneApprovals.filterNot { it.id == request.id })
        }
        withContext(Dispatchers.IO) { client().phoneControlApprovalState(false) }
        executePhoneRpcNow(request, isForeground = isForeground, attestation = attestation)
    }

    fun approvePhoneRpcDetached(
        request: PhoneRpcRequestEvent,
        attestation: JSONObject? = null,
    ) {
        approvalVisible.set(false)
        PockdAccessibilityService.setApprovalUiActive(false)
        stateFlow.update { current ->
            current.copy(pendingPhoneApprovals = current.pendingPhoneApprovals.filterNot { it.id == request.id })
        }
        scope.launch {
            withContext(Dispatchers.IO) { client().phoneControlApprovalState(false) }
            if (request.op.startsWith("ui.")) {
                repeat(15) {
                    if (!PockdAccessibilityService.isSelfWindowForeground()) {
                        return@repeat
                    }
                    delay(40L)
                }
            }
            executePhoneRpcNow(request, isForeground = false, attestation = attestation)
        }
    }

    suspend fun denyPhoneRpc(request: PhoneRpcRequestEvent, reason: String) {
        stateFlow.update { current ->
            current.copy(pendingPhoneApprovals = current.pendingPhoneApprovals.filterNot { it.id == request.id })
        }
        withContext(Dispatchers.IO) {
            client().bridgeRpcReply(
                id = request.id,
                status = "denied",
                code = "E_OWNER_DENIED",
                error = reason,
            )
        }
    }

    suspend fun stagePhoneArtifact(
        id: String,
        kind: PhoneStageKind,
        bytes: ByteArray,
    ): Result<PhoneStageWriteResult> = withContext(Dispatchers.IO) {
        client().phoneStageWrite(id, kind, bytes)
    }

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
        const val KEY_TERMINAL_THEME: String = "terminal_theme"
        const val KEY_TERMINAL_CURSOR: String = "terminal_cursor"
        const val KEY_TERMINAL_FONT: String = "terminal_font"
        const val KEY_SOFT_KEYS: String = "soft_keys"
        const val KEY_FULLSCREEN: String = "fullscreen"
        const val KEY_OSC52_CLIPBOARD: String = "osc52_clipboard"
        const val KEY_RESTORE_WORKSPACE: String = "restore_workspace"
        const val KEY_RESTORE_SCROLLBACK: String = "restore_scrollback"
        const val KEY_AUTO_RESUME_AGENTS: String = "auto_resume_agents"
        const val KEY_RESTORE_ON_BOOT: String = "restore_on_boot"
        const val KEY_RESTORED_WORKSPACE_CACHE: String = "restored_workspace_cache"
        const val KEY_TAB_COLORS: String = "tab_colors"
        const val KEY_NOTIFY_TAB_DONE: String = "notify_tab_done"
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
        private const val AUTO_RESUME_ATTACH_TIMEOUT_MS: Long = 5000L
        private const val AUTO_RESUME_SETTLE_MS: Long = 350L
        private const val AUTO_RESUME_POST_OUTPUT_DELAY_MS: Long = 150L
    }
}
