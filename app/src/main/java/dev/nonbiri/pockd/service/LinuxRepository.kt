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
import java.util.concurrent.atomic.AtomicInteger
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
import dev.nonbiri.pockd.protocol.DaemonClient
import dev.nonbiri.pockd.protocol.DaemonEndpoint
import dev.nonbiri.pockd.protocol.DaemonEvent
import dev.nonbiri.pockd.protocol.DaemonStatus
import dev.nonbiri.pockd.protocol.DaemonUpgradeRequiredException
import dev.nonbiri.pockd.protocol.KeepAwakeAction
import dev.nonbiri.pockd.protocol.ResizeResult
import dev.nonbiri.pockd.protocol.SessionInfo
import dev.nonbiri.pockd.protocol.TokenStore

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

    val tokenStore: TokenStore = TokenStore(File(appContext.filesDir, TokenStore.FILE_NAME))

    private val loopbackClient = DaemonClient(DaemonEndpoint.Tcp(), tokenStore::read)
    private val unixClient = DaemonClient(DaemonEndpoint.UnixSocket(), tokenStore::read)

    val controller: PtySessionController = PtySessionController(scope, ::client, ::onTerminalClipboardWrite)

    private val stateFlow = MutableStateFlow(
        LinuxState(
            fontSizeSp = preferences.getInt(KEY_FONT_SP, LinuxState.DEFAULT_FONT_SP),
            softKeys = preferences.getBoolean(KEY_SOFT_KEYS, true),
            fullscreen = preferences.getBoolean(KEY_FULLSCREEN, true),
            osc52Clipboard = preferences.getBoolean(KEY_OSC52_CLIPBOARD, false),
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

    fun setIncludePrereleases(enabled: Boolean) {
        preferences.edit { putBoolean(KEY_INCLUDE_PRERELEASES, enabled) }
        stateFlow.update { current ->
            current.copy(update = current.update.copy(includePrereleases = enabled))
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
                allowSudo = status.getOrNull()?.allowSudo ?: current.allowSudo,
                sudoRestartRequired = status.getOrNull()?.let {
                    it.isRunning && it.allowSudo != it.activeAllowSudo
                } ?: false,
            )
        }
        if (status.isSuccess && parsed.isRunning) {
            if (syncService) {
                ensureServiceRunning()
            }
            syncContextIfNeeded()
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
                sessions = emptyList(),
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
            stateFlow.update { current ->
                current.copy(tabs = listOf(PtySessionController.DEFAULT_SESSION))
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

    suspend fun setKeepAwake(enabled: Boolean): Result<Boolean> {
        val action = if (enabled) KeepAwakeAction.ON else KeepAwakeAction.OFF
        val result = withContext(Dispatchers.IO) { client().keepAwake(action) }
        result.getOrNull()?.let { value ->
            stateFlow.update { current -> current.copy(keepAwake = value) }
        }
        return result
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

    suspend fun checkForUpdates() {
        val includePre = stateFlow.value.update.includePrereleases
        stateFlow.update { current ->
            current.copy(update = current.update.copy(checking = true, message = null))
        }
        val fetched = withContext(Dispatchers.IO) {
            runCatching { AppUpdater.fetchLatestRelease(BuildConfig.GITHUB_REPO, includePre) }
        }
        fetched.fold(
            onSuccess = { release ->
                val daemonVer = stateFlow.value.status.version
                val appNewer = release != null &&
                    AppUpdater.compareVersions(release.version, BuildConfig.VERSION_NAME) > 0 &&
                    release.apkUrl != null && release.sumsUrl != null
                val daemonNewer = release != null && (
                    (stateFlow.value.daemonUpgradeRequired && release.daemonUrl != null) ||
                        (daemonVer.isNotEmpty() && AppUpdater.compareVersions(release.version, daemonVer) > 0)
                    )
                stateFlow.update { current ->
                    current.copy(
                        update = current.update.copy(
                            checking = false,
                            latestRelease = release,
                            appUpdateAvailable = appNewer,
                            daemonUpdateAvailable = daemonNewer,
                            message = if (release == null) "No releases published yet" else null,
                        ),
                    )
                }
                if (release != null && !appNewer && !daemonNewer) {
                    publishFeedback(Feedback.UPDATE_UP_TO_DATE)
                }
            },
            onFailure = { error ->
                stateFlow.update { current ->
                    current.copy(
                        update = current.update.copy(
                            checking = false,
                            message = error.message ?: "Update check failed",
                        ),
                    )
                }
            },
        )
    }

    fun startAppUpdate() {
        scope.launch { downloadAndInstallUpdate() }
    }

    suspend fun downloadAndInstallUpdate() {
        if (!updateMutex.tryLock()) {
            return
        }
        try {
            val release = stateFlow.value.update.latestRelease ?: return
            stateFlow.update { current ->
                current.copy(
                    update = current.update.copy(
                        downloading = true,
                        downloadBytes = 0L,
                        downloadTotalBytes = -1L,
                        message = null,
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
                                    downloadTotalBytes = total,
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
                    stateFlow.update { current ->
                        current.copy(
                            update = current.update.copy(
                                downloading = false,
                                downloadBytes = 0L,
                                downloadTotalBytes = -1L,
                                message = (outcome as? AppInstallOutcome.Failed)?.reason,
                            ),
                        )
                    }
                    if (outcome is AppInstallOutcome.PermissionRequested) {
                        publishFeedback(Feedback.UPDATE_PERMISSION_REQUIRED)
                    }
                },
                onFailure = { error ->
                    stateFlow.update { current ->
                        current.copy(
                            update = current.update.copy(
                                downloading = false,
                                downloadBytes = 0L,
                                downloadTotalBytes = -1L,
                                message = error.message ?: "Download failed",
                            ),
                        )
                    }
                },
            )
        } finally {
            stateFlow.update { current ->
                if (current.update.downloading || current.update.downloadBytes != 0L) {
                    current.copy(
                        update = current.update.copy(
                            downloading = false,
                            downloadBytes = 0L,
                            downloadTotalBytes = -1L,
                        ),
                    )
                } else {
                    current
                }
            }
            updateMutex.unlock()
        }
    }

    fun startDaemonUpdate() {
        scope.launch { updateDaemon() }
    }

    suspend fun updateDaemon() {
        if (!updateMutex.tryLock()) {
            return
        }
        val acquiredBusy = busyCounter.incrementAndGet() == 1
        if (acquiredBusy) {
            stateFlow.update { current -> current.copy(busy = true) }
        }
        try {
            val current = stateFlow.value
            val release = current.update.latestRelease ?: return
            if (!current.status.selfUpdateSupported) {
                stateFlow.update { st ->
                    st.copy(
                        update = st.update.copy(
                            message = "In-app daemon update is not supported on this installation",
                        ),
                    )
                }
                return
            }
            stateFlow.update { st ->
                st.copy(
                    update = st.update.copy(
                        updatingDaemon = true,
                        downloadBytes = 0L,
                        downloadTotalBytes = -1L,
                        message = null,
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
                                    downloadTotalBytes = total,
                                ),
                            )
                        }
                    }
                }
            }.getOrElse { error ->
                stateFlow.update { st ->
                    st.copy(
                        update = st.update.copy(
                            updatingDaemon = false,
                            downloadBytes = 0L,
                            downloadTotalBytes = -1L,
                            message = error.message ?: "Daemon download failed",
                        ),
                    )
                }
                publishFeedback(Feedback.FAILED, error.message)
                return
            }
            val result = withContext(Dispatchers.IO) { client().selfUpdate(bundle.binaryFile, bundle.sigBytes) }
            if (result.isSuccess) {
                runCatching { bundle.binaryFile.delete() }
            }
            result.fold(
                onSuccess = { outcome ->
                    controller.detach()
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
                    refresh()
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
                                daemonUpdateAvailable = if (verifiedUp) stillNeedsDaemon else st.update.daemonUpdateAvailable,
                                message = if (verifiedUp) null else "Daemon restarted; waiting for reconnection",
                            ),
                        )
                    }
                    if (verifiedUp) {
                        publishFeedback(Feedback.DAEMON_UPDATED, outcome.version)
                    } else {
                        publishFeedback(Feedback.FAILED, "daemon did not reconnect within 6s")
                    }
                },
                onFailure = { error ->
                    refresh()
                    stateFlow.update { st ->
                        st.copy(
                            update = st.update.copy(
                                updatingDaemon = false,
                                message = error.message ?: "Daemon update failed",
                            ),
                        )
                    }
                    publishFeedback(Feedback.FAILED, error.message)
                },
            )
        } finally {
            stateFlow.update { current ->
                if (current.update.updatingDaemon || current.update.downloadBytes != 0L) {
                    current.copy(
                        update = current.update.copy(
                            updatingDaemon = false,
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
            updateMutex.unlock()
        }
    }

    suspend fun replyToAsk(id: String, reply: String): Result<Unit> =
        withContext(Dispatchers.IO) { client().bridgeReply(id, reply) }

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
        val composed = AgentContext.compose(current.includeSystemContext, current.userContext)
        val digest = AgentContext.fingerprint(composed)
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
                stateFlow.update { current -> current.copy(keepAwake = event.keepAwake) }

            is DaemonEvent.State ->
                stateFlow.update { current ->
                    current.copy(
                        reachable = true,
                        status = current.status.copy(state = event.state),
                    )
                }

            else -> Unit
        }
    }

    fun markReachable(reachable: Boolean, upgradeRequired: Boolean = false) {
        stateFlow.update { current ->
            val nextUpgrade = if (reachable) false else upgradeRequired
            if (current.reachable == reachable && current.daemonUpgradeRequired == nextUpgrade) {
                current
            } else {
                current.copy(reachable = reachable, daemonUpgradeRequired = nextUpgrade)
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
        const val KEY_INCLUDE_PRERELEASES: String = "include_prereleases"
        const val KEY_INCLUDE_SYSTEM_CONTEXT: String = "include_system_context"
        const val KEY_USER_CONTEXT: String = "user_context"
        const val KEY_SYNCED_CONTEXT_HASH: String = "synced_context_hash"
        private const val CLIP_LABEL: String = "terminal"
        private const val DAEMON_RESTART_POLL_ATTEMPTS: Int = 24
        private const val DAEMON_RESTART_POLL_DELAY_MS: Long = 250L
    }
}
