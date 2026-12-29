// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0
package dev.nonbiri.pockd.ui

import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.launch
import org.json.JSONObject
import dev.nonbiri.pockd.protocol.PhoneRpcRequestEvent
import dev.nonbiri.pockd.protocol.TokenStore
import dev.nonbiri.pockd.protocol.UsbDeviceSummary
import dev.nonbiri.pockd.service.BatteryFloor
import dev.nonbiri.pockd.service.Feedback
import dev.nonbiri.pockd.service.KeepAwakeMode
import dev.nonbiri.pockd.service.KeepAwakeTimeout
import dev.nonbiri.pockd.service.KitLaunchKind
import dev.nonbiri.pockd.service.LinuxRepository
import dev.nonbiri.pockd.service.LinuxState
import dev.nonbiri.pockd.service.PockdRelease
import dev.nonbiri.pockd.service.PtySessionController
import dev.nonbiri.pockd.service.PtyState
import dev.nonbiri.pockd.service.TabActivitySignals
import dev.nonbiri.pockd.service.TabColor
import dev.nonbiri.pockd.service.UsbStateRules
import dev.nonbiri.pockd.terminal.TerminalCursorStyle
import dev.nonbiri.pockd.terminal.TerminalFont
import dev.nonbiri.pockd.terminal.TerminalInputLogic
import dev.nonbiri.pockd.terminal.TerminalTheme

class LinuxViewModel(private val repository: LinuxRepository) : ViewModel() {
    val state: StateFlow<LinuxState> = repository.state
    val controller: PtySessionController = repository.controller
    val ptyState: StateFlow<PtyState> = repository.controller.state
    val revision: StateFlow<Long> = repository.controller.revision
    val session: StateFlow<String> = repository.controller.session
    val tabActivity: StateFlow<Map<String, TabActivitySignals>> = repository.tabActivity
    val foreground: StateFlow<Boolean> = repository.foreground

    fun refresh(syncService: Boolean = false) {
        viewModelScope.launch { repository.refresh(syncService = syncService) }
    }

    fun setForeground(value: Boolean) {
        repository.setForeground(value)
    }

    fun pair(token: String) {
        viewModelScope.launch {
            val outcome = repository.pair(token)
            outcome.fold(
                onSuccess = { repository.publishFeedback(Feedback.PAIRED) },
                onFailure = { error ->
                    repository.publishFeedback(Feedback.PAIR_REJECTED, error.message)
                },
            )
        }
    }

    fun forgetToken() {
        repository.forgetToken()
        repository.publishFeedback(Feedback.TOKEN_CLEARED)
    }

    fun startContainer() {
        viewModelScope.launch {
            repository.startContainer().fold(
                onSuccess = { outcome ->
                    if (outcome.restoredTabs == 0) {
                        repository.publishFeedback(Feedback.CONTAINER_STARTED)
                    }
                },
                onFailure = { error ->
                    repository.publishFeedback(Feedback.FAILED, error.message)
                },
            )
        }
    }

    fun stopContainer() {
        viewModelScope.launch {
            report(Feedback.CONTAINER_STOPPED) { repository.stopContainer() }
        }
    }

    fun restartContainer() {
        viewModelScope.launch {
            repository.restartContainer().fold(
                onSuccess = { outcome ->
                    if (outcome.restoredTabs == 0) {
                        repository.publishFeedback(Feedback.CONTAINER_RESTARTED)
                    }
                },
                onFailure = { error ->
                    repository.publishFeedback(Feedback.FAILED, error.message)
                },
            )
        }
    }

    fun refreshContainerStats() {
        viewModelScope.launch { repository.refreshContainerStats() }
    }

    suspend fun pollContainerStats() {
        repository.refreshContainerStats()
    }

    fun clearWorkspaceSnapshot() {
        viewModelScope.launch {
            report(Feedback.WORKSPACE_CLEARED) { repository.clearWorkspaceSnapshot() }
        }
    }

    fun syncDns() {
        viewModelScope.launch {
            report(Feedback.DNS_SYNCED) { repository.syncDns() }
        }
    }

    fun saveAgentContext(includeSystem: Boolean, userPrompt: String) {
        viewModelScope.launch {
            repository.saveAgentContext(includeSystem, userPrompt).fold(
                onSuccess = { syncedNow ->
                    repository.publishFeedback(
                        if (syncedNow) Feedback.CONTEXT_SYNCED else Feedback.CONTEXT_SAVED,
                    )
                },
                onFailure = { error ->
                    repository.publishFeedback(Feedback.FAILED, error.message)
                },
            )
        }
    }

    fun cycleKeepAwakeMode() {
        viewModelScope.launch {
            repository.cycleKeepAwakeMode().fold(
                onSuccess = { mode -> publishKeepAwakeFeedback(mode) },
                onFailure = { error ->
                    repository.publishFeedback(Feedback.FAILED, error.message)
                },
            )
        }
    }

    fun setKeepAwakeMode(mode: KeepAwakeMode) {
        viewModelScope.launch {
            repository.setKeepAwakeMode(mode).fold(
                onSuccess = { resolved -> publishKeepAwakeFeedback(resolved) },
                onFailure = { error ->
                    repository.publishFeedback(Feedback.FAILED, error.message)
                },
            )
        }
    }

    private fun publishKeepAwakeFeedback(mode: KeepAwakeMode) {
        val feedback = when (mode) {
            KeepAwakeMode.OFF -> Feedback.KEEP_AWAKE_OFF
            KeepAwakeMode.CPU -> Feedback.KEEP_AWAKE_CPU
            KeepAwakeMode.SCREEN -> Feedback.KEEP_AWAKE_SCREEN
        }
        repository.publishFeedback(feedback)
    }

    fun setKeepAwakeTimeout(timeout: KeepAwakeTimeout) {
        repository.setKeepAwakeTimeout(timeout)
    }

    fun setKeepAwakeFloor(floor: BatteryFloor) {
        repository.setKeepAwakeFloor(floor)
    }

    fun cancelUpdateDownload() {
        repository.cancelUpdateDownload()
    }

    fun toggleAllowSudo() {
        viewModelScope.launch {
            val next = !state.value.allowSudo
            repository.setAllowSudo(next).fold(
                onSuccess = { restartRequired ->
                    repository.publishFeedback(
                        if (restartRequired) Feedback.SUDO_RESTART_REQUIRED else Feedback.SUDO_UPDATED,
                    )
                },
                onFailure = { error ->
                    repository.publishFeedback(Feedback.FAILED, error.message)
                },
            )
        }
    }

    fun toggleOsc52Clipboard() {
        repository.setOsc52Clipboard(!state.value.osc52Clipboard)
    }

    fun toggleRestoreWorkspace() {
        repository.setRestoreWorkspace(!state.value.restoreWorkspace)
    }

    fun toggleRestoreScrollback() {
        repository.setRestoreScrollback(!state.value.restoreScrollback)
    }

    fun toggleAutoResumeAgents() {
        repository.setAutoResumeAgents(!state.value.autoResumeAgents)
    }

    fun toggleRestoreOnBoot() {
        repository.setRestoreOnBoot(!state.value.restoreOnBoot)
    }

    fun toggleNotifyTabDone() {
        repository.setNotifyTabDone(!state.value.notifyTabDone)
    }

    fun requestOpenSession(session: String) {
        repository.requestOpenSession(session)
    }

    fun consumePendingOpenSession() {
        repository.consumePendingOpenSession()
    }

    fun customizeTab(oldName: String, newName: String, color: TabColor) {
        val clean = newName.trim()
        if (clean == oldName) {
            repository.setTabColor(oldName, color)
            return
        }
        viewModelScope.launch {
            repository.renameTab(oldName, clean).fold(
                onSuccess = { renamed ->
                    repository.setTabColor(renamed, color)
                    repository.publishFeedback(Feedback.TAB_RENAMED, renamed)
                },
                onFailure = { error ->
                    repository.publishFeedback(Feedback.FAILED, error.message)
                },
            )
        }
    }

    fun resumeRestoredAgent(session: String) {
        repository.resumeRestoredAgent(session)
    }

    fun dismissRestoredBanner(session: String) {
        repository.dismissRestoredBanner(session)
    }

    fun toggleIncludePrereleases() {
        repository.setIncludePrereleases(!state.value.update.includePrereleases)
    }

    fun setIncludePrereleases(enabled: Boolean) {
        repository.setIncludePrereleases(enabled)
    }

    fun clearUpdateMessage() {
        repository.clearUpdateMessage()
    }

    fun checkForUpdates(quiet: Boolean = false) {
        viewModelScope.launch { repository.checkForUpdates(quiet = quiet) }
    }

    fun downloadAndInstallUpdate(target: PockdRelease? = null) {
        repository.startAppUpdate(target)
    }

    fun updateDaemon(target: PockdRelease? = null) {
        repository.startDaemonUpdate(target)
    }

    fun updateAll() {
        repository.startUpdateAll()
    }

    fun resizeRootfs(targetMb: Long) {
        viewModelScope.launch {
            repository.resizeRootfs(targetMb).fold(
                onSuccess = { result ->
                    val finalSize = if (result.rootfsImageBytes > 0L) {
                        result.rootfsImageBytes
                    } else {
                        result.rootfsTotalBytes
                    }
                    repository.publishFeedback(
                        Feedback.ROOTFS_RESIZED,
                        formatBytes(finalSize),
                    )
                },
                onFailure = { error ->
                    repository.publishFeedback(Feedback.FAILED, error.message)
                },
            )
        }
    }

    fun openHandoffScan() {
        repository.openHandoffScan()
    }

    fun openHandoffPaste() {
        repository.openHandoffPaste()
    }

    fun closeHandoffScan() {
        repository.closeHandoffScan()
    }

    fun noteHandoffCameraDenied() {
        repository.noteHandoffCameraDenied()
    }

    fun importHandoffPayload(raw: String) {
        repository.importHandoffPayload(raw)
    }

    fun dismissHandoffPreview() {
        repository.dismissHandoffPreview()
    }

    fun dismissHandoffQr() {
        repository.dismissHandoffQr()
    }

    fun dismissHandoffPairing() {
        repository.dismissHandoffPairing()
    }

    fun trustHandoffSender() {
        repository.trustHandoffSender()
    }

    fun forgetHandoffSender(kidHex: String) {
        repository.forgetHandoffSender(kidHex)
    }

    fun markHandoffReviewed() {
        repository.markHandoffReviewed()
    }

    fun selectHandoffTarget(target: String) {
        repository.selectHandoffTarget(target)
    }

    fun selectHandoffAgent(agent: String) {
        repository.selectHandoffAgent(agent)
    }

    fun refreshHandoffSenders() {
        repository.refreshHandoffSenders()
    }

    fun fetchHandoffBundle() {
        viewModelScope.launch {
            repository.fetchHandoffBundle().fold(
                onSuccess = { repository.publishFeedback(Feedback.HANDOFF_IMPORTED) },
                onFailure = { error ->
                    repository.publishFeedback(Feedback.FAILED, error.message)
                },
            )
        }
    }

    fun applyHandoff() {
        viewModelScope.launch {
            repository.applyHandoff().fold(
                onSuccess = { session ->
                    if (session.isNotEmpty()) {
                        repository.publishFeedback(Feedback.HANDOFF_LAUNCHED, session)
                    }
                },
                onFailure = { error ->
                    repository.publishFeedback(Feedback.FAILED, error.message)
                },
            )
        }
    }

    fun refreshUsb() {
        viewModelScope.launch { repository.refreshUsb() }
    }

    fun openUsbDialog() {
        repository.setUsbDialogOpen(true)
        refreshUsb()
    }

    fun closeUsbDialog() {
        repository.setUsbDialogOpen(false)
    }

    fun refreshPhoneControl() {
        viewModelScope.launch { repository.refreshPhoneControl() }
    }

    fun setPhoneControlEnabled(enabled: Boolean, categories: Set<String>? = null) {
        viewModelScope.launch {
            repository.setPhoneControlEnabled(enabled, categories).onFailure { error ->
                repository.publishFeedback(Feedback.FAILED, error.message)
            }
        }
    }

    fun grantPhoneLease(
        categories: Set<String>,
        packages: Set<String>,
        ttlSec: Int = 900,
        maxCalls: Int = 60,
        revokeOnScreenLock: Boolean = true,
        chatScope: JSONObject? = null,
        locationPrecision: String? = null,
    ) {
        viewModelScope.launch {
            repository.grantPhoneLease(
                categories = categories,
                packages = packages,
                ttlSec = ttlSec,
                maxCalls = maxCalls,
                revokeOnScreenLock = revokeOnScreenLock,
                chatScope = chatScope,
                locationPrecision = locationPrecision,
            ).onFailure { error ->
                repository.publishFeedback(Feedback.FAILED, error.message)
            }
        }
    }

    fun revokePhoneLease(id: String?) {
        viewModelScope.launch {
            repository.revokePhoneLease(id).onFailure { error ->
                repository.publishFeedback(Feedback.FAILED, error.message)
            }
        }
    }

    fun killPhoneControl() {
        viewModelScope.launch {
            repository.killPhoneControl().onFailure { error ->
                repository.publishFeedback(Feedback.FAILED, error.message)
            }
        }
    }

    fun approvePhoneRpc(request: PhoneRpcRequestEvent, attestation: JSONObject? = null) {
        viewModelScope.launch {
            repository.approvePhoneRpc(request, isForeground = true, attestation = attestation)
        }
    }

    fun setPhoneApprovalVisible(visible: Boolean) {
        repository.setApprovalActivityVisible(visible)
    }

    fun denyPhoneRpc(request: PhoneRpcRequestEvent) {
        viewModelScope.launch {
            repository.denyPhoneRpc(request, "owner denied request")
        }
    }

    fun grantUsb(device: UsbDeviceSummary) {
        if (UsbStateRules.refusedByLockdown(device, state.value.usb.policy)) {
            repository.publishFeedback(Feedback.USB_LOCKDOWN_REFUSED)
            return
        }
        viewModelScope.launch {
            repository.grantUsb(device).fold(
                onSuccess = { granted ->
                    repository.publishFeedback(Feedback.USB_GRANTED, granted.node)
                },
                onFailure = { error ->
                    if (UsbStateRules.refusedByLockdown(device, state.value.usb.policy)) {
                        repository.publishFeedback(Feedback.USB_LOCKDOWN_REFUSED)
                    } else {
                        repository.publishFeedback(Feedback.FAILED, error.message)
                    }
                },
            )
        }
    }

    fun revokeUsb(id: String) {
        viewModelScope.launch {
            repository.revokeUsb(id).fold(
                onSuccess = { result ->
                    if (result.holders.isEmpty()) {
                        repository.publishFeedback(Feedback.USB_REVOKED)
                    } else {
                        repository.publishFeedback(
                            Feedback.USB_REVOKED_HOLDERS,
                            result.holders.size.toString(),
                        )
                    }
                },
                onFailure = { error -> repository.publishFeedback(Feedback.FAILED, error.message) },
            )
        }
    }

    fun attach(session: String) {
        repository.attachSession(session, controller.currentCols(), controller.currentRows())
    }

    fun refreshKits() {
        viewModelScope.launch { repository.refreshKits() }
    }

    fun launchKit(id: String) {
        val outcome = repository.launchKit(id)
        if (outcome == null) {
            repository.publishFeedback(Feedback.FAILED, id)
        }
    }

    fun minimizeKitInstallToTerminal() {
        repository.minimizeKitInstallToTerminal()
    }

    fun restoreKitInstallDialog() {
        repository.restoreKitInstallDialog()
    }

    fun dismissKitInstall() {
        repository.dismissKitInstall()
    }

    fun cancelKitInstall() {
        repository.cancelKitInstall()
    }

    fun retryKitInstall() {
        repository.retryKitInstall()
    }

    fun fallbackPendingHandoffToShell() {
        repository.fallbackPendingHandoffToShell().onFailure { error ->
            repository.publishFeedback(Feedback.FAILED, error.message)
        }
    }

    fun createQuickTab() {
        repository.createQuickTab()
    }

    fun closeTab(session: String) {
        viewModelScope.launch {
            repository.closeTab(session).onFailure { error ->
                repository.publishFeedback(Feedback.FAILED, error.message)
            }
        }
    }

    fun onSessionExited(session: String) {
        repository.onSessionExited(session)
    }

    fun detach() {
        controller.detach()
    }

    fun onGeometry(cols: Int, rows: Int) {
        controller.resize(cols, rows)
    }

    fun onKeyPayload(payload: ByteArray) {
        repository.noteTabInput()
        controller.scrollToBottom()
        controller.sendBytes(payload)
    }

    fun pasteText(text: String?) {
        val raw = text.orEmpty()
        if (raw.isEmpty()) {
            repository.publishFeedback(Feedback.CLIPBOARD_EMPTY)
            return
        }
        val bracketed = controller.withBuffer { it.bracketedPaste }
        val payload = TerminalInputLogic.formatPastePayload(raw, bracketed) ?: run {
            repository.publishFeedback(Feedback.CLIPBOARD_EMPTY)
            return
        }
        onKeyPayload(payload)
    }

    fun sendVoiceInput(results: List<String>?) {
        val payload = TerminalInputLogic.selectVoicePayload(results) ?: run {
            repository.publishFeedback(Feedback.VOICE_NO_MATCH)
            return
        }
        onKeyPayload(payload)
    }

    fun onVoiceUnavailable() {
        repository.publishFeedback(Feedback.VOICE_UNAVAILABLE)
    }

    fun onSingleTap(visibleRow: Int, col: Int, visibleRows: Int): String? =
        controller.handleSingleTap(visibleRow, col, visibleRows)

    fun currentLineText(visibleRow: Int, visibleRows: Int): String =
        controller.withBuffer { buffer ->
            TerminalInputLogic.extractCurrentLine(buffer, visibleRow, visibleRows)
        }

    fun visibleScreenText(visibleRows: Int): String =
        controller.withBuffer { buffer ->
            TerminalInputLogic.extractVisibleScreen(buffer, visibleRows)
        }

    fun reportCopied(success: Boolean) {
        repository.publishFeedback(if (success) Feedback.COPIED else Feedback.NOTHING_TO_COPY)
    }

    fun onScroll(steps: Int, col: Int = 1, row: Int = 1) {
        controller.scrollBy(steps, col, row)
    }

    fun stepFontSize(delta: Int) {
        repository.setFontSize(state.value.fontSizeSp + delta)
    }

    fun setTerminalTheme(theme: TerminalTheme) {
        repository.setTerminalTheme(theme)
    }

    fun setTerminalCursorStyle(style: TerminalCursorStyle) {
        repository.setTerminalCursorStyle(style)
    }

    fun setTerminalFont(font: TerminalFont) {
        repository.setTerminalFont(font)
    }

    fun toggleSoftKeys() {
        repository.setSoftKeys(!state.value.softKeys)
    }

    fun toggleFullscreen() {
        repository.setFullscreen(!state.value.fullscreen)
    }

    fun clearFeedback() {
        repository.clearFeedback()
    }

    fun isTokenShaped(candidate: String): Boolean = TokenStore.normalize(candidate) != null

    private suspend fun report(success: Feedback, block: suspend () -> Result<Unit>) {
        block().fold(
            onSuccess = { repository.publishFeedback(success) },
            onFailure = { error -> repository.publishFeedback(Feedback.FAILED, error.message) },
        )
    }

    class Factory(private val repository: LinuxRepository) : ViewModelProvider.Factory {
        @Suppress("UNCHECKED_CAST")
        override fun <T : ViewModel> create(modelClass: Class<T>): T =
            LinuxViewModel(repository) as T
    }
}
