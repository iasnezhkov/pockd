// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0
package dev.nonbiri.pockd.ui

import android.app.Activity
import android.content.ActivityNotFoundException
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Intent
import android.os.Build
import android.speech.RecognizerIntent
import android.view.View
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.slideInVertically
import androidx.compose.animation.slideOutVertically
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.ExperimentalFoundationApi
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.combinedClickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.FlowRowScope
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.offset
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.FilterChip
import androidx.compose.material3.FilterChipDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.LocalMinimumInteractiveComponentSize
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.mutableStateMapOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.clipToBounds
import androidx.compose.ui.draw.drawWithContent
import androidx.compose.ui.draw.scale
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.BlendMode
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.CompositingStrategy
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.graphics.lerp
import androidx.compose.ui.graphics.luminance
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.layout.onSizeChanged
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalHapticFeedback
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextDirection
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.IntOffset
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.repeatOnLifecycle
import java.util.Locale
import kotlin.math.roundToInt
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.StateFlow
import dev.nonbiri.pockd.BuildConfig
import dev.nonbiri.pockd.R
import dev.nonbiri.pockd.protocol.DaemonStatus
import dev.nonbiri.pockd.protocol.HandoffSchema
import dev.nonbiri.pockd.protocol.ProtocolFrames
import dev.nonbiri.pockd.protocol.UsbDeviceSummary
import dev.nonbiri.pockd.protocol.UsbInventory
import dev.nonbiri.pockd.service.AgentContext
import dev.nonbiri.pockd.service.BatteryFloor
import dev.nonbiri.pockd.service.Kit
import dev.nonbiri.pockd.service.KitCatalog
import dev.nonbiri.pockd.service.KitEligibility
import dev.nonbiri.pockd.service.KitMethod
import dev.nonbiri.pockd.service.KitInstallPhase
import dev.nonbiri.pockd.service.KitRules
import dev.nonbiri.pockd.service.KitStatus
import dev.nonbiri.pockd.service.BrowserLauncher
import dev.nonbiri.pockd.service.DaemonMode
import dev.nonbiri.pockd.service.Feedback
import dev.nonbiri.pockd.service.GuardTrip
import dev.nonbiri.pockd.service.HandoffNotice
import dev.nonbiri.pockd.service.HandoffReadiness
import dev.nonbiri.pockd.service.KeepAwakeLabels
import dev.nonbiri.pockd.service.KeepAwakeMode
import dev.nonbiri.pockd.service.KeepAwakeTimeout
import dev.nonbiri.pockd.service.LinuxState
import dev.nonbiri.pockd.service.MonotonicClock
import dev.nonbiri.pockd.service.PtySessionController
import dev.nonbiri.pockd.service.PtyState
import dev.nonbiri.pockd.service.RestoredTabBanner
import dev.nonbiri.pockd.service.TabActivity
import dev.nonbiri.pockd.service.TabActivitySignals
import dev.nonbiri.pockd.service.TabActivityState
import dev.nonbiri.pockd.service.TabColor
import dev.nonbiri.pockd.service.UsbStateRules
import dev.nonbiri.pockd.service.WakeLockPolicy
import dev.nonbiri.pockd.service.phone.PhoneKeystoreAttestation
import dev.nonbiri.pockd.service.WorkspaceRestoreRules
import dev.nonbiri.pockd.terminal.QuickKeyStrip
import dev.nonbiri.pockd.terminal.TabShortcut
import dev.nonbiri.pockd.terminal.TerminalCanvas
import dev.nonbiri.pockd.terminal.TerminalCursorStyle
import dev.nonbiri.pockd.terminal.TerminalFont
import dev.nonbiri.pockd.terminal.TerminalTheme
import dev.nonbiri.pockd.terminal.renderTerminal

internal fun formatUptime(totalSeconds: Long): String {
    val safe = totalSeconds.coerceAtLeast(0L)
    val days = safe / 86400L
    val hours = (safe % 86400L) / 3600L
    val minutes = (safe % 3600L) / 60L
    val seconds = safe % 60L
    return when {
        days > 0L -> String.format(Locale.US, "%dd %dh", days, hours)
        hours > 0L -> String.format(Locale.US, "%dh %02dm", hours, minutes)
        minutes > 0L -> String.format(Locale.US, "%dm %02ds", minutes, seconds)
        else -> String.format(Locale.US, "%ds", seconds)
    }
}

internal fun formatDistroLabel(raw: String): String {
    val clean = raw.trim()
    if (clean.isEmpty()) {
        return "Linux"
    }
    return clean.replaceFirstChar { ch ->
        if (ch.isLowerCase()) ch.titlecase(Locale.US) else ch.toString()
    }
}

internal fun formatBytes(bytes: Long): String {
    if (bytes < 0L) {
        return "—"
    }
    val gib = 1024.0 * 1024.0 * 1024.0
    val mib = 1024.0 * 1024.0
    return when {
        bytes >= 1024L * 1024L * 1024L -> String.format(Locale.US, "%.1f GB", bytes.toDouble() / gib)
        bytes >= 1024L * 1024L -> String.format(Locale.US, "%.0f MB", bytes.toDouble() / mib)
        bytes >= 1024L -> String.format(Locale.US, "%d KB", bytes / 1024L)
        else -> String.format(Locale.US, "%d B", bytes)
    }
}

internal fun isRootfsLowSpace(status: DaemonStatus): Boolean =
    status.rootfsTotalBytes > 0L &&
        status.rootfsFreeBytes >= 0L &&
        status.rootfsFreeBytes * 10L < status.rootfsTotalBytes

internal data class ExpandOption(val addGb: Int, val targetMb: Long)

internal fun computeExpandOptions(currentBytes: Long, dataFreeBytes: Long): List<ExpandOption> {
    if (currentBytes <= 0L) {
        return emptyList()
    }
    val currentMb = (currentBytes + 1048575L) / 1048576L
    val out = mutableListOf<ExpandOption>()
    for (addGb in listOf(1, 2, 4, 8)) {
        val targetMb = currentMb + addGb * 1024L
        if (targetMb > ProtocolFrames.MAX_RESIZE_MB) {
            continue
        }
        val deltaBytes = targetMb * 1048576L - currentBytes
        if (dataFreeBytes >= 0L && deltaBytes + RESIZE_RESERVE_BYTES > dataFreeBytes) {
            continue
        }
        out.add(ExpandOption(addGb = addGb, targetMb = targetMb))
    }
    return out
}

internal enum class ControlsTab {
    CONTAINER,
    TERMINAL,
    SYSTEM,
}

internal fun formatUsbDeviceTitle(device: UsbDeviceSummary): String = when {
    device.product.isNotBlank() -> device.product
    device.vendor.isNotBlank() -> device.vendor
    else -> "${device.vendorId}:${device.productId}"
}

internal fun formatUsbSubtitle(device: UsbDeviceSummary): String {
    val firstTty = device.ttys.firstOrNull()?.name
    return if (firstTty != null) {
        "$firstTty \u00b7 ${device.vendorId}:${device.productId}"
    } else {
        "${device.vendorId}:${device.productId} \u00b7 bus\u00A0${device.bus}:${device.device}"
    }
}

internal fun containerTabFixedHeightDp(state: LinuxState): Int {
    var total = CONTROLS_TOP_BAR_HEIGHT_DP + CONTROLS_TABS_BLOCK_HEIGHT_DP +
        CONTAINER_CARD_HEIGHT_DP + KITS_CARD_HEIGHT_DP + HANDOFF_CARD_HEIGHT_DP +
        SUDO_CARD_HEIGHT_DP + CONTAINER_TAB_PADDING_DP
    if (state.status.rootfsTotalBytes > 0L || state.status.rootfsImageBytes > 0L ||
        state.status.dataFreeBytes >= 0L
    ) {
        total += STORAGE_CARD_HEIGHT_DP
    }
    if (state.usb.supported) {
        total += USB_CARD_HEIGHT_DP
        if (state.usb.grants.isNotEmpty()) {
            total += USB_CHIP_ROW_HEIGHT_DP
        }
    }
    return total
}

internal fun defaultControlsTab(state: LinuxState, openPairing: Boolean): ControlsTab =
    if (openPairing || !state.paired || state.daemonUpgradeRequired) {
        ControlsTab.SYSTEM
    } else {
        ControlsTab.CONTAINER
    }

@Composable
fun LinuxScreen(viewModel: LinuxViewModel) {
    val state by viewModel.state.collectAsStateWithLifecycle()
    val ptyState by viewModel.ptyState.collectAsStateWithLifecycle()
    val session by viewModel.session.collectAsStateWithLifecycle()
    val tabActivity by viewModel.tabActivity.collectAsStateWithLifecycle()
    val foreground by viewModel.foreground.collectAsStateWithLifecycle()

    var controlsOpen by remember { mutableStateOf(false) }
    var kitsOpen by remember { mutableStateOf(false) }
    var selectedTab by rememberSaveable { mutableStateOf(ControlsTab.CONTAINER) }
    var expandPairingOnOpen by remember { mutableStateOf(false) }
    var sessionDialogOpen by remember { mutableStateOf(false) }
    var customizingTab by remember { mutableStateOf<String?>(null) }
    var contextDialogOpen by remember { mutableStateOf(false) }
    var resizeDialogOpen by remember { mutableStateOf(false) }
    var usbDialogOpen by remember { mutableStateOf(false) }
    var phoneControlDialogOpen by remember { mutableStateOf(false) }
    var sendersDialogOpen by remember { mutableStateOf(false) }
    var terminalMenuOpen by remember { mutableStateOf(false) }
    var terminalMenuAnchorX by remember { mutableIntStateOf(0) }
    var terminalMenuAnchorY by remember { mutableIntStateOf(0) }
    var terminalMenuRow by remember { mutableIntStateOf(0) }
    var terminalMenuVisibleRows by remember { mutableIntStateOf(0) }
    var stickyCtrl by remember { mutableStateOf(false) }
    var stickyAlt by remember { mutableStateOf(false) }
    var focusTicket by remember { mutableIntStateOf(0) }
    val context = LocalContext.current
    val hostView = LocalView.current
    val pasteFromClipboard: () -> Unit = {
        val text = runCatching {
            val clipboard = context.getSystemService(ClipboardManager::class.java)
            clipboard?.primaryClip?.takeIf { it.itemCount > 0 }
                ?.getItemAt(0)?.coerceToText(context)?.toString()
        }.getOrNull()
        viewModel.pasteText(text)
    }
    val copyTextToClipboard: (String) -> Unit = { text ->
        if (text.isEmpty()) {
            viewModel.reportCopied(false)
        } else {
            val copied = runCatching {
                val clipboard = context.getSystemService(ClipboardManager::class.java) ?: return@runCatching false
                clipboard.setPrimaryClip(ClipData.newPlainText(CLIPBOARD_LABEL, text))
                true
            }.getOrDefault(false)
            viewModel.reportCopied(copied)
        }
    }
    val voiceLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.StartActivityForResult(),
    ) { result ->
        if (result.resultCode == Activity.RESULT_OK) {
            val matches = result.data?.getStringArrayListExtra(RecognizerIntent.EXTRA_RESULTS)
            viewModel.sendVoiceInput(matches)
        }
        focusTicket += 1
    }
    val voicePrompt = stringResource(R.string.voice_prompt)
    val launchVoiceInput: () -> Unit = {
        val intent = Intent(RecognizerIntent.ACTION_RECOGNIZE_SPEECH).apply {
            putExtra(
                RecognizerIntent.EXTRA_LANGUAGE_MODEL,
                RecognizerIntent.LANGUAGE_MODEL_FREE_FORM,
            )
            putExtra(RecognizerIntent.EXTRA_PROMPT, voicePrompt)
            putExtra(RecognizerIntent.EXTRA_MAX_RESULTS, 1)
        }
        try {
            voiceLauncher.launch(intent)
        } catch (_: ActivityNotFoundException) {
            viewModel.onVoiceUnavailable()
            focusTicket += 1
        } catch (_: SecurityException) {
            viewModel.onVoiceUnavailable()
            focusTicket += 1
        }
    }

    val openControls: (Boolean) -> Unit = { openPairing ->
        expandPairingOnOpen = openPairing
        selectedTab = defaultControlsTab(state, openPairing)
        controlsOpen = true
    }

    LaunchedEffect(controlsOpen) {
        if (controlsOpen) {
            delay(CONTROLS_REFRESH_DELAY_MS)
            viewModel.refresh()
        }
    }

    LaunchedEffect(hostView, controlsOpen) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.VANILLA_ICE_CREAM) {
            hostView.requestedFrameRate = if (controlsOpen) {
                View.REQUESTED_FRAME_RATE_CATEGORY_HIGH
            } else {
                View.REQUESTED_FRAME_RATE_CATEGORY_DEFAULT
            }
            hostView.invalidate()
        }
    }

    val keepScreenOn = WakeLockPolicy.screenAwakeDesired(state)
    DisposableEffect(hostView, keepScreenOn) {
        hostView.keepScreenOn = keepScreenOn
        onDispose {
            hostView.keepScreenOn = false
        }
    }

    LaunchedEffect(
        state.paired,
        state.reachable,
        state.status.state,
        state.restoringWorkspace,
        state.restoredActiveTab,
        state.pendingOpenSession,
    ) {
        val ready = state.paired && state.reachable && state.status.isRunning &&
            !state.restoringWorkspace && state.pendingOpenSession == null
        val idle = ptyState is PtyState.Detached || ptyState is PtyState.Failed ||
            ptyState is PtyState.Exited
        if (ready && idle) {
            val target = state.restoredActiveTab?.takeIf { it in state.tabs }
                ?: session.takeIf { it in state.tabs }
                ?: state.tabs.firstOrNull()
                ?: PtySessionController.DEFAULT_SESSION
            viewModel.attach(target)
        }
    }

    LaunchedEffect(ptyState) {
        val exited = ptyState as? PtyState.Exited ?: return@LaunchedEffect
        if (exited.code == 0 && state.tabs.size > 1) {
            viewModel.onSessionExited(exited.session)
        }
    }

    LaunchedEffect(
        state.pendingOpenSession,
        state.reachable,
        state.status.isRunning,
        state.restoringWorkspace,
        state.tabs,
        state.sessions,
    ) {
        val target = state.pendingOpenSession ?: return@LaunchedEffect
        if (!state.reachable || state.restoringWorkspace) {
            return@LaunchedEffect
        }
        if (!state.status.isRunning) {
            viewModel.consumePendingOpenSession()
            return@LaunchedEffect
        }
        if (state.tabs.contains(target)) {
            controlsOpen = false
            kitsOpen = false
            viewModel.attach(target)
            viewModel.consumePendingOpenSession()
            focusTicket += 1
        } else if (state.sessions.isNotEmpty()) {
            viewModel.consumePendingOpenSession()
        }
    }

    LaunchedEffect(
        controlsOpen,
        kitsOpen,
        sessionDialogOpen,
        customizingTab,
        contextDialogOpen,
        resizeDialogOpen,
        usbDialogOpen,
        phoneControlDialogOpen,
        state.pendingPhoneApprovals.isNotEmpty(),
        sendersDialogOpen,
        terminalMenuOpen,
        state.handoff.scanOpen,
        state.handoff.pasteOpen,
        state.handoff.preview,
        state.handoff.qr,
        state.handoff.pairing,
        state.kitInstall?.minimized,
        state.kitInstall != null,
    ) {
        if (!controlsOpen && !kitsOpen && !sessionDialogOpen && customizingTab == null &&
            !contextDialogOpen &&
            !resizeDialogOpen && !usbDialogOpen && !phoneControlDialogOpen &&
            state.pendingPhoneApprovals.isEmpty() && !sendersDialogOpen && !terminalMenuOpen &&
            !state.handoff.scanOpen && !state.handoff.pasteOpen &&
            state.handoff.preview == null && state.handoff.qr == null &&
            state.handoff.pairing == null &&
            state.kitInstall?.minimized != false
        ) {
            focusTicket += 1
        }
    }

    Box(modifier = Modifier.fillMaxSize()) {
        Column(
            modifier = Modifier
                .fillMaxSize()
                .background(MaterialTheme.colorScheme.surface),
        ) {
            TopStatusBar(
                state = state,
                activeSession = session,
                activity = tabActivity,
                foreground = foreground,
                onSelectTab = { name ->
                    if (name != session || ptyState !is PtyState.Attached) {
                        viewModel.attach(name)
                    }
                    focusTicket += 1
                },
                onNewTab = {
                    viewModel.createQuickTab()
                    focusTicket += 1
                },
                onCloseTab = { name ->
                    viewModel.closeTab(name)
                    focusTicket += 1
                },
                onCustomizeTab = { name ->
                    customizingTab = name
                },
                onCycleKeepAwake = viewModel::cycleKeepAwakeMode,
                onToggleSoftKeys = viewModel::toggleSoftKeys,
                onScanHandoff = viewModel::openHandoffScan,
                onOpenControls = { openControls(false) },
            )
            HorizontalDivider(thickness = 1.dp, color = MaterialTheme.colorScheme.outlineVariant)
            val minimizedInstall = state.kitInstall?.takeIf { it.minimized }
            LaunchedEffect(
                minimizedInstall?.kitId,
                minimizedInstall?.phase,
                minimizedInstall?.pendingHandoff,
            ) {
                if (minimizedInstall != null &&
                    minimizedInstall.phase == KitInstallPhase.DONE &&
                    minimizedInstall.pendingHandoff == null
                ) {
                    delay(4_000L)
                    viewModel.dismissKitInstall()
                }
            }
            minimizedInstall?.let { barInstall ->
                KitInstallMiniBar(
                    install = barInstall,
                    onRestore = viewModel::restoreKitInstallDialog,
                    onDismiss = viewModel::dismissKitInstall,
                )
            }
            if (state.status.isRunning) {
                state.restoredBanners[session]?.let { banner ->
                    RestoredAgentBanner(
                        banner = banner,
                        onResume = {
                            viewModel.resumeRestoredAgent(banner.session)
                            focusTicket += 1
                        },
                        onDismiss = {
                            viewModel.dismissRestoredBanner(banner.session)
                            focusTicket += 1
                        },
                    )
                }
            }
            val terminalInteractive = !controlsOpen && !kitsOpen && !sessionDialogOpen &&
                customizingTab == null && !contextDialogOpen && !resizeDialogOpen &&
                !usbDialogOpen && !sendersDialogOpen && !terminalMenuOpen &&
                !state.handoff.scanOpen && !state.handoff.pasteOpen &&
                state.handoff.preview == null && state.handoff.qr == null &&
                state.handoff.pairing == null && state.kitInstall?.minimized != false
            Box(modifier = Modifier.fillMaxWidth().weight(1f)) {
                TerminalPane(
                    state = state,
                    ptyState = ptyState,
                    revisionFlow = viewModel.revision,
                    controller = viewModel.controller,
                    stickyCtrl = stickyCtrl,
                    stickyAlt = stickyAlt,
                    interactive = terminalInteractive,
                    focusTicket = focusTicket,
                    onGeometry = viewModel::onGeometry,
                    onKeyPayload = viewModel::onKeyPayload,
                    onScroll = viewModel::onScroll,
                    onStickyConsumed = {
                        stickyCtrl = false
                        stickyAlt = false
                    },
                    onPaste = pasteFromClipboard,
                    onLongPress = { xPx, yPx, visibleRow, visibleRows ->
                        terminalMenuAnchorX = xPx.roundToInt().coerceAtLeast(0)
                        terminalMenuAnchorY = yPx.roundToInt().coerceAtLeast(0)
                        terminalMenuRow = visibleRow
                        terminalMenuVisibleRows = visibleRows
                        terminalMenuOpen = true
                    },
                    onSingleTap = { visibleRow, col, visibleRows ->
                        val url = viewModel.onSingleTap(visibleRow, col, visibleRows)
                        if (url != null) {
                            BrowserLauncher.launch(context, url, foreground = true)
                            true
                        } else {
                            false
                        }
                    },
                    onTabShortcut = { shortcut ->
                        if (state.status.isRunning) {
                            when (shortcut) {
                                is TabShortcut.SelectIndex -> {
                                    state.tabs.getOrNull(shortcut.index)?.let { target ->
                                        if (target != session || ptyState !is PtyState.Attached) {
                                            viewModel.attach(target)
                                        }
                                    }
                                }

                                TabShortcut.NewTab -> viewModel.createQuickTab()

                                TabShortcut.PreviousTab -> {
                                    if (state.tabs.size > 1) {
                                        val index = state.tabs.indexOf(session).coerceAtLeast(0)
                                        val prev = state.tabs[(index - 1 + state.tabs.size) % state.tabs.size]
                                        viewModel.attach(prev)
                                    }
                                }

                                TabShortcut.NextTab -> {
                                    if (state.tabs.size > 1) {
                                        val index = state.tabs.indexOf(session).coerceAtLeast(0)
                                        val next = state.tabs[(index + 1) % state.tabs.size]
                                        viewModel.attach(next)
                                    }
                                }
                            }
                            focusTicket += 1
                        }
                    },
                    onStart = viewModel::startContainer,
                    onRetry = { viewModel.refresh(syncService = true) },
                    onReconnect = { viewModel.attach(session) },
                    onOpenPairing = { openControls(true) },
                )
                Box(
                    modifier = Modifier.offset {
                        IntOffset(terminalMenuAnchorX, terminalMenuAnchorY)
                    },
                ) {
                    DropdownMenu(
                        expanded = terminalMenuOpen,
                        onDismissRequest = { terminalMenuOpen = false },
                        shape = RoundedCornerShape(14.dp),
                        containerColor = MaterialTheme.colorScheme.surfaceContainerHigh,
                        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
                    ) {
                        DropdownMenuItem(
                            text = { Text(text = stringResource(R.string.action_paste)) },
                            onClick = {
                                terminalMenuOpen = false
                                pasteFromClipboard()
                                focusTicket += 1
                            },
                        )
                        DropdownMenuItem(
                            text = { Text(text = stringResource(R.string.action_copy_line)) },
                            onClick = {
                                terminalMenuOpen = false
                                copyTextToClipboard(
                                    viewModel.currentLineText(terminalMenuRow, terminalMenuVisibleRows),
                                )
                                focusTicket += 1
                            },
                        )
                        DropdownMenuItem(
                            text = { Text(text = stringResource(R.string.action_copy_screen)) },
                            onClick = {
                                terminalMenuOpen = false
                                copyTextToClipboard(
                                    viewModel.visibleScreenText(terminalMenuVisibleRows),
                                )
                                focusTicket += 1
                            },
                        )
                    }
                }
            }
            if (state.softKeys && state.status.isRunning) {
                HorizontalDivider(thickness = 1.dp, color = MaterialTheme.colorScheme.outlineVariant)
                QuickKeyStrip(
                    ctrlActive = stickyCtrl,
                    appCursorKeys = { viewModel.controller.withBuffer { it.applicationCursorKeys } },
                    modifier = Modifier.padding(horizontal = 6.dp, vertical = 5.dp),
                    onToggleCtrl = { stickyCtrl = !stickyCtrl },
                    onPayload = viewModel::onKeyPayload,
                    onVoiceInput = launchVoiceInput,
                    onPaste = pasteFromClipboard,
                    onKeyTapped = {
                        stickyCtrl = false
                        stickyAlt = false
                        focusTicket += 1
                    },
                )
            }
        }

        BackHandler(enabled = controlsOpen) {
            controlsOpen = false
        }
        AnimatedVisibility(
            visible = controlsOpen,
            enter = fadeIn(animationSpec = tween(CONTROLS_ENTER_MS)) +
                slideInVertically(animationSpec = tween(CONTROLS_ENTER_MS)) { it / 16 },
            exit = fadeOut(animationSpec = tween(CONTROLS_EXIT_MS)) +
                slideOutVertically(animationSpec = tween(CONTROLS_EXIT_MS)) { it / 16 },
            modifier = Modifier.fillMaxSize(),
        ) {
            Surface(
                color = MaterialTheme.colorScheme.surface,
                contentColor = MaterialTheme.colorScheme.onSurface,
                modifier = Modifier.fillMaxSize(),
            ) {
                ControlsScreen(
                    state = state,
                    selectedTab = selectedTab,
                    onSelectTab = { selectedTab = it },
                    initiallyExpandPairing = expandPairingOnOpen || !state.paired,
                    viewModel = viewModel,
                    onNewSession = { sessionDialogOpen = true },
                    onEditContext = { contextDialogOpen = true },
                    onOpenResize = { resizeDialogOpen = true },
                    onOpenKits = { kitsOpen = true },
                    onOpenUsb = {
                        usbDialogOpen = true
                        viewModel.openUsbDialog()
                    },
                    onOpenPhoneControl = {
                        phoneControlDialogOpen = true
                        viewModel.refreshPhoneControl()
                    },
                    onOpenSenders = {
                        sendersDialogOpen = true
                        viewModel.refreshHandoffSenders()
                    },
                    onClose = { controlsOpen = false },
                )
            }
        }

        BackHandler(enabled = kitsOpen) {
            kitsOpen = false
        }
        AnimatedVisibility(
            visible = kitsOpen,
            enter = fadeIn(animationSpec = tween(CONTROLS_ENTER_MS)) +
                slideInVertically(animationSpec = tween(CONTROLS_ENTER_MS)) { it / 16 },
            exit = fadeOut(animationSpec = tween(CONTROLS_EXIT_MS)) +
                slideOutVertically(animationSpec = tween(CONTROLS_EXIT_MS)) { it / 16 },
            modifier = Modifier.fillMaxSize(),
        ) {
            Surface(
                color = MaterialTheme.colorScheme.surface,
                contentColor = MaterialTheme.colorScheme.onSurface,
                modifier = Modifier.fillMaxSize(),
            ) {
                KitsScreen(
                    state = state,
                    viewModel = viewModel,
                    onEditContext = { contextDialogOpen = true },
                    onClose = { kitsOpen = false },
                    onLaunch = { id ->
                        kitsOpen = false
                        controlsOpen = false
                        viewModel.launchKit(id)
                        focusTicket += 1
                    },
                )
            }
        }

        FeedbackOverlay(
            feedback = state.feedback,
            detail = state.feedbackDetail,
            onConsumed = viewModel::clearFeedback,
            modifier = Modifier
                .align(Alignment.BottomCenter)
                .navigationBarsPadding(),
        )
    }

    if (sessionDialogOpen) {
        NewSessionDialog(
            onDismiss = { sessionDialogOpen = false },
            onConfirm = { name ->
                sessionDialogOpen = false
                controlsOpen = false
                viewModel.attach(name)
            },
        )
    }

    if (contextDialogOpen) {
        AgentContextDialog(
            initialIncludeSystem = state.includeSystemContext,
            initialUserPrompt = state.userContext,
            onDismiss = { contextDialogOpen = false },
            onSave = { includeSystem, userPrompt ->
                contextDialogOpen = false
                viewModel.saveAgentContext(includeSystem, userPrompt)
            },
        )
    }

    if (usbDialogOpen) {
        UsbDevicesDialog(
            state = state,
            onDismiss = {
                usbDialogOpen = false
                viewModel.closeUsbDialog()
            },
            onRefresh = viewModel::refreshUsb,
            onGrant = viewModel::grantUsb,
            onRevoke = viewModel::revokeUsb,
        )
    }

    if (phoneControlDialogOpen) {
        PhoneControlDialog(
            status = state.phoneControl,
            auditTail = state.phoneAuditTail,
            onDismiss = { phoneControlDialogOpen = false },
            onRefresh = viewModel::refreshPhoneControl,
            onToggleEnabled = viewModel::setPhoneControlEnabled,
            onGrantLease = viewModel::grantPhoneLease,
            onRevokeLease = viewModel::revokePhoneLease,
            onKillAll = viewModel::killPhoneControl,
        )
    }

    val activePhoneApproval = state.pendingPhoneApprovals.firstOrNull()
    if (activePhoneApproval != null) {
        var biometricError by remember(activePhoneApproval.id) { mutableStateOf<String?>(null) }
        DisposableEffect(activePhoneApproval.id) {
            viewModel.setPhoneApprovalVisible(true)
            onDispose { viewModel.setPhoneApprovalVisible(false) }
        }
        PhoneApprovalDialog(
            request = activePhoneApproval,
            biometricError = biometricError,
            onApprove = {
                biometricError = null
                if (activePhoneApproval.requiresBiometric) {
                    PhoneKeystoreAttestation.authenticateAndSign(
                        context = context,
                        request = activePhoneApproval,
                        onSuccess = { att -> viewModel.approvePhoneRpc(activePhoneApproval, att) },
                        onError = { err -> biometricError = err },
                    )
                } else {
                    viewModel.approvePhoneRpc(activePhoneApproval)
                }
            },
            onDeny = { viewModel.denyPhoneRpc(activePhoneApproval) },
            onKillAll = viewModel::killPhoneControl,
        )
    }

    if (state.handoff.scanOpen) {
        HandoffScanDialog(
            onDismiss = viewModel::closeHandoffScan,
            onPayload = viewModel::importHandoffPayload,
            onPasteInstead = viewModel::openHandoffPaste,
            onCameraDenied = viewModel::noteHandoffCameraDenied,
        )
    }

    if (state.handoff.pasteOpen) {
        HandoffPasteDialog(
            errorMessage = state.handoff.message,
            onDismiss = viewModel::closeHandoffScan,
            onImport = viewModel::importHandoffPayload,
        )
    }

    LaunchedEffect(state.handoff.preview != null, state.status.isRunning) {
        if (state.handoff.preview != null &&
            state.status.isRunning &&
            state.kits == null &&
            !state.kitsRefreshing &&
            state.kitsMessage == null
        ) {
            viewModel.refreshKits()
        }
    }

    state.handoff.preview?.let { preview ->
        val envStatus = HandoffReadiness.evaluate(
            status = state.status,
            probe = state.kits,
            kitsRefreshing = state.kitsRefreshing,
            kitsMessage = state.kitsMessage,
            agent = preview.agent,
        )
        HandoffPreviewDialog(
            preview = preview,
            stage = state.handoff.stage,
            envStatus = envStatus,
            probe = state.kits,
            errorMessage = state.handoff.message,
            onDismiss = viewModel::dismissHandoffPreview,
            onReview = viewModel::markHandoffReviewed,
            onSelectTarget = viewModel::selectHandoffTarget,
            onSelectAgent = viewModel::selectHandoffAgent,
            onFetch = viewModel::fetchHandoffBundle,
            onOpenUpdates = {
                viewModel.dismissHandoffPreview()
                selectedTab = ControlsTab.SYSTEM
                controlsOpen = true
            },
            onRetryProbe = viewModel::refreshKits,
            onApply = {
                controlsOpen = false
                viewModel.applyHandoff()
            },
        )
    }

    state.kitInstall?.takeIf { !it.minimized }?.let { install ->
        KitInstallDialog(
            install = install,
            onMinimizeToTerminal = {
                viewModel.minimizeKitInstallToTerminal()
                focusTicket += 1
            },
            onCancel = viewModel::cancelKitInstall,
            onRetry = viewModel::retryKitInstall,
            onFallbackToShell = {
                viewModel.fallbackPendingHandoffToShell()
                focusTicket += 1
            },
            onDismiss = {
                viewModel.dismissKitInstall()
                focusTicket += 1
            },
        )
    }

    state.handoff.qr?.let { request ->
        HandoffQrDialog(request = request, onDismiss = viewModel::dismissHandoffQr)
    }

    state.handoff.pairing?.let { offer ->
        HandoffPairingDialog(
            offer = offer,
            onDismiss = viewModel::dismissHandoffPairing,
            onTrust = viewModel::trustHandoffSender,
        )
    }

    if (sendersDialogOpen) {
        HandoffSendersDialog(
            senders = state.handoff.senders,
            onDismiss = { sendersDialogOpen = false },
            onForget = viewModel::forgetHandoffSender,
            onScanPair = {
                sendersDialogOpen = false
                viewModel.openHandoffScan()
            },
        )
    }

    customizingTab?.let { tabName ->
        CustomizeTabDialog(
            initialName = tabName,
            initialColor = state.tabColors[tabName] ?: TabColor.DEFAULT,
            existingTabs = state.tabs,
            onDismiss = { customizingTab = null },
            onSave = { newName, color ->
                customizingTab = null
                viewModel.customizeTab(tabName, newName, color)
            },
        )
    }

    if (resizeDialogOpen) {
        ResizeRootfsDialog(
            state = state,
            onDismiss = { resizeDialogOpen = false },
            onStopContainer = {
                resizeDialogOpen = false
                viewModel.stopContainer()
            },
            onConfirmExpand = { targetMb ->
                resizeDialogOpen = false
                viewModel.resizeRootfs(targetMb)
            },
        )
    }
}

@Composable
private fun TopStatusBar(
    state: LinuxState,
    activeSession: String,
    activity: Map<String, TabActivitySignals>,
    foreground: Boolean,
    onSelectTab: (String) -> Unit,
    onNewTab: () -> Unit,
    onCloseTab: (String) -> Unit,
    onCustomizeTab: (String) -> Unit,
    onCycleKeepAwake: () -> Unit,
    onToggleSoftKeys: () -> Unit,
    onScanHandoff: () -> Unit,
    onOpenControls: () -> Unit,
) {
    val colors = MaterialTheme.colorScheme
    val running = state.paired && state.reachable && state.status.isRunning
    var nowMs by remember { mutableLongStateOf(MonotonicClock.nowMs()) }
    LaunchedEffect(foreground, running) {
        while (foreground && running) {
            nowMs = MonotonicClock.nowMs()
            delay(TAB_ACTIVITY_TICK_MS)
        }
    }
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .height(TOP_BAR_HEIGHT)
            .padding(start = 6.dp, end = 2.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        if (running) {
            val stripScroll = rememberScrollState()
            val pillWidths = remember { mutableStateMapOf<String, Int>() }
            val pillGapPx = with(LocalDensity.current) { TAB_PILL_GAP.roundToPx() }
            LaunchedEffect(activeSession, state.tabs, stripScroll.maxValue, pillWidths.toMap()) {
                val target = tabStripScrollTarget(
                    widths = state.tabs.map { pillWidths[it] ?: 0 },
                    gapPx = pillGapPx,
                    index = state.tabs.indexOf(activeSession),
                    maxValue = stripScroll.maxValue,
                )
                if (target >= 0 && target != stripScroll.value) {
                    stripScroll.animateScrollTo(target)
                }
            }
            Row(
                modifier = Modifier
                    .weight(1f)
                    .clipToBounds()
                    .graphicsLayer(compositingStrategy = CompositingStrategy.Offscreen)
                    .drawWithContent {
                        drawContent()
                        if (size.width > 0f) {
                            val fadeWidth = TAB_STRIP_FADE_WIDTH.toPx().coerceAtMost(size.width * 0.22f)
                            if (stripScroll.canScrollBackward) {
                                drawRect(
                                    brush = Brush.horizontalGradient(
                                        colors = listOf(Color.Transparent, Color.Black),
                                        startX = 0f,
                                        endX = fadeWidth,
                                    ),
                                    topLeft = Offset.Zero,
                                    size = Size(fadeWidth, size.height),
                                    blendMode = BlendMode.DstIn,
                                )
                            }
                            if (stripScroll.canScrollForward) {
                                drawRect(
                                    brush = Brush.horizontalGradient(
                                        colors = listOf(Color.Black, Color.Transparent),
                                        startX = size.width - fadeWidth,
                                        endX = size.width,
                                    ),
                                    topLeft = Offset(size.width - fadeWidth, 0f),
                                    size = Size(fadeWidth, size.height),
                                    blendMode = BlendMode.DstIn,
                                )
                            }
                        }
                    }
                    .horizontalScroll(stripScroll)
                    .padding(end = 4.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(TAB_PILL_GAP),
            ) {
                state.tabs.forEach { tabName ->
                    val selected = tabName == activeSession
                    TabChip(
                        name = tabName,
                        selected = selected,
                        showClose = selected && state.tabs.size > 1,
                        tabColor = state.tabColors[tabName] ?: TabColor.DEFAULT,
                        activity = TabActivityState.classify(
                            activity[tabName] ?: TabActivitySignals(),
                            nowMs,
                        ),
                        pulsing = foreground,
                        onSelect = { onSelectTab(tabName) },
                        onClose = { onCloseTab(tabName) },
                        onCustomize = { onCustomizeTab(tabName) },
                        modifier = Modifier.onSizeChanged { size ->
                            pillWidths[tabName] = size.width
                        },
                    )
                }
            }
            Box(
                modifier = Modifier
                    .size(TAB_ADD_SIZE)
                    .clip(CircleShape)
                    .clickable(onClick = onNewTab),
                contentAlignment = Alignment.Center,
            ) {
                Icon(
                    painter = painterResource(R.drawable.ic_plus),
                    contentDescription = stringResource(R.string.cd_new_tab),
                    tint = colors.onSurfaceVariant,
                    modifier = Modifier.size(14.dp),
                )
            }
            Box(
                modifier = Modifier
                    .padding(horizontal = 2.dp)
                    .width(1.dp)
                    .height(16.dp)
                    .background(colors.outlineVariant.copy(alpha = 0.7f)),
            )
            KeepAwakeTopBarToggle(
                mode = WakeLockPolicy.mode(state),
                enabled = !state.busy,
                onClick = onCycleKeepAwake,
            )
            TopBarIconToggle(
                iconRes = R.drawable.ic_keyboard,
                contentDescription = stringResource(R.string.cd_quick_keys),
                active = state.softKeys,
                onClick = onToggleSoftKeys,
            )
            TopBarIconToggle(
                iconRes = R.drawable.ic_qr,
                contentDescription = stringResource(R.string.cd_scan_handoff),
                active = state.handoff.busy,
                enabled = !state.busy && !state.handoff.busy,
                onClick = onScanHandoff,
            )
        } else {
            StatusPill(state = state, onClick = onOpenControls)
            Spacer(modifier = Modifier.weight(1f))
        }
        val alertDotColor = when {
            !state.paired || state.daemonUpgradeRequired ||
                state.status.fsckStatus == "failed" || isRootfsLowSpace(state.status) -> colors.error
            state.usb.grants.isNotEmpty() || state.update.appUpdateAvailable ||
                state.update.daemonUpdateAvailable || KitRules.updateAvailable(state.kits) -> colors.primary
            state.status.fsckStatus == "repaired" -> colors.tertiary
            else -> null
        }
        IconButton(onClick = onOpenControls, modifier = Modifier.size(ICON_BUTTON_SIZE)) {
            Box(contentAlignment = Alignment.Center) {
                Icon(
                    painter = painterResource(R.drawable.ic_tune),
                    contentDescription = stringResource(R.string.cd_controls),
                    tint = colors.onSurfaceVariant,
                    modifier = Modifier.size(ICON_SIZE),
                )
                if (alertDotColor != null) {
                    Box(
                        modifier = Modifier
                            .align(Alignment.TopEnd)
                            .offset(x = 3.dp, y = (-2).dp)
                            .size(5.dp)
                            .clip(CircleShape)
                            .background(alertDotColor),
                    )
                }
            }
        }
    }
}

internal fun tabStripScrollTarget(
    widths: List<Int>,
    gapPx: Int,
    index: Int,
    maxValue: Int,
): Int {
    if (index < 0 || index >= widths.size || maxValue <= 0) {
        return -1
    }
    if (widths.any { it <= 0 }) {
        return -1
    }
    var offset = 0
    for (position in 0 until index) {
        offset += widths[position] + gapPx
    }
    return offset.coerceIn(0, maxValue)
}

@OptIn(ExperimentalFoundationApi::class)
@Composable
private fun TabChip(
    name: String,
    selected: Boolean,
    showClose: Boolean,
    tabColor: TabColor,
    activity: TabActivity,
    pulsing: Boolean,
    onSelect: () -> Unit,
    onClose: () -> Unit,
    onCustomize: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val colors = MaterialTheme.colorScheme
    val haptic = LocalHapticFeedback.current
    val isLight = colors.surface.luminance() > 0.5f
    val pillBase = colors.surfaceContainer
    val customAccent = if (tabColor == TabColor.DEFAULT) null else Color(tabColor.accentArgb)
    val pillColor = when {
        customAccent != null && selected -> lerp(pillBase, customAccent, if (isLight) 0.24f else 0.22f)
        customAccent != null -> lerp(pillBase, customAccent, if (isLight) 0.14f else 0.11f)
            .copy(alpha = if (isLight) 0.92f else 0.78f)
        selected -> lerp(pillBase, colors.primary, if (isLight) 0.20f else TAB_PILL_TINT)
        else -> pillBase.copy(alpha = if (isLight) 0.85f else TAB_PILL_IDLE_ALPHA)
    }
    val borderMod = when {
        customAccent != null -> Modifier.border(
            width = 1.dp,
            color = customAccent.copy(alpha = if (selected) 0.72f else if (isLight) 0.45f else 0.34f),
            shape = TAB_SHAPE,
        )

        isLight -> Modifier.border(
            width = 1.dp,
            color = if (selected) colors.primary.copy(alpha = 0.45f) else colors.outlineVariant,
            shape = TAB_SHAPE,
        )

        else -> Modifier
    }
    val textColor = when {
        selected -> colors.onSurface
        customAccent != null && !isLight -> lerp(colors.onSurfaceVariant, customAccent, 0.25f)
        else -> colors.onSurfaceVariant
    }
    Row(
        modifier = modifier
            .height(TAB_PILL_HEIGHT)
            .clip(TAB_SHAPE)
            .background(pillColor)
            .then(borderMod)
            .combinedClickable(
                onClick = onSelect,
                onLongClick = {
                    haptic.performHapticFeedback(HapticFeedbackType.LongPress)
                    onCustomize()
                },
            )
            .padding(start = 8.dp, end = if (showClose) 2.dp else 10.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(6.dp),
    ) {
        TabActivityDot(activity = activity, pulsing = pulsing)
        Text(
            text = name,
            style = MaterialTheme.typography.labelMedium,
            color = textColor,
            fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Medium,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
            modifier = Modifier.widthIn(max = TAB_LABEL_MAX_WIDTH),
        )
        if (showClose) {
            Box(
                modifier = Modifier
                    .size(TAB_CLOSE_TOUCH_SIZE)
                    .clip(CircleShape)
                    .clickable(onClick = onClose),
                contentAlignment = Alignment.Center,
            ) {
                Box(
                    modifier = Modifier
                        .size(TAB_CLOSE_SIZE)
                        .clip(CircleShape),
                    contentAlignment = Alignment.Center,
                ) {
                    Icon(
                        painter = painterResource(R.drawable.ic_close),
                        contentDescription = stringResource(R.string.cd_close_tab),
                        tint = colors.onSurfaceVariant,
                        modifier = Modifier.size(11.dp),
                    )
                }
            }
        }
    }
}

@Composable
private fun TabActivityDot(activity: TabActivity, pulsing: Boolean) {
    val colors = MaterialTheme.colorScheme
    val isLight = colors.surface.luminance() > 0.5f
    val base = when (activity) {
        TabActivity.WORKING -> if (isLight) ACTIVE_WORKING_LIGHT else ACTIVE_WORKING_MINT
        TabActivity.WAITING -> if (isLight) ATTENTION_AMBER_LIGHT else ATTENTION_AMBER
        TabActivity.IDLE -> colors.onSurfaceVariant.copy(alpha = if (isLight) 0.40f else 0.32f)
    }
    val label = stringResource(
        when (activity) {
            TabActivity.WORKING -> R.string.cd_tab_working
            TabActivity.WAITING -> R.string.cd_tab_waiting
            TabActivity.IDLE -> R.string.cd_tab_idle
        },
    )
    val pulseAlpha = if (activity == TabActivity.WORKING && pulsing) {
        val transition = rememberInfiniteTransition(label = "tab-dot")
        transition.animateFloat(
            initialValue = TAB_PULSE_MIN_ALPHA,
            targetValue = 1f,
            animationSpec = infiniteRepeatable(
                animation = tween(TAB_PULSE_MS, easing = LinearEasing),
                repeatMode = RepeatMode.Reverse,
            ),
            label = "tab-dot-alpha",
        )
    } else {
        null
    }
    Box(
        modifier = Modifier
            .size(TAB_DOT_SIZE)
            .graphicsLayer { alpha = pulseAlpha?.value ?: 1f }
            .clip(CircleShape)
            .background(base)
            .semantics { contentDescription = label },
    )
}

@Composable
private fun handoffNoticeText(notice: HandoffNotice): String = when (notice) {
    HandoffNotice.PUT_UNSUPPORTED -> stringResource(R.string.warning_handoff_put_unsupported)
}

@Composable
private fun TopBarIconToggle(
    iconRes: Int,
    contentDescription: String,
    active: Boolean,
    enabled: Boolean = true,
    onClick: () -> Unit,
) {
    val colors = MaterialTheme.colorScheme
    val idleContent = if (enabled) {
        colors.onSurfaceVariant
    } else {
        colors.onSurfaceVariant.copy(alpha = 0.38f)
    }
    Surface(
        onClick = onClick,
        enabled = enabled,
        shape = CircleShape,
        color = if (active) colors.secondaryContainer else Color.Transparent,
        contentColor = if (active) colors.onSecondaryContainer else idleContent,
        border = if (active) BorderStroke(1.dp, colors.secondary.copy(alpha = 0.42f)) else null,
        modifier = Modifier
            .padding(horizontal = 2.dp)
            .size(TOGGLE_CHIP_SIZE),
    ) {
        Box(contentAlignment = Alignment.Center) {
            Icon(
                painter = painterResource(iconRes),
                contentDescription = contentDescription,
                modifier = Modifier.size(ICON_SIZE),
            )
        }
    }
}

@Composable
private fun KeepAwakeTopBarToggle(
    mode: KeepAwakeMode,
    enabled: Boolean,
    onClick: () -> Unit,
) {
    val colors = MaterialTheme.colorScheme
    val idleContent = if (enabled) {
        colors.onSurfaceVariant
    } else {
        colors.onSurfaceVariant.copy(alpha = 0.38f)
    }
    val iconRes = when (mode) {
        KeepAwakeMode.OFF -> R.drawable.ic_keep_awake
        KeepAwakeMode.CPU -> R.drawable.ic_keep_awake_cpu
        KeepAwakeMode.SCREEN -> R.drawable.ic_keep_awake_screen
    }
    val containerColor = when (mode) {
        KeepAwakeMode.OFF -> Color.Transparent
        KeepAwakeMode.CPU -> colors.secondaryContainer
        KeepAwakeMode.SCREEN -> colors.tertiaryContainer
    }
    val contentColor = when (mode) {
        KeepAwakeMode.OFF -> idleContent
        KeepAwakeMode.CPU -> colors.onSecondaryContainer
        KeepAwakeMode.SCREEN -> colors.onTertiaryContainer
    }
    val border = when (mode) {
        KeepAwakeMode.OFF -> null
        KeepAwakeMode.CPU -> BorderStroke(1.dp, colors.secondary.copy(alpha = 0.42f))
        KeepAwakeMode.SCREEN -> BorderStroke(1.dp, colors.tertiary.copy(alpha = 0.55f))
    }
    Surface(
        onClick = onClick,
        enabled = enabled,
        shape = CircleShape,
        color = containerColor,
        contentColor = contentColor,
        border = border,
        modifier = Modifier
            .padding(horizontal = 2.dp)
            .size(TOGGLE_CHIP_SIZE),
    ) {
        Box(contentAlignment = Alignment.Center) {
            Icon(
                painter = painterResource(iconRes),
                contentDescription = stringResource(KeepAwakeLabels.modeCdRes(mode)),
                modifier = Modifier.size(ICON_SIZE),
            )
        }
    }
}

@Composable
private fun StatusPill(state: LinuxState, onClick: (() -> Unit)? = null) {
    val colors = MaterialTheme.colorScheme
    val running = state.paired && state.reachable && state.status.isRunning
    val label = when {
        !state.paired -> stringResource(R.string.status_unpaired)
        state.daemonUpgradeRequired -> stringResource(R.string.status_update_daemon)
        !state.reachable -> stringResource(R.string.status_offline)
        state.status.state == DaemonStatus.STATE_STARTING -> stringResource(R.string.status_starting)
        state.status.state == DaemonStatus.STATE_STOPPING -> stringResource(R.string.status_stopping)
        state.status.state == DaemonStatus.STATE_HOST_PTY -> stringResource(R.string.status_host_pty)
        running -> stringResource(R.string.status_running)
        else -> stringResource(R.string.status_stopped)
    }
    val containerColor = if (running) colors.primaryContainer else colors.surfaceContainerHigh
    val contentColor = if (running) colors.onPrimaryContainer else colors.onSurfaceVariant
    val borderColor = if (running) colors.primary.copy(alpha = 0.35f) else colors.outlineVariant
    val dotColor = when {
        running -> colors.secondary
        !state.paired || !state.reachable -> colors.tertiary
        else -> colors.outline
    }
    val content: @Composable () -> Unit = {
        Row(
            modifier = Modifier.padding(horizontal = 9.dp, vertical = 3.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(5.dp),
        ) {
            Box(
                modifier = Modifier
                    .size(6.dp)
                    .clip(CircleShape)
                    .background(dotColor),
            )
            Text(
                text = label,
                style = MaterialTheme.typography.labelSmall,
                fontWeight = FontWeight.SemiBold,
                maxLines = 1,
            )
        }
    }
    if (onClick != null) {
        Surface(
            onClick = onClick,
            shape = CircleShape,
            color = containerColor,
            contentColor = contentColor,
            border = BorderStroke(1.dp, borderColor),
            content = content,
        )
    } else {
        Surface(
            shape = CircleShape,
            color = containerColor,
            contentColor = contentColor,
            border = BorderStroke(1.dp, borderColor),
            content = content,
        )
    }
}

@Composable
private fun TerminalPane(
    state: LinuxState,
    ptyState: PtyState,
    revisionFlow: StateFlow<Long>,
    controller: PtySessionController,
    stickyCtrl: Boolean,
    stickyAlt: Boolean,
    interactive: Boolean,
    focusTicket: Int,
    onGeometry: (Int, Int) -> Unit,
    onKeyPayload: (ByteArray) -> Unit,
    onScroll: (Int, Int, Int) -> Unit,
    onStickyConsumed: () -> Unit,
    onPaste: () -> Unit,
    onLongPress: (Float, Float, Int, Int) -> Unit,
    onSingleTap: (Int, Int, Int) -> Boolean,
    onTabShortcut: (TabShortcut) -> Unit,
    onStart: () -> Unit,
    onRetry: () -> Unit,
    onReconnect: () -> Unit,
    onOpenPairing: () -> Unit,
) {
    when {
        !state.paired -> EmptyState(
            title = stringResource(R.string.empty_unpaired_title),
            body = stringResource(R.string.empty_unpaired_body),
            actionLabel = stringResource(R.string.action_enter_token),
            primaryAction = false,
            enabled = !state.busy,
            onAction = onOpenPairing,
        )

        !state.reachable && state.daemonUpgradeRequired -> EmptyState(
            title = stringResource(R.string.empty_upgrade_daemon_title),
            body = stringResource(R.string.empty_upgrade_daemon_body),
            actionLabel = stringResource(R.string.action_retry),
            primaryAction = true,
            enabled = !state.busy,
            onAction = onRetry,
        )

        !state.reachable -> EmptyState(
            title = stringResource(R.string.empty_offline_title),
            body = stringResource(R.string.empty_offline_body, state.endpoint),
            actionLabel = stringResource(R.string.action_retry),
            primaryAction = false,
            enabled = !state.busy,
            onAction = onRetry,
        )

        !state.status.isRunning && state.status.fsckStatus == "failed" -> EmptyState(
            title = stringResource(R.string.empty_fsck_failed_title),
            body = if (state.status.fsckMessage.isNotBlank()) {
                stringResource(R.string.empty_fsck_failed_body) + "\n\n" + state.status.fsckMessage
            } else {
                stringResource(R.string.empty_fsck_failed_body)
            },
            actionLabel = stringResource(R.string.action_start),
            primaryAction = true,
            enabled = !state.busy,
            onAction = onStart,
        )

        !state.status.isRunning -> EmptyState(
            title = stringResource(R.string.empty_stopped_title),
            body = stringResource(R.string.empty_stopped_body),
            actionLabel = stringResource(R.string.action_start),
            primaryAction = true,
            enabled = !state.busy,
            onAction = onStart,
        )

        ptyState is PtyState.Failed -> EmptyState(
            title = stringResource(R.string.empty_failed_title),
            body = ptyState.reason,
            actionLabel = stringResource(R.string.action_reconnect),
            primaryAction = false,
            enabled = !state.busy,
            onAction = onReconnect,
        )

        ptyState is PtyState.Exited -> EmptyState(
            title = stringResource(R.string.empty_exited_title),
            body = stringResource(R.string.empty_exited_body, ptyState.code),
            actionLabel = stringResource(R.string.action_reconnect),
            primaryAction = false,
            enabled = !state.busy,
            onAction = onReconnect,
        )

        ptyState is PtyState.Detached -> EmptyState(
            title = stringResource(R.string.empty_detached_title),
            body = stringResource(R.string.empty_detached_body),
            actionLabel = stringResource(R.string.action_reconnect),
            primaryAction = false,
            enabled = !state.busy,
            onAction = onReconnect,
        )

        else -> Box(
            modifier = Modifier
                .fillMaxSize()
                .background(Color(state.terminalTheme.background)),
        ) {
            TerminalCanvas(
                revisionFlow = revisionFlow,
                fontSizeSp = state.fontSizeSp,
                terminalFont = state.terminalFont,
                appCursorKeys = { controller.withBuffer { it.applicationCursorKeys } },
                accessibilityLabel = stringResource(R.string.cd_terminal),
                modifier = Modifier.padding(horizontal = 4.dp),
                stickyCtrl = stickyCtrl,
                stickyAlt = stickyAlt,
                interactive = interactive,
                focusTicket = focusTicket,
                onGeometry = onGeometry,
                onKeyPayload = onKeyPayload,
                onScroll = onScroll,
                onStickyConsumed = onStickyConsumed,
                onPaste = onPaste,
                onLongPress = onLongPress,
                onSingleTap = onSingleTap,
                onTabShortcut = onTabShortcut,
                draw = { canvas, context, rows, cursorOn ->
                    controller.withBuffer { buffer ->
                        renderTerminal(
                            canvas = canvas,
                            buffer = buffer,
                            context = context,
                            rows = rows,
                            cursorOn = cursorOn,
                            theme = state.terminalTheme,
                            cursorStyle = state.terminalCursorStyle,
                        )
                    }
                },
            )
        }
    }
}

@Composable
private fun EmptyState(
    title: String,
    body: String,
    actionLabel: String,
    primaryAction: Boolean,
    enabled: Boolean,
    onAction: () -> Unit,
) {
    val colors = MaterialTheme.colorScheme
    Column(
        modifier = Modifier
            .fillMaxSize()
            .padding(horizontal = 24.dp),
        verticalArrangement = Arrangement.Center,
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        Surface(
            shape = CircleShape,
            color = colors.surfaceContainerHigh,
            contentColor = colors.onSurfaceVariant,
            border = BorderStroke(1.dp, colors.outlineVariant),
            modifier = Modifier.size(44.dp),
        ) {
            Box(contentAlignment = Alignment.Center) {
                Icon(
                    painter = painterResource(R.drawable.ic_terminal),
                    contentDescription = null,
                    modifier = Modifier.size(22.dp),
                )
            }
        }
        Spacer(modifier = Modifier.height(12.dp))
        Text(
            text = title,
            style = MaterialTheme.typography.titleMedium,
            color = colors.onSurface,
            textAlign = TextAlign.Center,
        )
        Spacer(modifier = Modifier.height(4.dp))
        Text(
            text = body,
            style = MaterialTheme.typography.bodySmall,
            color = colors.onSurfaceVariant,
            textAlign = TextAlign.Center,
        )
        Spacer(modifier = Modifier.height(16.dp))
        if (primaryAction) {
            Button(
                onClick = onAction,
                enabled = enabled,
                modifier = Modifier.heightIn(min = ACTION_HEIGHT),
                contentPadding = PaddingValues(horizontal = 24.dp, vertical = 10.dp),
            ) {
                Text(text = actionLabel, maxLines = 1)
            }
        } else {
            FilledTonalButton(
                onClick = onAction,
                enabled = enabled,
                modifier = Modifier.heightIn(min = ACTION_HEIGHT),
                contentPadding = PaddingValues(horizontal = 20.dp, vertical = 10.dp),
            ) {
                Text(text = actionLabel, maxLines = 1)
            }
        }
    }
}

@Composable
private fun FeedbackOverlay(
    feedback: Feedback?,
    detail: String?,
    onConsumed: () -> Unit,
    modifier: Modifier = Modifier,
) {
    if (feedback == null) {
        return
    }
    LaunchedEffect(feedback, detail) {
        delay(FEEDBACK_MS)
        onConsumed()
    }
    val message = when (feedback) {
        Feedback.PAIRED -> stringResource(R.string.feedback_paired)
        Feedback.PAIR_REJECTED -> stringResource(R.string.feedback_pair_rejected, detail.orEmpty())
        Feedback.TOKEN_CLEARED -> stringResource(R.string.feedback_token_cleared)
        Feedback.CONTAINER_STARTED -> stringResource(R.string.feedback_container_started)
        Feedback.CONTAINER_STOPPED -> stringResource(R.string.feedback_container_stopped)
        Feedback.CONTAINER_RESTARTED -> stringResource(R.string.feedback_container_restarted)
        Feedback.DNS_SYNCED -> stringResource(R.string.feedback_dns_synced)
        Feedback.CONTEXT_SYNCED -> stringResource(R.string.feedback_context_synced)
        Feedback.CONTEXT_SAVED -> stringResource(R.string.feedback_context_saved)
        Feedback.CLIPBOARD_EMPTY -> stringResource(R.string.feedback_clipboard_empty)
        Feedback.COPIED -> stringResource(R.string.feedback_copied)
        Feedback.NOTHING_TO_COPY -> stringResource(R.string.feedback_nothing_to_copy)
        Feedback.VOICE_UNAVAILABLE -> stringResource(R.string.feedback_voice_unavailable)
        Feedback.VOICE_NO_MATCH -> stringResource(R.string.feedback_voice_no_match)
        Feedback.SUDO_UPDATED -> stringResource(R.string.feedback_sudo_updated)
        Feedback.SUDO_RESTART_REQUIRED -> stringResource(R.string.feedback_sudo_restart_required)
        Feedback.UPDATE_UP_TO_DATE -> stringResource(R.string.feedback_update_up_to_date)
        Feedback.UPDATE_PERMISSION_REQUIRED -> stringResource(R.string.feedback_update_permission_required)
        Feedback.DAEMON_UPDATED -> stringResource(R.string.feedback_daemon_updated, detail.orEmpty())
        Feedback.ROOTFS_RESIZED -> stringResource(R.string.feedback_rootfs_resized, detail.orEmpty())
        Feedback.KIT_LAUNCHED -> stringResource(R.string.feedback_kit_launched, detail.orEmpty())
        Feedback.KIT_RELAUNCHED ->
            stringResource(R.string.feedback_kit_relaunched, detail.orEmpty())

        Feedback.KIT_ATTACHED -> stringResource(R.string.feedback_kit_attached, detail.orEmpty())
        Feedback.KIT_INSTALLED -> stringResource(R.string.feedback_kit_installed, detail.orEmpty())
        Feedback.USB_GRANTED -> stringResource(R.string.feedback_usb_granted, detail.orEmpty())
        Feedback.USB_REVOKED -> stringResource(R.string.feedback_usb_revoked)
        Feedback.USB_REVOKED_HOLDERS -> stringResource(
            R.string.feedback_usb_revoked_holders,
            detail?.toIntOrNull() ?: 0,
        )
        Feedback.USB_UNPLUGGED -> stringResource(R.string.feedback_usb_unplugged, detail.orEmpty())
        Feedback.USB_LOCKDOWN_REFUSED -> stringResource(R.string.feedback_usb_lockdown_refused)
        Feedback.HANDOFF_IMPORTED -> stringResource(R.string.feedback_handoff_imported)
        Feedback.HANDOFF_LAUNCHED ->
            stringResource(R.string.feedback_handoff_launched, detail.orEmpty())
        Feedback.HANDOFF_PAIRED ->
            stringResource(R.string.feedback_handoff_paired, detail.orEmpty())
        Feedback.HANDOFF_FORGOTTEN -> stringResource(R.string.feedback_handoff_forgotten)
        Feedback.HANDOFF_PUT_UNSUPPORTED ->
            stringResource(R.string.warning_handoff_put_unsupported)
        Feedback.KEEP_AWAKE_OFF -> stringResource(R.string.feedback_keep_awake_off)
        Feedback.KEEP_AWAKE_CPU -> stringResource(R.string.feedback_keep_awake_cpu)
        Feedback.KEEP_AWAKE_SCREEN -> stringResource(R.string.feedback_keep_awake_screen)
        Feedback.WORKSPACE_RESTORED -> stringResource(
            R.string.feedback_workspace_restored,
            detail?.toIntOrNull() ?: 1,
        )
        Feedback.WORKSPACE_CLEARED -> stringResource(R.string.feedback_workspace_cleared)
        Feedback.AGENT_RESUMED -> stringResource(R.string.feedback_agent_resumed, detail.orEmpty())
        Feedback.TAB_RENAMED -> stringResource(R.string.feedback_tab_renamed, detail.orEmpty())
        Feedback.PHONE_CONTROL_KILLED -> stringResource(R.string.feedback_phone_control_killed)
        Feedback.PHONE_LEASE_GRANTED -> stringResource(R.string.feedback_phone_lease_granted, detail.orEmpty())
        Feedback.PHONE_LEASE_REVOKED -> stringResource(R.string.feedback_phone_lease_revoked)
        Feedback.FAILED -> stringResource(R.string.feedback_failed, detail.orEmpty())
    }
    Surface(
        modifier = modifier.padding(10.dp),
        shape = CircleShape,
        color = MaterialTheme.colorScheme.inverseSurface,
        contentColor = MaterialTheme.colorScheme.inverseOnSurface,
    ) {
        Text(
            text = message,
            style = MaterialTheme.typography.labelMedium,
            maxLines = 2,
            overflow = TextOverflow.Ellipsis,
            modifier = Modifier.padding(horizontal = 14.dp, vertical = 7.dp),
        )
    }
}

@Composable
private fun ControlsScreen(
    state: LinuxState,
    selectedTab: ControlsTab,
    onSelectTab: (ControlsTab) -> Unit,
    initiallyExpandPairing: Boolean,
    viewModel: LinuxViewModel,
    onNewSession: () -> Unit,
    onEditContext: () -> Unit,
    onOpenResize: () -> Unit,
    onOpenKits: () -> Unit,
    onOpenUsb: () -> Unit,
    onOpenPhoneControl: () -> Unit,
    onOpenSenders: () -> Unit,
    onClose: () -> Unit,
) {
    val colors = MaterialTheme.colorScheme
    val containerAlert = when {
        state.paired && state.reachable &&
            (state.status.fsckStatus == "failed" || isRootfsLowSpace(state.status)) -> colors.error
        state.paired && state.reachable && state.status.fsckStatus == "repaired" -> colors.tertiary
        state.paired && state.reachable && state.usb.grants.isNotEmpty() -> colors.primary
        state.paired && state.reachable && KitRules.updateAvailable(state.kits) -> colors.primary
        else -> null
    }
    val systemAlert = when {
        !state.paired || state.daemonUpgradeRequired -> colors.error
        state.update.appUpdateAvailable || state.update.daemonUpdateAvailable -> colors.primary
        else -> null
    }

    LaunchedEffect(state.paired, state.reachable, state.status.usbSupported, state.status.usbRevision) {
        if (state.paired && state.reachable && state.status.usbSupported) {
            viewModel.refreshUsb()
        }
    }

    Box(
        modifier = Modifier
            .fillMaxSize()
            .background(colors.surface)
            .navigationBarsPadding(),
        contentAlignment = Alignment.TopCenter,
    ) {
        Column(
            modifier = Modifier
                .fillMaxSize()
                .widthIn(max = CONTROLS_MAX_WIDTH),
        ) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .height(CONTROLS_TOP_BAR_HEIGHT)
                    .padding(start = 4.dp, end = 12.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(4.dp),
            ) {
                IconButton(onClick = onClose, modifier = Modifier.size(40.dp)) {
                    Icon(
                        painter = painterResource(R.drawable.ic_back),
                        contentDescription = stringResource(R.string.cd_back),
                        tint = colors.onSurface,
                        modifier = Modifier.size(20.dp),
                    )
                }
                Text(
                    text = stringResource(R.string.title_controls),
                    style = MaterialTheme.typography.titleMedium,
                    color = colors.onSurface,
                    modifier = Modifier.weight(1f),
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
                StatusPill(state = state)
            }

            CompactControlsTabs(
                selectedTab = selectedTab,
                containerAlert = containerAlert,
                systemAlert = systemAlert,
                onSelectTab = onSelectTab,
                modifier = Modifier.padding(horizontal = 12.dp, vertical = 4.dp),
            )

            LazyColumn(
                modifier = Modifier
                    .fillMaxWidth()
                    .weight(1f),
                contentPadding = PaddingValues(start = 12.dp, end = 12.dp, top = 6.dp, bottom = 14.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                when (selectedTab) {
                    ControlsTab.CONTAINER -> {
                        item(key = "container_tab") {
                            ContainerTabContent(
                                state = state,
                                viewModel = viewModel,
                                onNewSession = onNewSession,
                                onOpenResize = onOpenResize,
                                onOpenKits = onOpenKits,
                                onOpenUsb = onOpenUsb,
                                onOpenPhoneControl = onOpenPhoneControl,
                                onOpenSenders = onOpenSenders,
                                onOpenUpdates = { onSelectTab(ControlsTab.SYSTEM) },
                                onClose = onClose,
                            )
                        }
                    }

                    ControlsTab.TERMINAL -> {
                        item(key = "terminal_tab") {
                            TerminalTabContent(
                                state = state,
                                viewModel = viewModel,
                                onEditContext = onEditContext,
                            )
                        }
                    }

                    ControlsTab.SYSTEM -> {
                        item(key = "system_tab") {
                            SystemTabContent(
                                state = state,
                                initiallyExpandPairing = initiallyExpandPairing,
                                viewModel = viewModel,
                            )
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun CompactControlsTabs(
    selectedTab: ControlsTab,
    containerAlert: Color?,
    systemAlert: Color?,
    onSelectTab: (ControlsTab) -> Unit,
    modifier: Modifier = Modifier,
) {
    val colors = MaterialTheme.colorScheme
    Surface(
        modifier = modifier
            .fillMaxWidth()
            .height(36.dp),
        shape = CircleShape,
        color = colors.surfaceContainerLow,
        border = BorderStroke(1.dp, colors.outlineVariant),
    ) {
        Row(
            modifier = Modifier
                .padding(3.dp)
                .fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(3.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            ControlsTab.entries.forEach { tab ->
                val selected = tab == selectedTab
                val labelRes = when (tab) {
                    ControlsTab.CONTAINER -> R.string.tab_container
                    ControlsTab.TERMINAL -> R.string.tab_terminal
                    ControlsTab.SYSTEM -> R.string.tab_system
                }
                val dotColor = when (tab) {
                    ControlsTab.CONTAINER -> containerAlert
                    ControlsTab.TERMINAL -> null
                    ControlsTab.SYSTEM -> systemAlert
                }
                Surface(
                    color = if (selected) colors.primaryContainer else Color.Transparent,
                    contentColor = if (selected) colors.onPrimaryContainer else colors.onSurfaceVariant,
                    shape = CircleShape,
                    border = if (selected) BorderStroke(1.dp, colors.primary.copy(alpha = 0.42f)) else null,
                    modifier = Modifier
                        .weight(1f)
                        .height(30.dp)
                        .clip(CircleShape)
                        .clickable { onSelectTab(tab) },
                ) {
                    Row(
                        modifier = Modifier.padding(horizontal = 4.dp),
                        horizontalArrangement = Arrangement.spacedBy(5.dp, Alignment.CenterHorizontally),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Text(
                            text = stringResource(labelRes),
                            style = MaterialTheme.typography.labelLarge,
                            fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Medium,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                        )
                        if (dotColor != null) {
                            Box(
                                modifier = Modifier
                                    .size(5.dp)
                                    .clip(CircleShape)
                                    .background(dotColor),
                            )
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun ContainerTabContent(
    state: LinuxState,
    viewModel: LinuxViewModel,
    onNewSession: () -> Unit,
    onOpenResize: () -> Unit,
    onOpenKits: () -> Unit,
    onOpenUsb: () -> Unit,
    onOpenPhoneControl: () -> Unit,
    onOpenSenders: () -> Unit,
    onOpenUpdates: () -> Unit,
    onClose: () -> Unit,
) {
    val colors = MaterialTheme.colorScheme
    val running = state.paired && state.reachable && state.status.isRunning
    val lifecycleOwner = LocalLifecycleOwner.current

    LaunchedEffect(running, lifecycleOwner) {
        if (!running) {
            return@LaunchedEffect
        }
        lifecycleOwner.lifecycle.repeatOnLifecycle(Lifecycle.State.STARTED) {
            while (true) {
                viewModel.pollContainerStats()
                delay(3_000L)
            }
        }
    }

    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        ControlsUpdateBanner(
            state = state,
            onOpenUpdates = onOpenUpdates,
        )
        Card(
            modifier = Modifier.fillMaxWidth(),
            shape = CARD_SHAPE,
            border = BorderStroke(
                1.dp,
                if (running) colors.primary.copy(alpha = 0.38f) else colors.outlineVariant,
            ),
            colors = CardDefaults.cardColors(
                containerColor = if (running) colors.primaryContainer else colors.surfaceContainerLow,
            ),
        ) {
            Column(
                modifier = Modifier.padding(horizontal = 12.dp, vertical = 10.dp),
                verticalArrangement = Arrangement.spacedBy(9.dp),
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = formatDistroLabel(state.status.distro),
                            style = MaterialTheme.typography.titleMedium,
                            color = colors.onSurface,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                        )
                        if (running && state.status.uptimeSeconds >= 0L) {
                            Text(
                                text = stringResource(
                                    R.string.subtitle_uptime,
                                    formatUptime(state.status.uptimeSeconds),
                                ),
                                style = MaterialTheme.typography.labelMedium,
                                color = colors.onSurfaceVariant,
                                maxLines = 1,
                            )
                        }
                    }
                    if (running) {
                        Surface(
                            onClick = onNewSession,
                            shape = INNER_CONTROL_SHAPE,
                            color = colors.surfaceContainerHigh,
                            contentColor = colors.onSurface,
                            border = BorderStroke(1.dp, colors.outlineVariant),
                        ) {
                            Text(
                                text = stringResource(R.string.action_named_session),
                                style = MaterialTheme.typography.labelMedium,
                                maxLines = 1,
                                modifier = Modifier.padding(horizontal = 10.dp, vertical = 6.dp),
                            )
                        }
                    }
                }

                if (running) {
                    ReadoutRow(
                        label = stringResource(R.string.readout_keep_awake_guard),
                        value = keepAwakeStatusText(state),
                    )
                    Row(
                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        OutlinedButton(
                            onClick = {
                                viewModel.stopContainer()
                                onClose()
                            },
                            enabled = !state.busy && state.paired,
                            shape = INNER_CONTROL_SHAPE,
                            border = BorderStroke(1.dp, colors.error.copy(alpha = 0.55f)),
                            colors = ButtonDefaults.outlinedButtonColors(
                                containerColor = colors.errorContainer.copy(alpha = 0.35f),
                                contentColor = colors.error,
                            ),
                            modifier = Modifier.weight(1f).height(CONTROLS_ACTION_HEIGHT),
                            contentPadding = PaddingValues(horizontal = 8.dp, vertical = 0.dp),
                        ) {
                            Text(
                                text = stringResource(R.string.action_stop_container),
                                style = MaterialTheme.typography.labelLarge,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                            )
                        }
                        OutlinedButton(
                            onClick = {
                                viewModel.restartContainer()
                                onClose()
                            },
                            enabled = !state.busy && state.paired,
                            shape = INNER_CONTROL_SHAPE,
                            border = BorderStroke(1.dp, colors.primary.copy(alpha = 0.45f)),
                            colors = ButtonDefaults.outlinedButtonColors(
                                containerColor = colors.surfaceContainerHigh,
                                contentColor = colors.onSurface,
                            ),
                            modifier = Modifier.weight(1f).height(CONTROLS_ACTION_HEIGHT),
                            contentPadding = PaddingValues(horizontal = 8.dp, vertical = 0.dp),
                        ) {
                            Text(
                                text = stringResource(R.string.action_restart_container),
                                style = MaterialTheme.typography.labelLarge,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                            )
                        }
                        OutlinedButton(
                            onClick = viewModel::syncDns,
                            enabled = !state.busy && state.paired,
                            shape = INNER_CONTROL_SHAPE,
                            border = BorderStroke(1.dp, colors.outlineVariant),
                            colors = ButtonDefaults.outlinedButtonColors(
                                containerColor = colors.surfaceContainerHigh,
                                contentColor = colors.onSurface,
                            ),
                            modifier = Modifier.weight(1f).height(CONTROLS_ACTION_HEIGHT),
                            contentPadding = PaddingValues(horizontal = 8.dp, vertical = 0.dp),
                        ) {
                            Text(
                                text = stringResource(R.string.action_sync_dns),
                                style = MaterialTheme.typography.labelLarge,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                            )
                        }
                    }
                } else {
                    Button(
                        onClick = {
                            viewModel.startContainer()
                            onClose()
                        },
                        enabled = !state.busy && state.paired && state.reachable,
                        shape = INNER_CONTROL_SHAPE,
                        modifier = Modifier.fillMaxWidth().height(CONTROLS_ACTION_HEIGHT),
                        contentPadding = PaddingValues(horizontal = 14.dp, vertical = 0.dp),
                    ) {
                        Text(
                            text = stringResource(R.string.action_start),
                            style = MaterialTheme.typography.labelLarge,
                            maxLines = 1,
                        )
                    }
                }
            }
        }

        if (state.paired && state.reachable &&
            (state.status.fsckStatus == "repaired" || state.status.fsckStatus == "failed")
        ) {
            val failed = state.status.fsckStatus == "failed"
            Card(
                modifier = Modifier.fillMaxWidth(),
                shape = CARD_SHAPE,
                border = BorderStroke(
                    1.dp,
                    if (failed) colors.error.copy(alpha = 0.40f) else colors.tertiary.copy(alpha = 0.40f),
                ),
                colors = CardDefaults.cardColors(
                    containerColor = if (failed) colors.errorContainer else colors.tertiaryContainer,
                    contentColor = if (failed) colors.onErrorContainer else colors.onTertiaryContainer,
                ),
            ) {
                Column(
                    modifier = Modifier.padding(horizontal = 12.dp, vertical = 9.dp),
                    verticalArrangement = Arrangement.spacedBy(2.dp),
                ) {
                    Text(
                        text = stringResource(
                            if (failed) R.string.empty_fsck_failed_title else R.string.banner_fsck_repaired_title,
                        ),
                        style = MaterialTheme.typography.titleSmall,
                    )
                    Text(
                        text = stringResource(
                            if (failed) R.string.empty_fsck_failed_body else R.string.banner_fsck_repaired_body,
                        ),
                        style = MaterialTheme.typography.bodySmall,
                    )
                    if (state.status.fsckMessage.isNotBlank()) {
                        Text(
                            text = state.status.fsckMessage,
                            style = MaterialTheme.typography.labelSmall.copy(fontFamily = FontFamily.Monospace),
                            maxLines = 2,
                            overflow = TextOverflow.Ellipsis,
                        )
                    }
                }
            }
        }

        if (running && (state.containerStats != null || state.batteryPower != null)) {
            ResourcesPowerCard(state = state)
        }

        if (running && state.listeningPorts.isNotEmpty()) {
            LocalPortsCard(ports = state.listeningPorts)
        }

        SectionCard(title = stringResource(R.string.label_kits)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(1.dp)) {
                    Text(
                        text = stringResource(R.string.card_kits_title),
                        style = MaterialTheme.typography.bodyMedium,
                        color = colors.onSurface,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                    Text(
                        text = if (running) {
                            kitsSummary(state)
                        } else {
                            stringResource(R.string.empty_kits_stopped_body)
                        },
                        style = MaterialTheme.typography.bodySmall,
                        color = colors.onSurfaceVariant,
                        maxLines = 2,
                        overflow = TextOverflow.Ellipsis,
                    )
                }
                if (KitRules.updateAvailable(state.kits)) {
                    Box(
                        modifier = Modifier
                            .size(5.dp)
                            .clip(CircleShape)
                            .background(colors.primary),
                    )
                }
                OutlinedButton(
                    onClick = onOpenKits,
                    enabled = running && !state.busy,
                    shape = INNER_CONTROL_SHAPE,
                    border = BorderStroke(1.dp, colors.outlineVariant),
                    colors = ButtonDefaults.outlinedButtonColors(
                        containerColor = colors.surfaceContainerHigh,
                        contentColor = colors.onSurface,
                    ),
                    modifier = Modifier.height(COMPACT_ACTION_HEIGHT),
                    contentPadding = PaddingValues(horizontal = 12.dp, vertical = 0.dp),
                ) {
                    Text(
                        text = stringResource(R.string.action_open),
                        style = MaterialTheme.typography.labelLarge,
                        maxLines = 1,
                    )
                }
            }
        }

        if (state.usb.supported) {
            SectionCard(title = stringResource(R.string.label_usb)) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    Text(
                        text = if (state.usb.devices.isEmpty() && state.usb.grants.isEmpty()) {
                            stringResource(R.string.subtitle_usb_none)
                        } else {
                            stringResource(
                                R.string.usb_summary,
                                state.usb.grantedCount,
                                state.usb.availableCount,
                            )
                        },
                        style = MaterialTheme.typography.bodySmall,
                        color = colors.onSurfaceVariant,
                        modifier = Modifier.weight(1f),
                        maxLines = 2,
                        overflow = TextOverflow.Ellipsis,
                    )
                    OutlinedButton(
                        onClick = onOpenUsb,
                        enabled = state.paired && state.reachable && !state.busy,
                        shape = INNER_CONTROL_SHAPE,
                        border = BorderStroke(1.dp, colors.outlineVariant),
                        colors = ButtonDefaults.outlinedButtonColors(
                            containerColor = colors.surfaceContainerHigh,
                            contentColor = colors.onSurface,
                        ),
                        modifier = Modifier.height(COMPACT_ACTION_HEIGHT),
                        contentPadding = PaddingValues(horizontal = 12.dp, vertical = 0.dp),
                    ) {
                        Text(
                            text = stringResource(R.string.action_usb_manage),
                            style = MaterialTheme.typography.labelLarge,
                            maxLines = 1,
                        )
                    }
                }
                if (state.usb.grants.isNotEmpty()) {
                    FlowRow(
                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                        verticalArrangement = Arrangement.spacedBy(4.dp),
                    ) {
                        state.usb.grants.take(3).forEach { grant ->
                            Surface(
                                shape = CircleShape,
                                color = colors.primaryContainer,
                                contentColor = colors.onPrimaryContainer,
                            ) {
                                Text(
                                    text = UsbStateRules.grantChipLabel(grant),
                                    style = MaterialTheme.typography.labelSmall.copy(
                                        fontFamily = FontFamily.Monospace,
                                    ),
                                    maxLines = 1,
                                    modifier = Modifier.padding(horizontal = 9.dp, vertical = 4.dp),
                                )
                            }
                        }
                        if (state.usb.grants.size > 3) {
                            Surface(
                                shape = CircleShape,
                                color = colors.surfaceContainerHigh,
                                contentColor = colors.onSurfaceVariant,
                            ) {
                                Text(
                                    text = "+${state.usb.grants.size - 3}",
                                    style = MaterialTheme.typography.labelSmall,
                                    maxLines = 1,
                                    modifier = Modifier.padding(horizontal = 9.dp, vertical = 4.dp),
                                )
                            }
                        }
                    }
                }
                if (state.usb.lockdown) {
                    Text(
                        text = stringResource(R.string.warning_usb_lockdown),
                        style = MaterialTheme.typography.bodySmall,
                        color = colors.onSurfaceVariant,
                        maxLines = 2,
                        overflow = TextOverflow.Ellipsis,
                    )
                }
            }
        }

        PhoneControlCard(
            status = state.phoneControl,
            running = running,
            onToggleEnabled = { enabled -> viewModel.setPhoneControlEnabled(enabled, null) },
            onKillAll = viewModel::killPhoneControl,
            onManage = onOpenPhoneControl,
        )

        SectionCard(title = stringResource(R.string.label_handoff)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(1.dp)) {
                    Text(
                        text = stringResource(R.string.card_handoff_title),
                        style = MaterialTheme.typography.bodyMedium,
                        color = colors.onSurface,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                    Text(
                        text = if (state.handoff.senders.isEmpty()) {
                            stringResource(R.string.subtitle_handoff_unpaired)
                        } else {
                            stringResource(
                                R.string.subtitle_handoff_paired,
                                state.handoff.senders.size,
                            )
                        },
                        style = MaterialTheme.typography.bodySmall,
                        color = colors.onSurfaceVariant,
                        maxLines = 2,
                        overflow = TextOverflow.Ellipsis,
                    )
                }
                OutlinedButton(
                    onClick = { viewModel.openHandoffScan() },
                    enabled = !state.busy && !state.handoff.busy,
                    shape = INNER_CONTROL_SHAPE,
                    border = BorderStroke(1.dp, colors.outlineVariant),
                    colors = ButtonDefaults.outlinedButtonColors(
                        containerColor = colors.surfaceContainerHigh,
                        contentColor = colors.onSurface,
                    ),
                    modifier = Modifier.height(COMPACT_ACTION_HEIGHT),
                    contentPadding = PaddingValues(horizontal = 12.dp, vertical = 0.dp),
                ) {
                    Text(
                        text = stringResource(R.string.action_handoff_scan),
                        style = MaterialTheme.typography.labelLarge,
                        maxLines = 1,
                    )
                }
            }
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                OutlinedButton(
                    onClick = { viewModel.openHandoffPaste() },
                    enabled = !state.busy && !state.handoff.busy,
                    shape = INNER_CONTROL_SHAPE,
                    border = BorderStroke(1.dp, colors.outlineVariant),
                    colors = ButtonDefaults.outlinedButtonColors(
                        containerColor = colors.surfaceContainerHigh,
                        contentColor = colors.onSurface,
                    ),
                    modifier = Modifier.weight(1f).height(COMPACT_ACTION_HEIGHT),
                    contentPadding = PaddingValues(horizontal = 10.dp, vertical = 0.dp),
                ) {
                    Text(
                        text = stringResource(R.string.action_handoff_paste_card),
                        style = MaterialTheme.typography.labelLarge,
                        maxLines = 1,
                    )
                }
                OutlinedButton(
                    onClick = onOpenSenders,
                    enabled = !state.busy,
                    shape = INNER_CONTROL_SHAPE,
                    border = BorderStroke(1.dp, colors.outlineVariant),
                    colors = ButtonDefaults.outlinedButtonColors(
                        containerColor = colors.surfaceContainerHigh,
                        contentColor = colors.onSurface,
                    ),
                    modifier = Modifier.weight(1f).height(COMPACT_ACTION_HEIGHT),
                    contentPadding = PaddingValues(horizontal = 10.dp, vertical = 0.dp),
                ) {
                    Text(
                        text = stringResource(R.string.action_handoff_senders),
                        style = MaterialTheme.typography.labelLarge,
                        maxLines = 1,
                    )
                }
            }
            if (state.handoff.cameraDenied) {
                Text(
                    text = stringResource(R.string.warning_handoff_camera),
                    style = MaterialTheme.typography.bodySmall,
                    color = colors.onSurfaceVariant,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis,
                )
            }
            state.handoff.notice?.let { notice ->
                Text(
                    text = handoffNoticeText(notice),
                    style = MaterialTheme.typography.bodySmall,
                    color = colors.error,
                    maxLines = 4,
                    overflow = TextOverflow.Ellipsis,
                )
            }
            state.handoff.message?.let { detail ->
                Text(
                    text = HandoffSchema.sanitizeForDisplay(detail),
                    style = MaterialTheme.typography.bodySmall.copy(
                        textDirection = TextDirection.Ltr,
                    ),
                    color = colors.error,
                    maxLines = 3,
                    overflow = TextOverflow.Ellipsis,
                )
            }
        }

        if (state.paired && state.reachable &&
            (state.status.rootfsTotalBytes > 0L || state.status.rootfsImageBytes > 0L ||
                state.status.dataFreeBytes >= 0L)
        ) {
            val total = state.status.rootfsTotalBytes
            val imageBytes = if (state.status.rootfsImageBytes > 0L) {
                state.status.rootfsImageBytes
            } else {
                total
            }
            val used = state.status.rootfsUsedBytes
            val free = state.status.rootfsFreeBytes
            val lowSpace = isRootfsLowSpace(state.status)
            SectionCard(
                title = stringResource(R.string.label_storage),
                trailing = { FsckChip(fsckStatus = state.status.fsckStatus) },
            ) {
                if (total > 0L) {
                    if (used >= 0L && free >= 0L) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Text(
                                text = "${formatBytes(used)} / ${formatBytes(total)}",
                                style = MaterialTheme.typography.labelLarge,
                                color = colors.onSurface,
                                modifier = Modifier.weight(1f),
                                maxLines = 1,
                            )
                            Text(
                                text = stringResource(R.string.value_free_short, formatBytes(free)),
                                style = MaterialTheme.typography.labelMedium,
                                color = if (lowSpace) colors.error else colors.onSurfaceVariant,
                                maxLines = 1,
                            )
                        }
                        val fraction = (used.toFloat() / total.toFloat()).coerceIn(0f, 1f)
                        LinearProgressIndicator(
                            progress = { fraction },
                            modifier = Modifier
                                .fillMaxWidth()
                                .height(5.dp)
                                .clip(CircleShape),
                            color = if (lowSpace) colors.error else colors.primary,
                            trackColor = colors.surfaceContainerHighest,
                            gapSize = 0.dp,
                            drawStopIndicator = {},
                        )
                    } else {
                        Text(
                            text = stringResource(R.string.value_rootfs_image_unmeasured, formatBytes(total)),
                            style = MaterialTheme.typography.bodySmall,
                            color = colors.onSurfaceVariant,
                        )
                    }
                    if (lowSpace) {
                        Text(
                            text = stringResource(R.string.warning_rootfs_low_space),
                            style = MaterialTheme.typography.bodySmall,
                            color = colors.error,
                        )
                    }
                }
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(top = 2.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    Text(
                        text = if (state.status.dataFreeBytes >= 0L) {
                            stringResource(
                                R.string.value_phone_free_short,
                                formatBytes(state.status.dataFreeBytes),
                            )
                        } else {
                            ""
                        },
                        style = MaterialTheme.typography.bodySmall,
                        color = colors.onSurfaceVariant,
                        modifier = Modifier.weight(1f),
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                    if (imageBytes > 0L) {
                        OutlinedButton(
                            onClick = onOpenResize,
                            enabled = !state.busy && !state.update.updatingDaemon,
                            shape = INNER_CONTROL_SHAPE,
                            border = BorderStroke(1.dp, colors.outlineVariant),
                            colors = ButtonDefaults.outlinedButtonColors(
                                containerColor = colors.surfaceContainerHigh,
                                contentColor = colors.onSurface,
                            ),
                            modifier = Modifier.height(COMPACT_ACTION_HEIGHT),
                            contentPadding = PaddingValues(horizontal = 12.dp, vertical = 0.dp),
                        ) {
                            Text(
                                text = stringResource(R.string.action_expand),
                                style = MaterialTheme.typography.labelLarge,
                                maxLines = 1,
                            )
                        }
                    }
                }
            }
        }

        Card(
            modifier = Modifier.fillMaxWidth(),
            shape = CARD_SHAPE,
            border = BorderStroke(1.dp, colors.outlineVariant),
            colors = CardDefaults.cardColors(containerColor = colors.surfaceContainerLow),
        ) {
            Box(modifier = Modifier.padding(horizontal = 12.dp, vertical = 6.dp)) {
                SwitchSettingRow(
                    title = stringResource(R.string.label_allow_sudo),
                    subtitle = if (state.sudoRestartRequired) {
                        stringResource(R.string.subtitle_allow_sudo_restart)
                    } else {
                        stringResource(R.string.subtitle_allow_sudo)
                    },
                    subtitleColor = if (state.sudoRestartRequired) colors.primary else colors.onSurfaceVariant,
                    checked = state.allowSudo,
                    enabled = state.paired && state.reachable && !state.busy,
                    onCheckedChange = { viewModel.toggleAllowSudo() },
                )
            }
        }

    }
}

@Composable
private fun TerminalTabContent(
    state: LinuxState,
    viewModel: LinuxViewModel,
    onEditContext: () -> Unit,
) {
    val colors = MaterialTheme.colorScheme
    val running = state.paired && state.reachable && state.status.isRunning
    val dividerColor = colors.outlineVariant.copy(alpha = 0.7f)

    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        Card(
            modifier = Modifier.fillMaxWidth(),
            shape = CARD_SHAPE,
            border = BorderStroke(1.dp, colors.outlineVariant),
            colors = CardDefaults.cardColors(containerColor = colors.surfaceContainerLow),
        ) {
            Column(
                modifier = Modifier.padding(horizontal = 12.dp, vertical = 6.dp),
                verticalArrangement = Arrangement.spacedBy(2.dp),
            ) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(min = 38.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text(
                        text = stringResource(R.string.label_font_size),
                        style = MaterialTheme.typography.bodyMedium,
                        modifier = Modifier.weight(1f),
                    )
                    Surface(
                        shape = INNER_CONTROL_SHAPE,
                        color = colors.surfaceContainerHigh,
                        border = BorderStroke(1.dp, colors.outlineVariant),
                    ) {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            IconButton(
                                onClick = { viewModel.stepFontSize(-1) },
                                enabled = state.fontSizeSp > LinuxState.MIN_FONT_SP,
                                modifier = Modifier.size(30.dp),
                            ) {
                                Icon(
                                    painter = painterResource(R.drawable.ic_minus),
                                    contentDescription = stringResource(R.string.cd_font_smaller),
                                    modifier = Modifier.size(14.dp),
                                )
                            }
                            Text(
                                text = stringResource(R.string.value_font_sp, state.fontSizeSp),
                                style = MaterialTheme.typography.labelLarge,
                                modifier = Modifier.padding(horizontal = 6.dp),
                            )
                            IconButton(
                                onClick = { viewModel.stepFontSize(1) },
                                enabled = state.fontSizeSp < LinuxState.MAX_FONT_SP,
                                modifier = Modifier.size(30.dp),
                            ) {
                                Icon(
                                    painter = painterResource(R.drawable.ic_plus),
                                    contentDescription = stringResource(R.string.cd_font_larger),
                                    modifier = Modifier.size(14.dp),
                                )
                            }
                        }
                    }
                }

                HorizontalDivider(thickness = 1.dp, color = dividerColor)

                ChipSettingRow(
                    title = stringResource(R.string.label_terminal_theme),
                    subtitle = stringResource(R.string.subtitle_terminal_theme),
                    enabled = true,
                ) {
                    TerminalTheme.entries.forEach { option ->
                        val labelRes = when (option) {
                            TerminalTheme.OLED -> R.string.theme_oled
                            TerminalTheme.ONE_DARK -> R.string.theme_one_dark
                            TerminalTheme.GRUVBOX -> R.string.theme_gruvbox
                            TerminalTheme.CATPPUCCIN -> R.string.theme_catppuccin
                            TerminalTheme.NORD -> R.string.theme_nord
                            TerminalTheme.SOLARIZED_LIGHT -> R.string.theme_solarized_light
                        }
                        CompactFilterChip(
                            selected = state.terminalTheme == option,
                            enabled = true,
                            label = stringResource(labelRes),
                            leadingSwatchBg = Color(option.background),
                            leadingSwatchBorder = Color(option.accent),
                            onClick = { viewModel.setTerminalTheme(option) },
                        )
                    }
                }

                HorizontalDivider(thickness = 1.dp, color = dividerColor)

                ChipSettingRow(
                    title = stringResource(R.string.label_terminal_cursor),
                    subtitle = stringResource(R.string.subtitle_terminal_cursor),
                    enabled = true,
                ) {
                    TerminalCursorStyle.entries.forEach { option ->
                        val labelRes = when (option) {
                            TerminalCursorStyle.BLOCK -> R.string.cursor_block
                            TerminalCursorStyle.BAR -> R.string.cursor_bar
                            TerminalCursorStyle.UNDERLINE -> R.string.cursor_underline
                        }
                        CompactFilterChip(
                            selected = state.terminalCursorStyle == option,
                            enabled = true,
                            label = stringResource(labelRes),
                            onClick = { viewModel.setTerminalCursorStyle(option) },
                        )
                    }
                }

                HorizontalDivider(thickness = 1.dp, color = dividerColor)

                ChipSettingRow(
                    title = stringResource(R.string.label_terminal_font),
                    subtitle = stringResource(R.string.subtitle_terminal_font),
                    enabled = true,
                ) {
                    TerminalFont.entries.forEach { option ->
                        val labelRes = when (option) {
                            TerminalFont.NERD -> R.string.font_nerd
                            TerminalFont.SYSTEM -> R.string.font_system
                        }
                        CompactFilterChip(
                            selected = state.terminalFont == option,
                            enabled = true,
                            label = stringResource(labelRes),
                            onClick = { viewModel.setTerminalFont(option) },
                        )
                    }
                }

                HorizontalDivider(thickness = 1.dp, color = dividerColor)

                SwitchSettingRow(
                    title = stringResource(R.string.label_fullscreen),
                    subtitle = stringResource(R.string.subtitle_fullscreen),
                    checked = state.fullscreen,
                    enabled = true,
                    onCheckedChange = { viewModel.toggleFullscreen() },
                )

                HorizontalDivider(thickness = 1.dp, color = dividerColor)

                val awakeMode = WakeLockPolicy.mode(state)
                ChipSettingRow(
                    title = stringResource(R.string.label_keep_awake),
                    subtitle = stringResource(R.string.subtitle_keep_awake),
                    enabled = running && !state.busy,
                ) {
                    KeepAwakeMode.entries.forEach { option ->
                        CompactFilterChip(
                            selected = awakeMode == option,
                            enabled = running && !state.busy,
                            label = stringResource(KeepAwakeLabels.modeRes(option)),
                            onClick = { viewModel.setKeepAwakeMode(option) },
                        )
                    }
                }

                HorizontalDivider(thickness = 1.dp, color = dividerColor)

                ChipSettingRow(
                    title = stringResource(R.string.label_keep_awake_timeout),
                    subtitle = stringResource(R.string.subtitle_keep_awake_timeout),
                    enabled = !state.busy,
                ) {
                    KeepAwakeTimeout.entries.forEach { option ->
                        CompactFilterChip(
                            selected = state.keepAwakeTimeout == option,
                            enabled = !state.busy,
                            label = stringResource(KeepAwakeLabels.timeoutRes(option)),
                            onClick = { viewModel.setKeepAwakeTimeout(option) },
                        )
                    }
                }

                HorizontalDivider(thickness = 1.dp, color = dividerColor)

                ChipSettingRow(
                    title = stringResource(R.string.label_keep_awake_floor),
                    subtitle = stringResource(R.string.subtitle_keep_awake_floor),
                    enabled = !state.busy,
                ) {
                    BatteryFloor.entries.forEach { option ->
                        CompactFilterChip(
                            selected = state.keepAwakeFloor == option,
                            enabled = !state.busy,
                            label = if (option == BatteryFloor.OFF) {
                                stringResource(R.string.value_floor_off)
                            } else {
                                stringResource(R.string.value_floor_percent, option.percent)
                            },
                            onClick = { viewModel.setKeepAwakeFloor(option) },
                        )
                    }
                }

                HorizontalDivider(thickness = 1.dp, color = dividerColor)

                SwitchSettingRow(
                    title = stringResource(R.string.label_quick_keys),
                    subtitle = stringResource(R.string.subtitle_quick_keys),
                    checked = state.softKeys,
                    enabled = true,
                    onCheckedChange = { viewModel.toggleSoftKeys() },
                )

                HorizontalDivider(thickness = 1.dp, color = dividerColor)

                SwitchSettingRow(
                    title = stringResource(R.string.label_osc52_clipboard),
                    subtitle = stringResource(R.string.subtitle_osc52_clipboard),
                    checked = state.osc52Clipboard,
                    enabled = true,
                    onCheckedChange = { viewModel.toggleOsc52Clipboard() },
                )

                HorizontalDivider(thickness = 1.dp, color = dividerColor)

                SwitchSettingRow(
                    title = stringResource(R.string.label_notify_tab_done),
                    subtitle = stringResource(R.string.subtitle_notify_tab_done),
                    checked = state.notifyTabDone,
                    enabled = true,
                    onCheckedChange = { viewModel.toggleNotifyTabDone() },
                )
            }
        }

        SectionCard(title = stringResource(R.string.label_workspace_restore)) {
            SwitchSettingRow(
                title = stringResource(R.string.label_restore_workspace),
                subtitle = stringResource(R.string.subtitle_restore_workspace),
                checked = state.restoreWorkspace,
                enabled = true,
                onCheckedChange = { viewModel.toggleRestoreWorkspace() },
            )
            HorizontalDivider(thickness = 1.dp, color = dividerColor)
            SwitchSettingRow(
                title = stringResource(R.string.label_restore_scrollback),
                subtitle = stringResource(R.string.subtitle_restore_scrollback),
                checked = state.restoreScrollback,
                enabled = state.restoreWorkspace,
                onCheckedChange = { viewModel.toggleRestoreScrollback() },
            )
            HorizontalDivider(thickness = 1.dp, color = dividerColor)
            SwitchSettingRow(
                title = stringResource(R.string.label_auto_resume_agents),
                subtitle = stringResource(R.string.subtitle_auto_resume_agents),
                checked = state.autoResumeAgents,
                enabled = state.restoreWorkspace,
                onCheckedChange = { viewModel.toggleAutoResumeAgents() },
            )
            HorizontalDivider(thickness = 1.dp, color = dividerColor)
            SwitchSettingRow(
                title = stringResource(R.string.label_restore_on_boot),
                subtitle = stringResource(R.string.subtitle_restore_on_boot),
                checked = state.restoreOnBoot,
                enabled = true,
                onCheckedChange = { viewModel.toggleRestoreOnBoot() },
            )
            if (state.paired && state.reachable && state.status.workspaceTabs > 0) {
                HorizontalDivider(thickness = 1.dp, color = dividerColor)
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(vertical = 4.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween,
                ) {
                    Text(
                        text = stringResource(
                            R.string.label_saved_workspace_tabs,
                            state.status.workspaceTabs,
                        ),
                        style = MaterialTheme.typography.bodySmall,
                        color = colors.onSurfaceVariant,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                        modifier = Modifier.weight(1f),
                    )
                    Text(
                        text = stringResource(R.string.action_clear_snapshot),
                        style = MaterialTheme.typography.labelLarge,
                        color = colors.error,
                        modifier = Modifier
                            .clip(RoundedCornerShape(6.dp))
                            .clickable(
                                enabled = !state.busy,
                                role = Role.Button,
                                onClick = viewModel::clearWorkspaceSnapshot,
                            )
                            .padding(horizontal = 8.dp, vertical = 4.dp),
                    )
                }
            }
        }

        val hasCustom = state.userContext.isNotBlank()
        val contextSummary = when {
            state.includeSystemContext && hasCustom -> stringResource(R.string.context_summary_both)
            state.includeSystemContext -> stringResource(R.string.context_summary_app)
            hasCustom -> stringResource(R.string.context_summary_user)
            else -> stringResource(R.string.context_summary_off)
        }
        Card(
            onClick = onEditContext,
            modifier = Modifier.fillMaxWidth(),
            shape = CARD_SHAPE,
            border = BorderStroke(1.dp, colors.outlineVariant),
            colors = CardDefaults.cardColors(containerColor = colors.surfaceContainerLow),
        ) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 12.dp, vertical = 10.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(1.dp)) {
                    Text(
                        text = stringResource(R.string.label_agent_context),
                        style = MaterialTheme.typography.bodyMedium,
                    )
                    Text(
                        text = contextSummary,
                        style = MaterialTheme.typography.bodySmall,
                        color = colors.onSurfaceVariant,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                }
                Text(
                    text = stringResource(R.string.action_edit),
                    style = MaterialTheme.typography.labelLarge,
                    color = colors.primary,
                )
            }
        }
    }
}

@Composable
private fun SystemTabContent(
    state: LinuxState,
    initiallyExpandPairing: Boolean,
    viewModel: LinuxViewModel,
) {
    val colors = MaterialTheme.colorScheme
    var tokenInput by remember { mutableStateOf("") }
    var confirmForgetToken by remember { mutableStateOf(false) }
    var pairingExpanded by rememberSaveable(initiallyExpandPairing) {
        mutableStateOf(initiallyExpandPairing || !state.paired)
    }

    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        UpdatesCenterCard(
            state = state,
            viewModel = viewModel,
        )

        SectionCard(title = stringResource(R.string.label_connection)) {
            val modeText = if (state.mode == DaemonMode.UNIX) {
                stringResource(R.string.mode_unix, state.endpoint)
            } else {
                stringResource(R.string.mode_loopback, state.endpoint)
            }
            ReadoutRow(
                stringResource(R.string.label_mode),
                if (state.status.pid > 0) "$modeText · #${state.status.pid}" else modeText,
            )
            if (state.status.fsckStatus.isNotBlank() && state.status.fsckStatus != "none") {
                val fsckLabel = when (state.status.fsckStatus) {
                    "clean" -> stringResource(R.string.fsck_clean)
                    "repaired" -> stringResource(R.string.fsck_repaired)
                    "failed" -> stringResource(R.string.fsck_failed)
                    else -> state.status.fsckStatus
                }
                ReadoutRow(stringResource(R.string.label_fsck), fsckLabel)
                if (state.status.fsckMessage.isNotBlank()) {
                    Text(
                        text = state.status.fsckMessage,
                        style = MaterialTheme.typography.labelSmall.copy(fontFamily = FontFamily.Monospace),
                        color = colors.onSurfaceVariant,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                }
            }

            HorizontalDivider(
                thickness = 1.dp,
                color = colors.outlineVariant.copy(alpha = 0.7f),
                modifier = Modifier.padding(vertical = 1.dp),
            )

            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(8.dp))
                    .clickable { pairingExpanded = !pairingExpanded }
                    .padding(vertical = 3.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(
                    text = stringResource(R.string.label_pairing),
                    style = MaterialTheme.typography.bodyMedium,
                    modifier = Modifier.weight(1f),
                )
                Text(
                    text = stringResource(if (pairingExpanded) R.string.action_hide else R.string.action_show),
                    style = MaterialTheme.typography.labelLarge,
                    color = colors.primary,
                )
            }

            AnimatedVisibility(visible = pairingExpanded) {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(
                        value = tokenInput,
                        onValueChange = { tokenInput = it.trim() },
                        modifier = Modifier.fillMaxWidth(),
                        label = { Text(text = stringResource(R.string.hint_token)) },
                        singleLine = true,
                        shape = INNER_CONTROL_SHAPE,
                        textStyle = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace),
                    )
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
                        Button(
                            onClick = {
                                viewModel.pair(tokenInput)
                                tokenInput = ""
                            },
                            enabled = viewModel.isTokenShaped(tokenInput),
                            shape = INNER_CONTROL_SHAPE,
                            modifier = Modifier.weight(1f).height(CONTROLS_ACTION_HEIGHT),
                            contentPadding = PaddingValues(horizontal = 12.dp, vertical = 0.dp),
                        ) {
                            Text(
                                text = stringResource(R.string.action_verify),
                                style = MaterialTheme.typography.labelLarge,
                                maxLines = 1,
                            )
                        }
                        OutlinedButton(
                            onClick = { confirmForgetToken = true },
                            enabled = state.paired,
                            shape = INNER_CONTROL_SHAPE,
                            border = BorderStroke(1.dp, colors.outlineVariant),
                            modifier = Modifier.weight(1f).height(CONTROLS_ACTION_HEIGHT),
                            contentPadding = PaddingValues(horizontal = 12.dp, vertical = 0.dp),
                        ) {
                            Text(
                                text = stringResource(R.string.action_forget),
                                style = MaterialTheme.typography.labelLarge,
                                maxLines = 1,
                            )
                        }
                    }
                }
            }
        }
    }

    if (confirmForgetToken) {
        PockdDialog(
            title = stringResource(R.string.dialog_forget_token_title),
            onDismissRequest = { confirmForgetToken = false },
            dismissButton = {
                PockdDialogAction(
                    text = stringResource(R.string.action_cancel),
                    onClick = { confirmForgetToken = false },
                )
            },
            confirmButton = {
                PockdDialogAction(
                    text = stringResource(R.string.action_forget),
                    color = colors.error,
                    onClick = {
                        confirmForgetToken = false
                        viewModel.forgetToken()
                    },
                )
            },
        ) {
            Text(
                text = stringResource(R.string.dialog_forget_token_body),
                style = MaterialTheme.typography.bodySmall,
                color = colors.onSurfaceVariant,
            )
        }
    }
}

@Composable
private fun kitsSummary(state: LinuxState): String {
    if (state.kits == null) {
        return stringResource(R.string.kit_summary_unknown)
    }
    val installed = KitRules.installedIds(state.kits)
    if (installed.isEmpty()) {
        return stringResource(R.string.kit_summary_none)
    }
    val names = installed.mapNotNull { id -> KitCatalog.byId(id)?.titleRes }
        .map { stringResource(it) }
    return stringResource(R.string.kit_summary_installed, names.joinToString(" · "))
}

@Composable
private fun KitsScreen(
    state: LinuxState,
    viewModel: LinuxViewModel,
    onEditContext: () -> Unit,
    onClose: () -> Unit,
    onLaunch: (String) -> Unit,
) {
    val colors = MaterialTheme.colorScheme
    val probe = state.kits
    var planKitId by remember { mutableStateOf<String?>(null) }

    LaunchedEffect(Unit) {
        viewModel.refreshKits()
    }

    Box(
        modifier = Modifier
            .fillMaxSize()
            .background(colors.surface)
            .navigationBarsPadding(),
        contentAlignment = Alignment.TopCenter,
    ) {
        Column(
            modifier = Modifier
                .fillMaxSize()
                .widthIn(max = CONTROLS_MAX_WIDTH),
        ) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .height(CONTROLS_TOP_BAR_HEIGHT)
                    .padding(start = 4.dp, end = 12.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(4.dp),
            ) {
                IconButton(onClick = onClose, modifier = Modifier.size(40.dp)) {
                    Icon(
                        painter = painterResource(R.drawable.ic_back),
                        contentDescription = stringResource(R.string.cd_back),
                        tint = colors.onSurface,
                        modifier = Modifier.size(20.dp),
                    )
                }
                Text(
                    text = stringResource(R.string.title_kits),
                    style = MaterialTheme.typography.titleMedium,
                    color = colors.onSurface,
                    modifier = Modifier.weight(1f),
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
                StatusPill(state = state)
            }

            LazyColumn(
                modifier = Modifier
                    .fillMaxWidth()
                    .weight(1f),
                contentPadding = PaddingValues(start = 12.dp, end = 12.dp, top = 6.dp, bottom = 14.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                item(key = "kits_header") {
                    SectionCard(title = stringResource(R.string.label_kits)) {
                        ReadoutRow(
                            stringResource(R.string.kit_readout_image),
                            stringResource(
                                R.string.kit_value_image,
                                formatDistroLabel(KitRules.resolveDistro(state.status, probe)),
                                probe?.libc?.takeIf { it.isNotEmpty() } ?: "—",
                            ),
                        )
                        if (probe != null && probe.nodeMajor > 0) {
                            ReadoutRow(
                                stringResource(R.string.kit_readout_node),
                                if (KitCatalog.ALL.any { KitRules.canBootstrapNode22(it, probe) }) {
                                    stringResource(R.string.kit_value_node_upgrade, probe.nodeMajor)
                                } else {
                                    stringResource(R.string.kit_value_node, probe.nodeMajor)
                                },
                            )
                        }
                        ReadoutRow(
                            stringResource(R.string.kit_readout_free),
                            if (probe != null && probe.measured) {
                                stringResource(
                                    R.string.kit_value_free,
                                    formatBytes(probe.freeBytes),
                                    probe.freeInodes.toString(),
                                )
                            } else {
                                formatBytes(state.status.rootfsFreeBytes)
                            },
                        )
                        ReadoutRow(
                            stringResource(R.string.kit_readout_sudo),
                            stringResource(
                                if (probe?.sudoUsable == true) {
                                    R.string.kit_value_sudo_on
                                } else {
                                    R.string.kit_value_sudo_off
                                },
                            ),
                        )
                        if (probe != null && probe.helperOutdated) {
                            Text(
                                text = stringResource(R.string.kit_helper_outdated),
                                style = MaterialTheme.typography.bodySmall,
                                color = colors.tertiary,
                            )
                        }
                        state.kitsMessage?.let { note ->
                            Text(
                                text = note,
                                style = MaterialTheme.typography.bodySmall,
                                color = colors.error,
                                maxLines = 2,
                                overflow = TextOverflow.Ellipsis,
                            )
                        }
                        OutlinedButton(
                            onClick = viewModel::refreshKits,
                            enabled = !state.kitsRefreshing && state.status.isRunning,
                            shape = INNER_CONTROL_SHAPE,
                            border = BorderStroke(1.dp, colors.outlineVariant),
                            colors = ButtonDefaults.outlinedButtonColors(
                                containerColor = colors.surfaceContainerHigh,
                                contentColor = colors.onSurface,
                            ),
                            modifier = Modifier.fillMaxWidth().height(COMPACT_ACTION_HEIGHT),
                            contentPadding = PaddingValues(horizontal = 12.dp, vertical = 0.dp),
                        ) {
                            Text(
                                text = stringResource(
                                    if (state.kitsRefreshing) {
                                        R.string.kit_status_checking
                                    } else {
                                        R.string.action_kit_refresh
                                    },
                                ),
                                style = MaterialTheme.typography.labelLarge,
                                maxLines = 1,
                            )
                        }
                    }
                }
                item(key = "kits_agent_context") {
                    val hasCustom = state.userContext.isNotBlank()
                    val contextSummary = when {
                        state.includeSystemContext && hasCustom -> stringResource(R.string.context_summary_both)
                        state.includeSystemContext -> stringResource(R.string.context_summary_app)
                        hasCustom -> stringResource(R.string.context_summary_user)
                        else -> stringResource(R.string.context_summary_off)
                    }
                    Card(
                        onClick = onEditContext,
                        modifier = Modifier.fillMaxWidth(),
                        shape = CARD_SHAPE,
                        border = BorderStroke(1.dp, colors.outlineVariant),
                        colors = CardDefaults.cardColors(containerColor = colors.surfaceContainerLow),
                    ) {
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(horizontal = 12.dp, vertical = 10.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(10.dp),
                        ) {
                            Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(1.dp)) {
                                Text(
                                    text = stringResource(R.string.label_agent_context),
                                    style = MaterialTheme.typography.titleSmall,
                                    color = colors.onSurface,
                                )
                                Text(
                                    text = contextSummary,
                                    style = MaterialTheme.typography.bodySmall,
                                    color = colors.onSurfaceVariant,
                                    maxLines = 2,
                                    overflow = TextOverflow.Ellipsis,
                                )
                            }
                            Text(
                                text = stringResource(R.string.action_edit),
                                style = MaterialTheme.typography.labelLarge,
                                color = colors.primary,
                            )
                        }
                    }
                }
                items(items = KitCatalog.ALL, key = { it.id }) { kit ->
                    KitCard(
                        kit = kit,
                        state = state,
                        onRun = { planKitId = kit.id },
                    )
                }
            }
        }
    }

    planKitId?.let { id ->
        val kit = KitCatalog.byId(id)
        if (kit == null) {
            planKitId = null
        } else {
            KitPlanDialog(
                kit = kit,
                state = state,
                onDismiss = { planKitId = null },
                onConfirm = {
                    planKitId = null
                    onLaunch(kit.id)
                },
            )
        }
    }
}

@Composable
private fun KitCard(kit: Kit, state: LinuxState, onRun: () -> Unit) {
    val colors = MaterialTheme.colorScheme
    val probe = state.kits
    val loadingProbe = state.kitsRefreshing && probe == null
    val status = KitRules.status(kit, probe)
    val eligibility = KitRules.eligibility(kit, state.status, probe)
    val statusLabel = when {
        !kit.enabled -> stringResource(R.string.kit_block_unavailable)
        loadingProbe -> stringResource(R.string.kit_status_checking)
        status is KitStatus.Unknown -> stringResource(R.string.kit_status_unknown)
        status is KitStatus.NotInstalled -> stringResource(R.string.kit_status_not_installed)
        status is KitStatus.Installed -> {
            if (kit.method == KitMethod.DISTRO_PACKAGES || status.version == null) {
                stringResource(R.string.kit_status_installed_unknown)
            } else {
                stringResource(R.string.kit_status_installed, status.version)
            }
        }

        status is KitStatus.UpdateAvailable -> stringResource(R.string.kit_status_update, status.target)
        else -> stringResource(R.string.kit_status_unknown)
    }
    val actionLabel = when (status) {
        is KitStatus.UpdateAvailable -> stringResource(R.string.kit_action_update)
        is KitStatus.Installed -> if (kit.method == KitMethod.VENDOR_RELEASE) {
            stringResource(R.string.kit_action_update)
        } else {
            stringResource(R.string.kit_action_reinstall)
        }
        else -> stringResource(R.string.kit_action_install)
    }
    val blocked = eligibility as? KitEligibility.Blocked
    val enabled = kit.enabled && !loadingProbe && blocked == null && status !is KitStatus.Unknown &&
        !state.busy && state.status.isRunning

    Card(
        modifier = Modifier.fillMaxWidth(),
        shape = CARD_SHAPE,
        border = BorderStroke(1.dp, colors.outlineVariant),
        colors = CardDefaults.cardColors(containerColor = colors.surfaceContainerLow),
    ) {
        Column(
            modifier = Modifier.padding(horizontal = 12.dp, vertical = 10.dp),
            verticalArrangement = Arrangement.spacedBy(4.dp),
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                Text(
                    text = stringResource(kit.titleRes),
                    style = MaterialTheme.typography.titleSmall,
                    color = colors.onSurface,
                    modifier = Modifier.weight(1f),
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
                Text(
                    text = statusLabel,
                    style = MaterialTheme.typography.labelSmall,
                    color = when {
                        !kit.enabled -> colors.onSurfaceVariant
                        status is KitStatus.UpdateAvailable -> colors.primary
                        status is KitStatus.Installed -> colors.secondary
                        else -> colors.onSurfaceVariant
                    },
                    maxLines = 1,
                )
            }
            Text(
                text = stringResource(kit.subtitleRes),
                style = MaterialTheme.typography.bodySmall,
                color = colors.onSurfaceVariant,
                maxLines = 2,
                overflow = TextOverflow.Ellipsis,
            )
            if (kit.enabled && probe != null && KitRules.canBootstrapNode22(kit, probe)) {
                Text(
                    text = stringResource(R.string.body_kit_plan_node22),
                    style = MaterialTheme.typography.bodySmall,
                    color = colors.primary,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis,
                )
            }
            val footerText = when {
                kit.enabled && !loadingProbe && blocked != null -> when {
                    blocked.reasonRes == R.string.kit_block_space -> stringResource(
                        R.string.kit_block_space,
                        formatBytes(KitRules.requiredBytes(kit, probe)),
                    )

                    blocked.arg != null -> stringResource(blocked.reasonRes, blocked.arg)
                    else -> stringResource(blocked.reasonRes)
                }

                kit.enabled && kit.caveatRes != null -> stringResource(kit.caveatRes)
                else -> null
            }
            val footerColor = if (kit.enabled && !loadingProbe && blocked != null) {
                colors.error
            } else {
                colors.onSurfaceVariant
            }
            if (kit.enabled || footerText != null) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(top = 2.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    if (footerText != null) {
                        Text(
                            text = footerText,
                            style = MaterialTheme.typography.labelSmall,
                            color = footerColor,
                            modifier = Modifier.weight(1f),
                            maxLines = 2,
                            overflow = TextOverflow.Ellipsis,
                        )
                    } else {
                        Spacer(modifier = Modifier.weight(1f))
                    }
                    if (kit.enabled) {
                        OutlinedButton(
                            onClick = onRun,
                            enabled = enabled,
                            shape = INNER_CONTROL_SHAPE,
                            border = BorderStroke(1.dp, colors.outlineVariant),
                            colors = ButtonDefaults.outlinedButtonColors(
                                containerColor = colors.surfaceContainerHigh,
                                contentColor = colors.onSurface,
                            ),
                            modifier = Modifier.height(KIT_CARD_ACTION_HEIGHT),
                            contentPadding = PaddingValues(horizontal = 14.dp, vertical = 0.dp),
                        ) {
                            Text(
                                text = actionLabel,
                                style = MaterialTheme.typography.labelMedium,
                                maxLines = 1,
                            )
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun KitPlanDialog(
    kit: Kit,
    state: LinuxState,
    onDismiss: () -> Unit,
    onConfirm: () -> Unit,
) {
    val colors = MaterialTheme.colorScheme
    val probe = state.kits
    val status = KitRules.status(kit, probe)
    val titleRes = when (status) {
        is KitStatus.UpdateAvailable -> R.string.dialog_kit_plan_update
        is KitStatus.Installed -> if (kit.method == KitMethod.VENDOR_RELEASE) {
            R.string.dialog_kit_plan_update
        } else {
            R.string.dialog_kit_plan_reinstall
        }
        else -> R.string.dialog_kit_plan
    }
    val freeBytes = if (probe != null && probe.measured) {
        probe.freeBytes
    } else {
        state.status.rootfsFreeBytes
    }
    val needsSudo = KitRules.requiresSudo(kit, state.status, probe)
    val needsNode22 = probe != null && KitRules.canBootstrapNode22(kit, probe)
    PockdDialog(
        title = stringResource(titleRes, stringResource(kit.titleRes)),
        onDismissRequest = onDismiss,
        dismissButton = {
            PockdDialogAction(
                text = stringResource(R.string.action_cancel),
                onClick = onDismiss,
            )
        },
        confirmButton = {
            PockdDialogAction(
                text = stringResource(R.string.action_kit_run),
                onClick = onConfirm,
            )
        },
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .verticalScroll(rememberScrollState()),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            Text(
                text = stringResource(R.string.label_kit_commands),
                style = MaterialTheme.typography.labelMedium,
                color = colors.onSurfaceVariant,
            )
            Surface(
                shape = RoundedCornerShape(10.dp),
                color = colors.surfaceContainer,
                border = BorderStroke(1.dp, colors.outlineVariant),
                modifier = Modifier.fillMaxWidth(),
            ) {
                Text(
                    text = "pockd-kit install ${kit.id} --confirmed",
                    style = MaterialTheme.typography.bodySmall.copy(
                        fontFamily = FontFamily.Monospace,
                    ),
                    color = colors.onSurfaceVariant,
                    modifier = Modifier.fillMaxWidth().padding(8.dp),
                )
            }
            ReadoutRow(
                label = stringResource(R.string.label_kit_source),
                value = stringResource(kit.sourceRes),
            )
            Text(
                text = stringResource(
                    R.string.label_kit_space,
                    formatBytes(KitRules.requiredBytes(kit, probe)),
                    formatBytes(freeBytes),
                ),
                style = MaterialTheme.typography.bodySmall,
                color = colors.onSurfaceVariant,
            )
            Text(
                text = stringResource(R.string.body_kit_plan_user, kit.id),
                style = MaterialTheme.typography.bodySmall,
                color = colors.onSurfaceVariant,
            )
            if (needsNode22) {
                Text(
                    text = stringResource(R.string.body_kit_plan_node22),
                    style = MaterialTheme.typography.bodySmall,
                    color = colors.primary,
                )
            }
            if (needsSudo) {
                Text(
                    text = stringResource(R.string.body_kit_plan_sudo),
                    style = MaterialTheme.typography.bodySmall,
                    color = colors.error,
                )
            }
        }
    }
}

@Composable
private fun LocalPortsCard(ports: List<dev.nonbiri.pockd.protocol.ListeningPort>) {
    val colors = MaterialTheme.colorScheme
    val context = LocalContext.current
    val visiblePorts = remember(ports) {
        val byPortPid = LinkedHashMap<Pair<Int, Int>, dev.nonbiri.pockd.protocol.ListeningPort>()
        for (entry in ports) {
            val key = entry.port to entry.pid
            val existing = byPortPid[key]
            if (existing == null || (existing.proto == "tcp6" && entry.proto == "tcp")) {
                byPortPid[key] = entry
            }
        }
        byPortPid.values.toList()
    }
    SectionCard(title = stringResource(R.string.label_local_ports)) {
        Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
            visiblePorts.forEach { entry ->
                val previewUrl = ProtocolFrames.localPortPreviewUrl(entry)
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    Text(
                        text = ":${entry.port}",
                        style = MaterialTheme.typography.labelLarge.copy(
                            fontFamily = FontFamily.Monospace,
                            textDirection = TextDirection.Ltr,
                        ),
                        fontWeight = FontWeight.SemiBold,
                        color = colors.primary,
                        maxLines = 1,
                    )
                    Text(
                        text = entry.comm,
                        style = MaterialTheme.typography.bodySmall.copy(
                            fontFamily = FontFamily.Monospace,
                            textDirection = TextDirection.Ltr,
                        ),
                        color = colors.onSurface,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                        modifier = Modifier.weight(1f),
                    )
                    if (!entry.loopback) {
                        Surface(
                            shape = RoundedCornerShape(6.dp),
                            color = colors.tertiaryContainer,
                            contentColor = colors.onTertiaryContainer,
                        ) {
                            Text(
                                text = stringResource(R.string.badge_port_lan),
                                style = MaterialTheme.typography.labelSmall,
                                maxLines = 1,
                                modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.dp),
                            )
                        }
                    }
                    if (previewUrl != null) {
                        CompositionLocalProvider(
                            LocalMinimumInteractiveComponentSize provides Dp.Unspecified,
                        ) {
                            Surface(
                                onClick = {
                                    BrowserLauncher.launch(context, previewUrl, foreground = true)
                                },
                                shape = RoundedCornerShape(8.dp),
                                color = colors.surfaceContainerHigh,
                                contentColor = colors.onSurface,
                                border = BorderStroke(1.dp, colors.outlineVariant),
                                modifier = Modifier.height(26.dp),
                            ) {
                                Box(
                                    contentAlignment = Alignment.Center,
                                    modifier = Modifier.padding(horizontal = 9.dp),
                                ) {
                                    Text(
                                        text = stringResource(R.string.action_open_port),
                                        style = MaterialTheme.typography.labelSmall,
                                        fontWeight = FontWeight.SemiBold,
                                        maxLines = 1,
                                    )
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun ResourcesPowerCard(state: LinuxState) {
    val colors = MaterialTheme.colorScheme
    val stats = state.containerStats
    val battery = state.batteryPower
    SectionCard(title = stringResource(R.string.label_resources_power)) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            if (stats != null) {
                val cpuText = String.format(Locale.US, "%.1f%%", stats.cpuTenths / 10.0)
                val ramBytes = if (stats.totalPssBytes > 0L) stats.totalPssBytes else stats.totalRssBytes
                TelemetryMetricPill(
                    label = stringResource(R.string.metric_cpu_label),
                    value = cpuText,
                    sub = stringResource(R.string.metric_procs_count, stats.processCount),
                    modifier = Modifier.weight(1f),
                )
                TelemetryMetricPill(
                    label = stringResource(R.string.metric_ram_label),
                    value = formatBytes(ramBytes),
                    sub = if (stats.memTotalBytes > 0L) formatBytes(stats.memTotalBytes) else "",
                    modifier = Modifier.weight(1f),
                )
            }
            if (battery != null) {
                val powerVal = when {
                    battery.powerWatts != null -> String.format(Locale.US, "%.1f W", battery.powerWatts)
                    battery.charging -> stringResource(R.string.metric_charging)
                    battery.levelPercent in 0..100 -> "${battery.levelPercent}%"
                    else -> "\u2014"
                }
                val subParts = mutableListOf<String>()
                if (battery.tempC != null) {
                    subParts.add(String.format(Locale.US, "%.1f\u00B0C", battery.tempC))
                }
                if (battery.charging && battery.powerWatts != null) {
                    subParts.add(stringResource(R.string.metric_charging))
                } else if (!battery.charging && battery.drainPctPerHour != null) {
                    subParts.add(stringResource(R.string.metric_drain_per_hour, battery.drainPctPerHour))
                }
                TelemetryMetricPill(
                    label = stringResource(R.string.metric_power_label),
                    value = powerVal,
                    sub = subParts.joinToString(" \u00B7 "),
                    modifier = Modifier.weight(1f),
                )
            }
        }
        if (stats != null && stats.memTotalBytes > 0L) {
            val ramBytes = if (stats.totalPssBytes > 0L) stats.totalPssBytes else stats.totalRssBytes
            val ratio = (ramBytes.toFloat() / stats.memTotalBytes.toFloat()).coerceIn(0f, 1f)
            LinearProgressIndicator(
                progress = { ratio },
                modifier = Modifier
                    .fillMaxWidth()
                    .height(3.dp)
                    .clip(CircleShape),
                color = if (ratio > 0.75f) colors.error else colors.primary,
                trackColor = colors.surfaceContainerHighest,
            )
        }
        if (stats != null && stats.top.isNotEmpty()) {
            Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                stats.top.forEach { proc ->
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Text(
                            text = proc.comm,
                            style = MaterialTheme.typography.labelSmall.copy(
                                fontFamily = FontFamily.Monospace,
                                textDirection = TextDirection.Ltr,
                            ),
                            color = colors.onSurface,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                            modifier = Modifier.weight(1f),
                        )
                        val cpuSuffix = if (proc.cpuTenths > 0) {
                            String.format(Locale.US, " \u00B7 %.1f%%", proc.cpuTenths / 10.0)
                        } else {
                            ""
                        }
                        Text(
                            text = formatBytes(proc.rssBytes) + cpuSuffix,
                            style = MaterialTheme.typography.labelSmall.copy(
                                fontFamily = FontFamily.Monospace,
                            ),
                            color = colors.onSurfaceVariant,
                            maxLines = 1,
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun TelemetryMetricPill(
    label: String,
    value: String,
    sub: String,
    modifier: Modifier = Modifier,
) {
    val colors = MaterialTheme.colorScheme
    Surface(
        modifier = modifier,
        shape = INNER_CONTROL_SHAPE,
        color = colors.surfaceContainerHigh,
        border = BorderStroke(1.dp, colors.outlineVariant.copy(alpha = 0.65f)),
    ) {
        Column(
            modifier = Modifier.padding(horizontal = 8.dp, vertical = 6.dp),
            verticalArrangement = Arrangement.spacedBy(1.dp),
        ) {
            Text(
                text = label,
                style = MaterialTheme.typography.labelSmall,
                color = colors.onSurfaceVariant,
                maxLines = 1,
            )
            Text(
                text = value,
                style = MaterialTheme.typography.labelLarge.copy(fontFamily = FontFamily.Monospace),
                fontWeight = FontWeight.SemiBold,
                color = colors.onSurface,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
            if (sub.isNotEmpty()) {
                Text(
                    text = sub,
                    style = MaterialTheme.typography.labelSmall,
                    color = colors.onSurfaceVariant,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
            }
        }
    }
}

@Composable
private fun RestoredAgentBanner(
    banner: RestoredTabBanner,
    onResume: () -> Unit,
    onDismiss: () -> Unit,
) {
    val colors = MaterialTheme.colorScheme
    val agentName = WorkspaceRestoreRules.agentLabel(banner.agent).ifEmpty { banner.agent }
    val shortCwd = WorkspaceRestoreRules.shortenPath(banner.cwd)
    val dismissCd = stringResource(R.string.cd_dismiss_banner)
    Surface(
        color = colors.surfaceContainerHigh,
        border = BorderStroke(1.dp, colors.primary.copy(alpha = 0.42f)),
        modifier = Modifier.fillMaxWidth(),
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(start = 10.dp, end = 4.dp, top = 4.dp, bottom = 4.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            Box(
                modifier = Modifier
                    .size(6.dp)
                    .clip(CircleShape)
                    .background(colors.primary),
            )
            Text(
                text = stringResource(R.string.banner_resume_agent_label, agentName, shortCwd),
                style = MaterialTheme.typography.labelMedium.copy(textDirection = TextDirection.Ltr),
                color = colors.onSurface,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
                modifier = Modifier.weight(1f),
            )
            CompositionLocalProvider(LocalMinimumInteractiveComponentSize provides Dp.Unspecified) {
                Surface(
                    onClick = onResume,
                    shape = RoundedCornerShape(8.dp),
                    color = colors.primaryContainer,
                    contentColor = colors.onPrimaryContainer,
                    border = BorderStroke(1.dp, colors.primary.copy(alpha = 0.45f)),
                    modifier = Modifier.height(28.dp),
                ) {
                    Box(
                        contentAlignment = Alignment.Center,
                        modifier = Modifier.padding(horizontal = 10.dp),
                    ) {
                        Text(
                            text = stringResource(R.string.action_resume_agent),
                            style = MaterialTheme.typography.labelMedium,
                            fontWeight = FontWeight.SemiBold,
                            maxLines = 1,
                        )
                    }
                }
            }
            Box(
                modifier = Modifier
                    .size(32.dp)
                    .clip(CircleShape)
                    .clickable(role = Role.Button, onClick = onDismiss),
                contentAlignment = Alignment.Center,
            ) {
                Icon(
                    painter = painterResource(R.drawable.ic_close),
                    contentDescription = dismissCd,
                    tint = colors.onSurfaceVariant,
                    modifier = Modifier.size(14.dp),
                )
            }
        }
    }
}

@Composable
private fun SwitchSettingRow(
    title: String,
    subtitle: String?,
    checked: Boolean,
    enabled: Boolean,
    onCheckedChange: (Boolean) -> Unit,
    subtitleColor: Color = MaterialTheme.colorScheme.onSurfaceVariant,
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .heightIn(min = if (subtitle != null) 44.dp else 36.dp)
            .clip(RoundedCornerShape(8.dp))
            .toggleable(
                value = checked,
                enabled = enabled,
                role = Role.Switch,
                onValueChange = onCheckedChange,
            )
            .padding(vertical = 2.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(1.dp)) {
            Text(
                text = title,
                style = MaterialTheme.typography.bodyMedium,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
                color = if (enabled) {
                    MaterialTheme.colorScheme.onSurface
                } else {
                    MaterialTheme.colorScheme.onSurface.copy(alpha = 0.45f)
                },
            )
            if (subtitle != null) {
                Text(
                    text = subtitle,
                    style = MaterialTheme.typography.bodySmall,
                    color = subtitleColor,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis,
                )
            }
        }
        Switch(
            checked = checked,
            enabled = enabled,
            onCheckedChange = null,
            modifier = Modifier.scale(0.84f),
        )
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun ChipSettingRow(
    title: String,
    subtitle: String,
    enabled: Boolean,
    content: @Composable FlowRowScope.() -> Unit,
) {
    val colors = MaterialTheme.colorScheme
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .padding(vertical = 5.dp),
        verticalArrangement = Arrangement.spacedBy(4.dp),
    ) {
        Text(
            text = title,
            style = MaterialTheme.typography.bodyMedium,
            color = if (enabled) colors.onSurface else colors.onSurface.copy(alpha = 0.45f),
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
        )
        Text(
            text = subtitle,
            style = MaterialTheme.typography.bodySmall,
            color = colors.onSurfaceVariant,
            maxLines = 2,
            overflow = TextOverflow.Ellipsis,
        )
        FlowRow(
            horizontalArrangement = Arrangement.spacedBy(4.dp),
            verticalArrangement = Arrangement.spacedBy(4.dp),
            content = content,
        )
    }
}

@Composable
private fun CompactFilterChip(
    selected: Boolean,
    enabled: Boolean,
    label: String,
    leadingSwatchBg: Color? = null,
    leadingSwatchBorder: Color? = null,
    onClick: () -> Unit,
) {
    val colors = MaterialTheme.colorScheme
    FilterChip(
        selected = selected,
        enabled = enabled,
        onClick = onClick,
        shape = CircleShape,
        modifier = Modifier.height(CHIP_HEIGHT),
        leadingIcon = if (leadingSwatchBg != null) {
            {
                val swatchAlpha = if (enabled) 1f else 0.38f
                Box(
                    modifier = Modifier
                        .size(12.dp)
                        .clip(CircleShape)
                        .background(leadingSwatchBg.copy(alpha = leadingSwatchBg.alpha * swatchAlpha))
                        .border(
                            width = 1.5.dp,
                            color = (leadingSwatchBorder ?: colors.outlineVariant).let { borderColor ->
                                borderColor.copy(alpha = borderColor.alpha * swatchAlpha)
                            },
                            shape = CircleShape,
                        ),
                )
            }
        } else {
            null
        },
        label = {
            Text(
                text = label,
                style = MaterialTheme.typography.labelMedium,
                maxLines = 1,
            )
        },
        colors = FilterChipDefaults.filterChipColors(
            selectedContainerColor = colors.primaryContainer,
            selectedLabelColor = colors.onPrimaryContainer,
        ),
        border = BorderStroke(
            1.dp,
            if (selected) colors.primary.copy(alpha = 0.42f) else colors.outlineVariant,
        ),
    )
}

@Composable
private fun keepAwakeStatusText(state: LinuxState): String = when {
    state.keepAwakeTrip == GuardTrip.TIMEOUT -> stringResource(
        R.string.notification_keep_awake_guard_timeout,
        stringResource(KeepAwakeLabels.timeoutRes(state.keepAwakeTimeout)),
    )

    state.keepAwakeTrip == GuardTrip.LOW_BATTERY -> stringResource(
        R.string.notification_keep_awake_guard_battery,
        state.keepAwakeTripPercent.coerceAtLeast(0),
    )

    !state.keepAwake -> stringResource(R.string.notification_keep_awake_off)

    state.keepAwakeRemainingMinutes >= 0 -> stringResource(
        if (state.keepScreenOn) {
            R.string.notification_keep_awake_screen_on_remaining
        } else {
            R.string.notification_keep_awake_on_remaining
        },
        formatRemainingMinutes(state.keepAwakeRemainingMinutes),
    )

    state.keepAwakeFloor != BatteryFloor.OFF -> stringResource(
        if (state.keepScreenOn) {
            R.string.notification_keep_awake_screen_on_floor
        } else {
            R.string.notification_keep_awake_on_floor
        },
        state.keepAwakeFloor.percent,
    )

    else -> stringResource(
        if (state.keepScreenOn) {
            R.string.notification_keep_awake_screen_on
        } else {
            R.string.notification_keep_awake_on
        },
    )
}

@Composable
private fun formatRemainingMinutes(totalMinutes: Int): String {
    val safe = totalMinutes.coerceAtLeast(0)
    return if (safe >= 60) {
        stringResource(R.string.value_duration_hm, safe / 60, safe % 60)
    } else {
        stringResource(R.string.value_duration_m, safe)
    }
}

@Composable
private fun FsckChip(fsckStatus: String) {
    val colors = MaterialTheme.colorScheme
    val spec = when (fsckStatus) {
        "clean" -> Triple(R.string.chip_fsck_clean, colors.surfaceContainerHigh, colors.onSurfaceVariant)
        "repaired" -> Triple(R.string.chip_fsck_repaired, colors.tertiaryContainer, colors.onTertiaryContainer)
        "failed" -> Triple(R.string.chip_fsck_failed, colors.errorContainer, colors.onErrorContainer)
        else -> return
    }
    val borderColor = when (fsckStatus) {
        "repaired" -> colors.tertiary.copy(alpha = 0.40f)
        "failed" -> colors.error.copy(alpha = 0.40f)
        else -> colors.outlineVariant
    }
    Surface(
        shape = CircleShape,
        color = spec.second,
        contentColor = spec.third,
        border = BorderStroke(1.dp, borderColor),
    ) {
        Text(
            text = stringResource(spec.first),
            style = MaterialTheme.typography.labelSmall,
            maxLines = 1,
            modifier = Modifier.padding(horizontal = 8.dp, vertical = 2.dp),
        )
    }
}

@Composable
internal fun SectionCard(
    title: String,
    modifier: Modifier = Modifier,
    trailing: (@Composable () -> Unit)? = null,
    content: @Composable ColumnScope.() -> Unit,
) {
    val colors = MaterialTheme.colorScheme
    Card(
        modifier = modifier.fillMaxWidth(),
        shape = CARD_SHAPE,
        border = BorderStroke(1.dp, colors.outlineVariant),
        colors = CardDefaults.cardColors(containerColor = colors.surfaceContainerLow),
    ) {
        Column(
            modifier = Modifier.padding(horizontal = 12.dp, vertical = 10.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp),
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                Text(
                    text = title,
                    style = MaterialTheme.typography.titleSmall,
                    color = colors.onSurfaceVariant,
                    modifier = Modifier.weight(1f),
                    maxLines = 1,
                )
                trailing?.invoke()
            }
            content()
        }
    }
}

@Composable
private fun ReadoutRow(label: String, value: String) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        Text(
            text = label,
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.weight(1f),
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
        )
        Text(
            text = value,
            style = MaterialTheme.typography.labelMedium,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
        )
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun CustomizeTabDialog(
    initialName: String,
    initialColor: TabColor,
    existingTabs: List<String>,
    onDismiss: () -> Unit,
    onSave: (String, TabColor) -> Unit,
) {
    val colors = MaterialTheme.colorScheme
    var name by remember(initialName) { mutableStateOf(initialName) }
    var selectedColor by remember(initialName, initialColor) { mutableStateOf(initialColor) }
    val duplicate = name != initialName && existingTabs.contains(name)
    val invalidChars = name.isNotEmpty() && !ProtocolFrames.isValidSessionName(name)
    val validName = ProtocolFrames.isValidSessionName(name) && !duplicate
    val hasChanges = name != initialName || selectedColor != initialColor

    PockdDialog(
        title = stringResource(R.string.dialog_customize_tab),
        onDismissRequest = onDismiss,
        dismissButton = {
            PockdDialogAction(
                text = stringResource(R.string.action_cancel),
                onClick = onDismiss,
            )
        },
        confirmButton = {
            PockdDialogAction(
                text = stringResource(R.string.action_save),
                enabled = validName && hasChanges,
                onClick = { onSave(name, selectedColor) },
            )
        },
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .verticalScroll(rememberScrollState()),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            OutlinedTextField(
                value = name,
                onValueChange = { name = it.trim() },
                modifier = Modifier.fillMaxWidth(),
                singleLine = true,
                isError = duplicate || invalidChars,
                label = { Text(text = stringResource(R.string.hint_session)) },
                supportingText = when {
                    duplicate -> {
                        { Text(text = stringResource(R.string.error_tab_name_exists)) }
                    }

                    invalidChars -> {
                        { Text(text = stringResource(R.string.error_tab_name_invalid)) }
                    }

                    else -> null
                },
                textStyle = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace),
            )
            Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Text(
                    text = stringResource(R.string.label_tab_color),
                    style = MaterialTheme.typography.labelMedium,
                    color = colors.onSurfaceVariant,
                )
                FlowRow(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(4.dp),
                    verticalArrangement = Arrangement.spacedBy(4.dp),
                ) {
                    TabColor.entries.forEach { option ->
                        val active = option == selectedColor
                        val fill = if (option == TabColor.DEFAULT) {
                            colors.surfaceContainerHighest
                        } else {
                            Color(option.accentArgb)
                        }
                        val colorLabel = stringResource(
                            when (option) {
                                TabColor.DEFAULT -> R.string.cd_tab_color_default
                                TabColor.BLUE -> R.string.cd_tab_color_blue
                                TabColor.EMERALD -> R.string.cd_tab_color_emerald
                                TabColor.AMBER -> R.string.cd_tab_color_amber
                                TabColor.ROSE -> R.string.cd_tab_color_rose
                                TabColor.VIOLET -> R.string.cd_tab_color_violet
                                TabColor.CYAN -> R.string.cd_tab_color_cyan
                            },
                        )
                        Box(
                            modifier = Modifier
                                .size(36.dp)
                                .clip(CircleShape)
                                .clickable(
                                    role = Role.RadioButton,
                                    onClick = { selectedColor = option },
                                )
                                .semantics { contentDescription = colorLabel },
                            contentAlignment = Alignment.Center,
                        ) {
                            Box(
                                modifier = Modifier
                                    .size(26.dp)
                                    .clip(CircleShape)
                                    .then(
                                        if (active) {
                                            Modifier.border(2.dp, colors.onSurface, CircleShape)
                                        } else {
                                            Modifier.border(1.dp, colors.outlineVariant, CircleShape)
                                        },
                                    )
                                    .padding(3.dp),
                                contentAlignment = Alignment.Center,
                            ) {
                                Box(
                                    modifier = Modifier
                                        .fillMaxSize()
                                        .clip(CircleShape)
                                        .background(fill),
                                )
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun NewSessionDialog(onDismiss: () -> Unit, onConfirm: (String) -> Unit) {
    var name by remember { mutableStateOf("") }
    PockdDialog(
        title = stringResource(R.string.dialog_new_session),
        onDismissRequest = onDismiss,
        dismissButton = {
            PockdDialogAction(
                text = stringResource(R.string.action_cancel),
                onClick = onDismiss,
            )
        },
        confirmButton = {
            PockdDialogAction(
                text = stringResource(R.string.action_create),
                enabled = ProtocolFrames.isValidSessionName(name),
                onClick = { onConfirm(name) },
            )
        },
    ) {
        OutlinedTextField(
            value = name,
            onValueChange = { name = it.trim() },
            modifier = Modifier.fillMaxWidth(),
            singleLine = true,
            label = { Text(text = stringResource(R.string.hint_session)) },
            textStyle = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace),
        )
    }
}

@Composable
private fun AgentContextDialog(
    initialIncludeSystem: Boolean,
    initialUserPrompt: String,
    onDismiss: () -> Unit,
    onSave: (Boolean, String) -> Unit,
) {
    val colors = MaterialTheme.colorScheme
    var includeSystem by remember { mutableStateOf(initialIncludeSystem) }
    var userPrompt by remember { mutableStateOf(initialUserPrompt) }
    var previewOpen by remember { mutableStateOf(false) }

    val composedBytes = remember(includeSystem, userPrompt) {
        AgentContext.compose(includeSystem, userPrompt).toByteArray(Charsets.UTF_8).size
    }
    val maxKb = ProtocolFrames.MAX_CONTEXT_BYTES / 1024
    val usedKb = (composedBytes + 1023) / 1024

    PockdDialog(
        title = stringResource(R.string.dialog_agent_context),
        onDismissRequest = onDismiss,
        footerLeading = {
            Text(
                text = stringResource(R.string.value_context_bytes, usedKb, maxKb),
                style = MaterialTheme.typography.labelSmall,
                color = if (composedBytes >= ProtocolFrames.MAX_CONTEXT_BYTES) {
                    colors.error
                } else {
                    colors.onSurfaceVariant
                },
                maxLines = 1,
            )
        },
        dismissButton = {
            PockdDialogAction(
                text = stringResource(R.string.action_cancel),
                onClick = onDismiss,
            )
        },
        confirmButton = {
            PockdDialogAction(
                text = stringResource(R.string.action_save),
                onClick = { onSave(includeSystem, userPrompt) },
            )
        },
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .verticalScroll(rememberScrollState()),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            SwitchSettingRow(
                title = stringResource(R.string.label_system_context),
                subtitle = stringResource(R.string.subtitle_system_context),
                checked = includeSystem,
                enabled = true,
                onCheckedChange = { includeSystem = it },
            )
            Text(
                text = stringResource(R.string.subtitle_agent_context_files),
                style = MaterialTheme.typography.bodySmall,
                color = colors.onSurfaceVariant,
            )
            if (includeSystem) {
                Text(
                    text = if (previewOpen) {
                        stringResource(R.string.action_hide_app_prompt)
                    } else {
                        stringResource(R.string.action_show_app_prompt)
                    },
                    style = MaterialTheme.typography.labelMedium,
                    color = colors.primary,
                    modifier = Modifier
                        .clip(RoundedCornerShape(6.dp))
                        .clickable { previewOpen = !previewOpen }
                        .padding(vertical = 2.dp),
                )
                if (previewOpen) {
                    Surface(
                        shape = RoundedCornerShape(10.dp),
                        color = colors.surfaceContainer,
                        border = BorderStroke(1.dp, colors.outlineVariant),
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Text(
                            text = AgentContext.DEFAULT_SYSTEM_PROMPT,
                            style = MaterialTheme.typography.bodySmall.copy(
                                fontFamily = FontFamily.Monospace,
                            ),
                            color = colors.onSurfaceVariant,
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(8.dp),
                        )
                    }
                }
            }
            OutlinedTextField(
                value = userPrompt,
                onValueChange = { userPrompt = it },
                modifier = Modifier.fillMaxWidth(),
                label = { Text(text = stringResource(R.string.label_user_context)) },
                placeholder = { Text(text = stringResource(R.string.hint_user_context)) },
                minLines = 3,
                maxLines = 5,
                textStyle = MaterialTheme.typography.bodySmall,
            )
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun UsbDevicesDialog(
    state: LinuxState,
    onDismiss: () -> Unit,
    onRefresh: () -> Unit,
    onGrant: (UsbDeviceSummary) -> Unit,
    onRevoke: (String) -> Unit,
) {
    val colors = MaterialTheme.colorScheme
    val usb = state.usb
    val containerRunning = state.status.isRunning
    LaunchedEffect(usb.revision) {
        if (!usb.listed && !usb.listing && state.paired && state.reachable && usb.supported) {
            onRefresh()
        }
    }
    PockdDialog(
        title = stringResource(R.string.title_usb_devices),
        onDismissRequest = onDismiss,
        dismissButton = {
            PockdDialogAction(
                text = stringResource(R.string.action_close),
                onClick = onDismiss,
            )
        },
        confirmButton = {
            PockdDialogAction(
                text = stringResource(R.string.action_usb_refresh),
                enabled = !usb.listing,
                onClick = onRefresh,
            )
        },
    ) {
        Column(
            modifier = Modifier.fillMaxWidth(),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            if (!containerRunning) {
                Text(
                    text = stringResource(R.string.warning_usb_stopped),
                    style = MaterialTheme.typography.bodySmall,
                    color = colors.tertiary,
                )
            }
            if (!usb.lastError.isNullOrBlank()) {
                Surface(
                    shape = RoundedCornerShape(10.dp),
                    color = colors.errorContainer,
                    contentColor = colors.onErrorContainer,
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Text(
                        text = usb.lastError,
                        style = MaterialTheme.typography.bodySmall,
                        modifier = Modifier.padding(10.dp),
                    )
                }
            }
            if (usb.lockdown) {
                Text(
                    text = stringResource(R.string.warning_usb_lockdown),
                    style = MaterialTheme.typography.bodySmall,
                    color = colors.primary,
                )
            }
            if (usb.devices.isEmpty()) {
                Text(
                    text = stringResource(R.string.empty_usb_none),
                    style = MaterialTheme.typography.bodySmall,
                    color = colors.onSurfaceVariant,
                )
            } else {
                LazyColumn(
                    modifier = Modifier
                        .fillMaxWidth()
                        .weight(1f, fill = false),
                    verticalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    items(usb.devices, key = { it.id }) { device ->
                        val activeGrant = usb.grants.firstOrNull { it.id == device.id }
                        UsbDeviceRow(
                            device = device,
                            grantNode = activeGrant?.node,
                            policy = usb.policy,
                            containerRunning = containerRunning,
                            busy = state.busy || usb.listing,
                            onGrant = { onGrant(device) },
                            onRevoke = { onRevoke(device.id) },
                        )
                    }
                }
            }
            if (usb.hidden > 0) {
                Text(
                    text = stringResource(R.string.usb_hidden_count, usb.hidden),
                    style = MaterialTheme.typography.labelMedium,
                    color = colors.onSurfaceVariant,
                )
                Text(
                    text = stringResource(R.string.warning_usb_ineligible),
                    style = MaterialTheme.typography.bodySmall,
                    color = colors.onSurfaceVariant,
                )
            }
            if (usb.supported && !state.status.usbUevents) {
                Text(
                    text = stringResource(R.string.warning_usb_no_uevents),
                    style = MaterialTheme.typography.bodySmall,
                    color = colors.tertiary,
                )
            }
        }
    }
}

@Composable
private fun UsbDeviceRow(
    device: UsbDeviceSummary,
    grantNode: String?,
    policy: String,
    containerRunning: Boolean,
    busy: Boolean,
    onGrant: () -> Unit,
    onRevoke: () -> Unit,
) {
    val colors = MaterialTheme.colorScheme
    val kindLabel = if (device.supportsSerial) {
        stringResource(R.string.usb_kind_serial)
    } else {
        stringResource(R.string.usb_kind_raw)
    }
    Row(
        modifier = Modifier.fillMaxWidth(),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(1.dp)) {
            Text(
                text = formatUsbDeviceTitle(device),
                style = MaterialTheme.typography.bodyMedium,
                color = colors.onSurface,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
            Text(
                text = formatUsbSubtitle(device),
                style = MaterialTheme.typography.labelSmall.copy(fontFamily = FontFamily.Monospace),
                color = colors.onSurfaceVariant,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
            if (device.granted && !grantNode.isNullOrBlank()) {
                Text(
                    text = stringResource(R.string.usb_granted_node, grantNode),
                    style = MaterialTheme.typography.labelSmall.copy(fontFamily = FontFamily.Monospace),
                    color = colors.primary,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
            } else {
                Text(
                    text = if (!device.supportsSerial && policy == UsbInventory.POLICY_SERIAL) {
                        stringResource(R.string.usb_no_serial_driver)
                    } else {
                        kindLabel
                    },
                    style = MaterialTheme.typography.labelSmall,
                    color = colors.onSurfaceVariant,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
            }
        }
        if (device.granted) {
            OutlinedButton(
                onClick = onRevoke,
                enabled = !busy,
                shape = INNER_CONTROL_SHAPE,
                border = BorderStroke(1.dp, colors.error.copy(alpha = 0.55f)),
                colors = ButtonDefaults.outlinedButtonColors(
                    containerColor = colors.errorContainer.copy(alpha = 0.35f),
                    contentColor = colors.error,
                ),
                modifier = Modifier.height(COMPACT_ACTION_HEIGHT),
                contentPadding = PaddingValues(horizontal = 12.dp, vertical = 0.dp),
            ) {
                Text(
                    text = stringResource(R.string.action_usb_revoke),
                    style = MaterialTheme.typography.labelLarge,
                    maxLines = 1,
                )
            }
        } else {
            OutlinedButton(
                onClick = onGrant,
                enabled = containerRunning && !busy && !UsbStateRules.refusedByLockdown(device, policy),
                shape = INNER_CONTROL_SHAPE,
                border = BorderStroke(1.dp, colors.outlineVariant),
                colors = ButtonDefaults.outlinedButtonColors(
                    containerColor = colors.surfaceContainerHigh,
                    contentColor = colors.onSurface,
                ),
                modifier = Modifier.height(COMPACT_ACTION_HEIGHT),
                contentPadding = PaddingValues(horizontal = 12.dp, vertical = 0.dp),
            ) {
                Text(
                    text = stringResource(R.string.action_usb_grant),
                    style = MaterialTheme.typography.labelLarge,
                    maxLines = 1,
                )
            }
        }
    }
}

@Composable
private fun ResizeRootfsDialog(
    state: LinuxState,
    onDismiss: () -> Unit,
    onStopContainer: () -> Unit,
    onConfirmExpand: (Long) -> Unit,
) {
    val colors = MaterialTheme.colorScheme
    val running = state.status.isRunning
    val resizeBaseBytes = if (state.status.rootfsImageBytes > 0L) {
        state.status.rootfsImageBytes
    } else {
        state.status.rootfsTotalBytes
    }
    val options = remember(resizeBaseBytes, state.status.dataFreeBytes) {
        computeExpandOptions(resizeBaseBytes, state.status.dataFreeBytes)
    }
    var selectedTargetMb by remember(options) {
        mutableStateOf(options.firstOrNull()?.targetMb)
    }

    PockdDialog(
        title = stringResource(R.string.dialog_expand_rootfs),
        onDismissRequest = onDismiss,
        dismissButton = {
            PockdDialogAction(
                text = stringResource(R.string.action_cancel),
                onClick = onDismiss,
            )
        },
        confirmButton = {
            if (running) {
                PockdDialogAction(
                    text = stringResource(R.string.action_stop_container),
                    enabled = !state.busy,
                    color = colors.error,
                    onClick = onStopContainer,
                )
            } else {
                PockdDialogAction(
                    text = stringResource(R.string.action_expand),
                    enabled = selectedTargetMb != null && !state.busy,
                    onClick = { selectedTargetMb?.let(onConfirmExpand) },
                )
            }
        },
    ) {
        Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
            if (running) {
                Text(
                    text = stringResource(R.string.body_expand_stop_required),
                    style = MaterialTheme.typography.bodySmall,
                    color = colors.onSurfaceVariant,
                )
            } else {
                Text(
                    text = stringResource(
                        R.string.body_expand_current,
                        formatBytes(resizeBaseBytes),
                        formatBytes(state.status.dataFreeBytes),
                    ),
                    style = MaterialTheme.typography.bodySmall,
                    color = colors.onSurfaceVariant,
                )
                if (options.isEmpty()) {
                    Text(
                        text = stringResource(R.string.body_expand_no_space),
                        style = MaterialTheme.typography.bodySmall,
                        color = colors.error,
                    )
                } else {
                    FlowRow(
                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                        verticalArrangement = Arrangement.spacedBy(4.dp),
                    ) {
                        options.forEach { option ->
                            FilterChip(
                                selected = selectedTargetMb == option.targetMb,
                                onClick = { selectedTargetMb = option.targetMb },
                                label = {
                                    Text(
                                        text = stringResource(R.string.chip_expand_option, option.addGb),
                                        maxLines = 1,
                                    )
                                },
                                colors = FilterChipDefaults.filterChipColors(
                                    selectedContainerColor = colors.primaryContainer,
                                    selectedLabelColor = colors.onPrimaryContainer,
                                ),
                            )
                        }
                    }
                    selectedTargetMb?.let { target ->
                        Text(
                            text = stringResource(
                                R.string.body_expand_preview,
                                formatBytes(target * 1048576L),
                            ),
                            style = MaterialTheme.typography.labelMedium,
                            color = colors.primary,
                        )
                    }
                }
            }
        }
    }
}

private const val RESIZE_RESERVE_BYTES = 512L * 1024L * 1024L
private val TOP_BAR_HEIGHT = 38.dp
private val ICON_BUTTON_SIZE = 34.dp
private val TOGGLE_CHIP_SIZE = 30.dp
private val CHIP_HEIGHT = 30.dp
private val TAB_ADD_SIZE = 30.dp
private val ICON_SIZE = 18.dp
private val TAB_PILL_HEIGHT = 30.dp
private val TAB_DOT_SIZE = 6.dp
private val TAB_CLOSE_SIZE = 18.dp
private val TAB_CLOSE_TOUCH_SIZE = 30.dp
private val TAB_PILL_GAP = 6.dp
private val TAB_STRIP_FADE_WIDTH = 16.dp
private val TAB_LABEL_MAX_WIDTH = 96.dp
private const val TAB_PILL_IDLE_ALPHA = 0.55f
private val TAB_SHAPE = RoundedCornerShape(10.dp)
private val ACTIVE_WORKING_MINT = Color(0xFF68D6A5)
private val ACTIVE_WORKING_LIGHT = Color(0xFF1F8A5B)
private val ATTENTION_AMBER = Color(0xFFF59E0B)
private val ATTENTION_AMBER_LIGHT = Color(0xFFD97706)
private const val TAB_PILL_TINT = 0.12f
private const val TAB_PULSE_MS = 1400
private const val TAB_PULSE_MIN_ALPHA = 0.42f
private const val TAB_ACTIVITY_TICK_MS = 1000L
private val ACTION_HEIGHT = 44.dp
private const val FEEDBACK_MS = 2600L
private val CONTROLS_TOP_BAR_HEIGHT = 42.dp
internal val CONTROLS_ACTION_HEIGHT = 36.dp
private val KIT_CARD_ACTION_HEIGHT = 34.dp
internal val COMPACT_ACTION_HEIGHT = 32.dp
private val CONTROLS_MAX_WIDTH = 560.dp
internal val CARD_SHAPE = RoundedCornerShape(16.dp)
internal val INNER_CONTROL_SHAPE = RoundedCornerShape(11.dp)
private const val CONTROLS_ENTER_MS = 150
private const val CONTROLS_EXIT_MS = 120
private const val CONTROLS_REFRESH_DELAY_MS = 180L
private const val CLIPBOARD_LABEL = "terminal"
internal const val CONTROLS_TOP_BAR_HEIGHT_DP = 42
internal const val CONTROLS_TABS_BLOCK_HEIGHT_DP = 44
internal const val CONTAINER_CARD_HEIGHT_DP = 96
internal const val STORAGE_CARD_HEIGHT_DP = 110
internal const val KITS_CARD_HEIGHT_DP = 60
internal const val HANDOFF_CARD_HEIGHT_DP = 104
internal const val SUDO_CARD_HEIGHT_DP = 56
internal const val USB_CARD_HEIGHT_DP = 60
internal const val USB_CHIP_ROW_HEIGHT_DP = 32
internal const val CONTAINER_TAB_PADDING_DP = 28
