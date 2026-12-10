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
import androidx.compose.animation.core.tween
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.slideInVertically
import androidx.compose.animation.slideOutVertically
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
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
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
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
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.scale
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.IntOffset
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import java.util.Locale
import kotlin.math.roundToInt
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.StateFlow
import dev.nonbiri.pockd.BuildConfig
import dev.nonbiri.pockd.R
import dev.nonbiri.pockd.protocol.DaemonStatus
import dev.nonbiri.pockd.protocol.ProtocolFrames
import dev.nonbiri.pockd.service.AgentContext
import dev.nonbiri.pockd.service.BrowserLauncher
import dev.nonbiri.pockd.service.DaemonMode
import dev.nonbiri.pockd.service.Feedback
import dev.nonbiri.pockd.service.LinuxState
import dev.nonbiri.pockd.service.PtySessionController
import dev.nonbiri.pockd.service.PtyState
import dev.nonbiri.pockd.terminal.QuickKeyStrip
import dev.nonbiri.pockd.terminal.TerminalCanvas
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

    var controlsOpen by remember { mutableStateOf(false) }
    var selectedTab by rememberSaveable { mutableStateOf(ControlsTab.CONTAINER) }
    var expandPairingOnOpen by remember { mutableStateOf(false) }
    var sessionDialogOpen by remember { mutableStateOf(false) }
    var contextDialogOpen by remember { mutableStateOf(false) }
    var resizeDialogOpen by remember { mutableStateOf(false) }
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

    LaunchedEffect(state.paired, state.reachable, state.status.state) {
        val ready = state.paired && state.reachable && state.status.isRunning
        val idle = ptyState is PtyState.Detached || ptyState is PtyState.Failed ||
            ptyState is PtyState.Exited
        if (ready && idle) {
            val target = session.takeIf { it in state.tabs }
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

    LaunchedEffect(controlsOpen, sessionDialogOpen, contextDialogOpen, resizeDialogOpen, terminalMenuOpen) {
        if (!controlsOpen && !sessionDialogOpen && !contextDialogOpen && !resizeDialogOpen && !terminalMenuOpen) {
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
                onToggleKeepAwake = viewModel::toggleKeepAwake,
                onToggleSoftKeys = viewModel::toggleSoftKeys,
                onOpenControls = { openControls(false) },
            )
            HorizontalDivider(thickness = 1.dp, color = MaterialTheme.colorScheme.outlineVariant)
            Box(modifier = Modifier.fillMaxWidth().weight(1f)) {
                TerminalPane(
                    state = state,
                    ptyState = ptyState,
                    revisionFlow = viewModel.revision,
                    controller = viewModel.controller,
                    stickyCtrl = stickyCtrl,
                    stickyAlt = stickyAlt,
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
                    onClose = { controlsOpen = false },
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
    onSelectTab: (String) -> Unit,
    onNewTab: () -> Unit,
    onCloseTab: (String) -> Unit,
    onToggleKeepAwake: () -> Unit,
    onToggleSoftKeys: () -> Unit,
    onOpenControls: () -> Unit,
) {
    val colors = MaterialTheme.colorScheme
    val running = state.paired && state.reachable && state.status.isRunning
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .height(TOP_BAR_HEIGHT)
            .padding(start = 8.dp, end = 4.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        if (running) {
            Row(
                modifier = Modifier
                    .weight(1f)
                    .horizontalScroll(rememberScrollState()),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(5.dp),
            ) {
                state.tabs.forEach { tabName ->
                    val selected = tabName == activeSession
                    TabChip(
                        name = tabName,
                        selected = selected,
                        showClose = selected && state.tabs.size > 1,
                        onSelect = { onSelectTab(tabName) },
                        onClose = { onCloseTab(tabName) },
                    )
                }
                Surface(
                    onClick = onNewTab,
                    shape = CircleShape,
                    color = colors.surfaceContainerHigh,
                    contentColor = colors.onSurfaceVariant,
                    border = BorderStroke(1.dp, colors.outlineVariant),
                    modifier = Modifier.size(TAB_ADD_SIZE),
                ) {
                    Box(contentAlignment = Alignment.Center) {
                        Icon(
                            painter = painterResource(R.drawable.ic_plus),
                            contentDescription = stringResource(R.string.cd_new_tab),
                            modifier = Modifier.size(16.dp),
                        )
                    }
                }
            }
            Spacer(modifier = Modifier.width(4.dp))
            TopBarIconToggle(
                iconRes = R.drawable.ic_keep_awake,
                contentDescription = stringResource(R.string.cd_keep_awake),
                active = state.keepAwake,
                onClick = onToggleKeepAwake,
            )
            TopBarIconToggle(
                iconRes = R.drawable.ic_keyboard,
                contentDescription = stringResource(R.string.cd_quick_keys),
                active = state.softKeys,
                onClick = onToggleSoftKeys,
            )
        } else {
            StatusPill(state = state, onClick = onOpenControls)
            Spacer(modifier = Modifier.weight(1f))
        }
        val alertDotColor = when {
            !state.paired || state.daemonUpgradeRequired ||
                state.status.fsckStatus == "failed" || isRootfsLowSpace(state.status) -> colors.error
            state.update.appUpdateAvailable || state.update.daemonUpdateAvailable -> colors.primary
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
                            .size(6.dp)
                            .clip(CircleShape)
                            .background(alertDotColor),
                    )
                }
            }
        }
    }
}

@Composable
private fun TabChip(
    name: String,
    selected: Boolean,
    showClose: Boolean,
    onSelect: () -> Unit,
    onClose: () -> Unit,
) {
    val colors = MaterialTheme.colorScheme
    Surface(
        onClick = onSelect,
        shape = CircleShape,
        color = if (selected) colors.primaryContainer else colors.surfaceContainerHigh,
        contentColor = if (selected) colors.onPrimaryContainer else colors.onSurfaceVariant,
        border = BorderStroke(
            1.dp,
            if (selected) colors.primary.copy(alpha = 0.45f) else colors.outlineVariant,
        ),
    ) {
        Row(
            modifier = Modifier.padding(
                start = 11.dp,
                end = if (showClose) 6.dp else 11.dp,
                top = 5.dp,
                bottom = 5.dp,
            ),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(5.dp),
        ) {
            Text(
                text = name,
                style = MaterialTheme.typography.labelMedium,
                fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Medium,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
            if (showClose) {
                Box(
                    modifier = Modifier
                        .size(22.dp)
                        .clip(CircleShape)
                        .clickable(onClick = onClose),
                    contentAlignment = Alignment.Center,
                ) {
                    Icon(
                        painter = painterResource(R.drawable.ic_close),
                        contentDescription = stringResource(R.string.cd_close_tab),
                        modifier = Modifier.size(13.dp),
                    )
                }
            }
        }
    }
}

@Composable
private fun TopBarIconToggle(
    iconRes: Int,
    contentDescription: String,
    active: Boolean,
    onClick: () -> Unit,
) {
    val colors = MaterialTheme.colorScheme
    Surface(
        onClick = onClick,
        shape = CircleShape,
        color = if (active) colors.secondaryContainer else Color.Transparent,
        contentColor = if (active) colors.onSecondaryContainer else colors.onSurfaceVariant,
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
    focusTicket: Int,
    onGeometry: (Int, Int) -> Unit,
    onKeyPayload: (ByteArray) -> Unit,
    onScroll: (Int, Int, Int) -> Unit,
    onStickyConsumed: () -> Unit,
    onPaste: () -> Unit,
    onLongPress: (Float, Float, Int, Int) -> Unit,
    onSingleTap: (Int, Int, Int) -> Boolean,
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

        else -> TerminalCanvas(
            revisionFlow = revisionFlow,
            fontSizeSp = state.fontSizeSp,
            appCursorKeys = { controller.withBuffer { it.applicationCursorKeys } },
            accessibilityLabel = stringResource(R.string.cd_terminal),
            modifier = Modifier.padding(horizontal = 4.dp),
            stickyCtrl = stickyCtrl,
            stickyAlt = stickyAlt,
            focusTicket = focusTicket,
            onGeometry = onGeometry,
            onKeyPayload = onKeyPayload,
            onScroll = onScroll,
            onStickyConsumed = onStickyConsumed,
            onPaste = onPaste,
            onLongPress = onLongPress,
            onSingleTap = onSingleTap,
            draw = { canvas, context, rows, cursorOn ->
                controller.withBuffer { buffer ->
                    renderTerminal(canvas, buffer, context, rows, cursorOn)
                }
            },
        )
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
    onClose: () -> Unit,
) {
    val colors = MaterialTheme.colorScheme
    val containerAlert = when {
        state.paired && state.reachable &&
            (state.status.fsckStatus == "failed" || isRootfsLowSpace(state.status)) -> colors.error
        state.paired && state.reachable && state.status.fsckStatus == "repaired" -> colors.tertiary
        else -> null
    }
    val systemAlert = when {
        !state.paired || state.daemonUpgradeRequired -> colors.error
        state.update.appUpdateAvailable || state.update.daemonUpdateAvailable -> colors.primary
        else -> null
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
                        modifier = Modifier.padding(horizontal = 8.dp),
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
    onClose: () -> Unit,
) {
    val colors = MaterialTheme.colorScheme
    val running = state.paired && state.reachable && state.status.isRunning

    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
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
                    Row(
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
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
                            contentPadding = PaddingValues(horizontal = 12.dp, vertical = 0.dp),
                        ) {
                            Text(
                                text = stringResource(R.string.action_stop_container),
                                style = MaterialTheme.typography.labelLarge,
                                maxLines = 1,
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
                            contentPadding = PaddingValues(horizontal = 12.dp, vertical = 0.dp),
                        ) {
                            Text(
                                text = stringResource(R.string.action_sync_dns),
                                style = MaterialTheme.typography.labelLarge,
                                maxLines = 1,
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

                SwitchSettingRow(
                    title = stringResource(R.string.label_fullscreen),
                    subtitle = stringResource(R.string.subtitle_fullscreen),
                    checked = state.fullscreen,
                    enabled = true,
                    onCheckedChange = { viewModel.toggleFullscreen() },
                )

                HorizontalDivider(thickness = 1.dp, color = dividerColor)

                SwitchSettingRow(
                    title = stringResource(R.string.label_keep_awake),
                    subtitle = stringResource(R.string.subtitle_keep_awake),
                    checked = state.keepAwake,
                    enabled = running && !state.busy,
                    onCheckedChange = { viewModel.toggleKeepAwake() },
                )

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
    var pairingExpanded by rememberSaveable(initiallyExpandPairing) {
        mutableStateOf(initiallyExpandPairing || !state.paired)
    }

    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        SectionCard(title = stringResource(R.string.label_updates)) {
            val daemonVersion = state.status.version.ifBlank { "—" }
            ReadoutRow(
                stringResource(R.string.label_versions),
                stringResource(R.string.value_versions, BuildConfig.VERSION_NAME, daemonVersion),
            )
            SwitchSettingRow(
                title = stringResource(R.string.label_include_prereleases),
                subtitle = null,
                checked = state.update.includePrereleases,
                enabled = !state.update.checking && !state.update.downloading && !state.update.updatingDaemon,
                onCheckedChange = { viewModel.toggleIncludePrereleases() },
            )
            val latest = state.update.latestRelease
            val canSelfUpdateDaemon = latest != null &&
                state.update.daemonUpdateAvailable &&
                state.status.selfUpdateSupported &&
                !state.daemonUpgradeRequired &&
                latest.daemonUrl != null &&
                latest.daemonSigUrl != null &&
                latest.sumsUrl != null
            if (latest != null && state.update.appUpdateAvailable) {
                Button(
                    onClick = viewModel::downloadAndInstallUpdate,
                    enabled = !state.update.downloading && !state.update.checking && !state.update.updatingDaemon,
                    shape = INNER_CONTROL_SHAPE,
                    modifier = Modifier.fillMaxWidth().height(CONTROLS_ACTION_HEIGHT),
                    contentPadding = PaddingValues(horizontal = 14.dp, vertical = 0.dp),
                ) {
                    Text(
                        text = if (state.update.downloading) {
                            stringResource(R.string.action_downloading_update)
                        } else {
                            stringResource(R.string.action_install_update, latest.tag)
                        },
                        style = MaterialTheme.typography.labelLarge,
                        maxLines = 1,
                    )
                }
            } else {
                OutlinedButton(
                    onClick = viewModel::checkForUpdates,
                    enabled = !state.update.checking && !state.update.downloading && !state.update.updatingDaemon,
                    shape = INNER_CONTROL_SHAPE,
                    border = BorderStroke(1.dp, colors.outlineVariant),
                    colors = ButtonDefaults.outlinedButtonColors(
                        containerColor = colors.surfaceContainerHigh,
                        contentColor = colors.onSurface,
                    ),
                    modifier = Modifier.fillMaxWidth().height(CONTROLS_ACTION_HEIGHT),
                    contentPadding = PaddingValues(horizontal = 14.dp, vertical = 0.dp),
                ) {
                    Text(
                        text = if (state.update.checking) {
                            stringResource(R.string.action_checking_updates)
                        } else {
                            stringResource(R.string.action_check_updates)
                        },
                        style = MaterialTheme.typography.labelLarge,
                        maxLines = 1,
                    )
                }
            }
            if (state.update.downloading || state.update.updatingDaemon) {
                val dlBytes = state.update.downloadBytes
                val dlTotal = state.update.downloadTotalBytes
                Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    if (dlTotal > 0L) {
                        val fraction = (dlBytes.toFloat() / dlTotal.toFloat()).coerceIn(0f, 1f)
                        val pct = (fraction * 100f).roundToInt()
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Text(
                                text = "${formatBytes(dlBytes)} / ${formatBytes(dlTotal)}",
                                style = MaterialTheme.typography.labelMedium,
                                color = colors.onSurfaceVariant,
                                modifier = Modifier.weight(1f),
                                maxLines = 1,
                            )
                            Text(
                                text = "$pct%",
                                style = MaterialTheme.typography.labelMedium,
                                color = colors.primary,
                                maxLines = 1,
                            )
                        }
                        LinearProgressIndicator(
                            progress = { fraction },
                            modifier = Modifier
                                .fillMaxWidth()
                                .height(4.dp)
                                .clip(CircleShape),
                            color = colors.primary,
                            trackColor = colors.surfaceContainerHighest,
                            gapSize = 0.dp,
                            drawStopIndicator = {},
                        )
                    } else {
                        if (dlBytes > 0L) {
                            Text(
                                text = formatBytes(dlBytes),
                                style = MaterialTheme.typography.labelMedium,
                                color = colors.onSurfaceVariant,
                                maxLines = 1,
                            )
                        }
                        LinearProgressIndicator(
                            modifier = Modifier
                                .fillMaxWidth()
                                .height(4.dp)
                                .clip(CircleShape),
                            color = colors.primary,
                            trackColor = colors.surfaceContainerHighest,
                        )
                    }
                }
            }
            if (canSelfUpdateDaemon) {
                Button(
                    onClick = viewModel::updateDaemon,
                    enabled = !state.update.updatingDaemon && !state.update.downloading &&
                        !state.update.checking && !state.busy,
                    shape = INNER_CONTROL_SHAPE,
                    modifier = Modifier.fillMaxWidth().height(CONTROLS_ACTION_HEIGHT),
                    contentPadding = PaddingValues(horizontal = 14.dp, vertical = 0.dp),
                ) {
                    Text(
                        text = if (state.update.updatingDaemon) {
                            stringResource(R.string.action_updating_daemon)
                        } else {
                            stringResource(R.string.action_update_daemon, latest.tag)
                        },
                        style = MaterialTheme.typography.labelLarge,
                        maxLines = 1,
                    )
                }
            } else if (state.daemonUpgradeRequired) {
                Text(
                    text = stringResource(R.string.subtitle_daemon_upgrade_required),
                    style = MaterialTheme.typography.bodySmall,
                    color = colors.error,
                )
            } else if (latest != null && state.update.daemonUpdateAvailable) {
                Text(
                    text = if (state.mode == DaemonMode.UNIX) {
                        stringResource(R.string.subtitle_daemon_update_rom, latest.tag)
                    } else {
                        stringResource(R.string.subtitle_daemon_update_available, latest.tag)
                    },
                    style = MaterialTheme.typography.bodySmall,
                    color = colors.primary,
                )
            }
            state.update.message?.let { note ->
                Text(
                    text = note,
                    style = MaterialTheme.typography.bodySmall,
                    color = colors.onSurfaceVariant,
                )
            }
        }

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
                ReadoutRow(stringResource(R.string.label_fsck), state.status.fsckStatus)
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
                            onClick = viewModel::forgetToken,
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
private fun SectionCard(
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
    Row(modifier = Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
        Text(
            text = label,
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.weight(1f),
        )
        Text(
            text = value,
            style = MaterialTheme.typography.labelMedium,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
        )
    }
}

@Composable
private fun NewSessionDialog(onDismiss: () -> Unit, onConfirm: (String) -> Unit) {
    var name by remember { mutableStateOf("") }
    AlertDialog(
        onDismissRequest = onDismiss,
        containerColor = MaterialTheme.colorScheme.surfaceContainerHigh,
        title = { Text(text = stringResource(R.string.dialog_new_session)) },
        text = {
            OutlinedTextField(
                value = name,
                onValueChange = { name = it.trim() },
                singleLine = true,
                label = { Text(text = stringResource(R.string.hint_session)) },
                textStyle = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace),
            )
        },
        confirmButton = {
            TextButton(
                onClick = { onConfirm(name) },
                enabled = ProtocolFrames.isValidSessionName(name),
            ) {
                Text(text = stringResource(R.string.action_create))
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) {
                Text(text = stringResource(R.string.action_cancel))
            }
        },
    )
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

    AlertDialog(
        onDismissRequest = onDismiss,
        containerColor = colors.surfaceContainerHigh,
        title = { Text(text = stringResource(R.string.dialog_agent_context)) },
        text = {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .heightIn(max = CONTEXT_DIALOG_MAX_HEIGHT)
                    .verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = stringResource(R.string.label_system_context),
                            style = MaterialTheme.typography.bodyMedium,
                        )
                        Text(
                            text = stringResource(R.string.subtitle_system_context),
                            style = MaterialTheme.typography.bodySmall,
                            color = colors.onSurfaceVariant,
                        )
                    }
                    Switch(
                        checked = includeSystem,
                        onCheckedChange = { includeSystem = it },
                    )
                }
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
                                    .heightIn(max = 120.dp)
                                    .verticalScroll(rememberScrollState())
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
                    maxLines = 6,
                    textStyle = MaterialTheme.typography.bodySmall,
                )
            }
        },
        confirmButton = {
            TextButton(onClick = { onSave(includeSystem, userPrompt) }) {
                Text(text = stringResource(R.string.action_save))
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) {
                Text(text = stringResource(R.string.action_cancel))
            }
        },
    )
}

@OptIn(ExperimentalLayoutApi::class)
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

    AlertDialog(
        onDismissRequest = onDismiss,
        containerColor = colors.surfaceContainerHigh,
        title = { Text(text = stringResource(R.string.dialog_expand_rootfs)) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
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
        },
        confirmButton = {
            if (running) {
                TextButton(
                    onClick = onStopContainer,
                    enabled = !state.busy,
                ) {
                    Text(text = stringResource(R.string.action_stop_container), color = colors.error)
                }
            } else {
                TextButton(
                    onClick = { selectedTargetMb?.let(onConfirmExpand) },
                    enabled = selectedTargetMb != null && !state.busy,
                ) {
                    Text(text = stringResource(R.string.action_expand))
                }
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) {
                Text(text = stringResource(R.string.action_cancel))
            }
        },
    )
}

private const val RESIZE_RESERVE_BYTES = 512L * 1024L * 1024L
private val TOP_BAR_HEIGHT = 46.dp
private val ICON_BUTTON_SIZE = 40.dp
private val TOGGLE_CHIP_SIZE = 36.dp
private val TAB_ADD_SIZE = 32.dp
private val ICON_SIZE = 20.dp
private val STEPPER_BUTTON_SIZE = 34.dp
private val ACTION_HEIGHT = 44.dp
private val CONTEXT_DIALOG_MAX_HEIGHT = 260.dp
private const val FEEDBACK_MS = 2600L
private val CONTROLS_TOP_BAR_HEIGHT = 42.dp
private val CONTROLS_ACTION_HEIGHT = 36.dp
private val COMPACT_ACTION_HEIGHT = 32.dp
private val CONTROLS_MAX_WIDTH = 560.dp
private val CARD_SHAPE = RoundedCornerShape(16.dp)
private val INNER_CONTROL_SHAPE = RoundedCornerShape(11.dp)
private const val CONTROLS_ENTER_MS = 150
private const val CONTROLS_EXIT_MS = 120
private const val CONTROLS_REFRESH_DELAY_MS = 180L
private const val CLIPBOARD_LABEL = "terminal"
