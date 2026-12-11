// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0
package dev.nonbiri.pockd.ui

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import dev.nonbiri.pockd.R
import dev.nonbiri.pockd.service.KitInstallPhase
import dev.nonbiri.pockd.service.KitInstallReducer
import dev.nonbiri.pockd.service.KitInstallState
import dev.nonbiri.pockd.service.KitInstallStep
import dev.nonbiri.pockd.service.KitStepState
import java.util.Locale

@Composable
internal fun KitInstallDialog(
    install: KitInstallState,
    onMinimizeToTerminal: () -> Unit,
    onCancel: () -> Unit,
    onRetry: () -> Unit,
    onFallbackToShell: () -> Unit,
    onDismiss: () -> Unit,
) {
    val colors = MaterialTheme.colorScheme
    val kitName = stringResource(install.titleRes)
    val title = when (install.phase) {
        KitInstallPhase.DONE -> stringResource(R.string.dialog_kit_install_done, kitName)
        KitInstallPhase.FAILED -> stringResource(R.string.dialog_kit_install_failed, kitName)
        KitInstallPhase.APPLYING_HANDOFF -> stringResource(R.string.dialog_kit_applying_handoff)
        else -> if (install.pendingHandoff != null) {
            stringResource(R.string.dialog_kit_setup_for_handoff, kitName)
        } else {
            stringResource(R.string.dialog_kit_installing, kitName)
        }
    }

    PockdDialog(
        title = title,
        onDismissRequest = {
            if (!install.active) {
                onDismiss()
            } else {
                onMinimizeToTerminal()
            }
        },
        dismissOnBackPress = !install.active,
        dismissOnClickOutside = !install.active,
        footerLeading = {
            PockdDialogAction(
                text = stringResource(R.string.action_kit_view_terminal),
                color = colors.onSurfaceVariant,
                onClick = onMinimizeToTerminal,
            )
        },
        dismissButton = when (install.phase) {
            KitInstallPhase.FAILED -> {
                {
                    PockdDialogAction(
                        text = stringResource(R.string.action_close),
                        color = colors.onSurfaceVariant,
                        onClick = onDismiss,
                    )
                }
            }

            else -> null
        },
        confirmButton = {
            when (install.phase) {
                KitInstallPhase.DONE -> PockdDialogAction(
                    text = stringResource(R.string.action_done),
                    onClick = onDismiss,
                )

                KitInstallPhase.FAILED -> PockdDialogAction(
                    text = stringResource(R.string.action_retry),
                    onClick = onRetry,
                )

                else -> PockdDialogAction(
                    text = stringResource(R.string.action_cancel),
                    color = colors.error,
                    onClick = onCancel,
                )
            }
        },
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .verticalScroll(rememberScrollState()),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            install.pendingHandoff?.let { pending ->
                Surface(
                    shape = RoundedCornerShape(10.dp),
                    color = colors.surfaceContainer,
                    border = BorderStroke(1.dp, colors.outlineVariant),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = 10.dp, vertical = 7.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        Surface(
                            shape = CircleShape,
                            color = colors.primary,
                            modifier = Modifier.size(6.dp),
                        ) {}
                        Text(
                            text = stringResource(R.string.body_kit_then_handoff, pending.title),
                            style = MaterialTheme.typography.bodySmall,
                            color = colors.onSurfaceVariant,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                            modifier = Modifier.weight(1f),
                        )
                    }
                }
            }

            Surface(
                shape = RoundedCornerShape(12.dp),
                color = colors.surfaceContainer,
                border = BorderStroke(1.dp, colors.outlineVariant),
                modifier = Modifier.fillMaxWidth(),
            ) {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 12.dp, vertical = 10.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    install.steps.forEach { step ->
                        val isDownloadStep = step.state == KitStepState.RUNNING &&
                            step.index == install.activeStep &&
                            (install.downloading || install.phaseKey == "download" ||
                                install.phaseKey == "node")
                        KitStepRow(
                            step = step,
                            showDownloadBar = isDownloadStep,
                            install = install,
                        )
                    }
                }
            }

            if (install.phase == KitInstallPhase.DONE) {
                Surface(
                    shape = RoundedCornerShape(10.dp),
                    color = colors.primaryContainer.copy(alpha = 0.35f),
                    border = BorderStroke(1.dp, colors.primary.copy(alpha = 0.5f)),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Text(
                        text = if (!install.version.isNullOrBlank()) {
                            stringResource(R.string.body_kit_install_ready_ver, kitName, install.version)
                        } else {
                            stringResource(R.string.body_kit_install_ready, kitName)
                        },
                        style = MaterialTheme.typography.bodySmall,
                        color = colors.onSurface,
                        modifier = Modifier.padding(10.dp),
                    )
                }
            }

            if (install.phase == KitInstallPhase.FAILED &&
                (!install.errorDetail.isNullOrBlank() || install.pendingHandoff != null)
            ) {
                Surface(
                    shape = RoundedCornerShape(10.dp),
                    color = colors.errorContainer,
                    contentColor = colors.onErrorContainer,
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Column(
                        modifier = Modifier.padding(10.dp),
                        verticalArrangement = Arrangement.spacedBy(4.dp),
                    ) {
                        if (!install.errorDetail.isNullOrBlank()) {
                            Text(
                                text = install.errorDetail,
                                style = MaterialTheme.typography.bodySmall.copy(
                                    fontFamily = FontFamily.Monospace,
                                ),
                            )
                        }
                        if (install.pendingHandoff != null) {
                            TextButton(
                                onClick = onFallbackToShell,
                                contentPadding = PaddingValues(horizontal = 0.dp, vertical = 2.dp),
                                modifier = Modifier.height(28.dp),
                            ) {
                                Text(
                                    text = stringResource(R.string.action_handoff_use_shell),
                                    style = MaterialTheme.typography.labelMedium,
                                    color = colors.onErrorContainer,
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
private fun KitStepRow(
    step: KitInstallStep,
    showDownloadBar: Boolean,
    install: KitInstallState,
) {
    val colors = MaterialTheme.colorScheme
    Column(
        modifier = Modifier.fillMaxWidth(),
        verticalArrangement = Arrangement.spacedBy(6.dp),
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            Box(
                modifier = Modifier.size(18.dp),
                contentAlignment = Alignment.Center,
            ) {
                when (step.state) {
                    KitStepState.DONE -> Text(
                        text = "\u2713",
                        style = MaterialTheme.typography.labelMedium.copy(
                            fontWeight = FontWeight.Bold,
                        ),
                        color = colors.primary,
                    )

                    KitStepState.RUNNING -> CircularProgressIndicator(
                        modifier = Modifier.size(14.dp),
                        strokeWidth = 2.dp,
                        color = colors.primary,
                        trackColor = colors.outlineVariant,
                    )

                    KitStepState.FAILED -> Text(
                        text = "\u2715",
                        style = MaterialTheme.typography.labelMedium.copy(
                            fontWeight = FontWeight.Bold,
                        ),
                        color = colors.error,
                    )

                    KitStepState.PENDING -> Surface(
                        shape = CircleShape,
                        color = colors.outlineVariant,
                        modifier = Modifier.size(6.dp),
                    ) {}
                }
            }
            Text(
                text = step.label,
                style = MaterialTheme.typography.bodySmall.copy(
                    fontWeight = if (step.state == KitStepState.RUNNING) {
                        FontWeight.SemiBold
                    } else {
                        FontWeight.Normal
                    },
                ),
                color = when (step.state) {
                    KitStepState.PENDING -> colors.onSurfaceVariant.copy(alpha = 0.65f)
                    KitStepState.FAILED -> colors.error
                    else -> colors.onSurface
                },
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
                modifier = Modifier.weight(1f),
            )
            if (step.detail.isNotEmpty() && step.state != KitStepState.FAILED) {
                Text(
                    text = step.detail,
                    style = MaterialTheme.typography.labelSmall.copy(
                        fontFamily = FontFamily.Monospace,
                    ),
                    color = colors.onSurfaceVariant,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.widthIn(max = 110.dp),
                )
            }
        }

        if (showDownloadBar) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(start = 28.dp),
                verticalArrangement = Arrangement.spacedBy(4.dp),
            ) {
                val pct = install.percent
                if (pct != null && install.totalBytes > 0L) {
                    LinearProgressIndicator(
                        progress = { (pct / 100f).coerceIn(0f, 1f) },
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(6.dp)
                            .clip(RoundedCornerShape(3.dp)),
                        color = colors.primary,
                        trackColor = colors.surfaceContainerHighest,
                    )
                } else {
                    LinearProgressIndicator(
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(6.dp)
                            .clip(RoundedCornerShape(3.dp)),
                        color = colors.primary,
                        trackColor = colors.surfaceContainerHighest,
                    )
                }
                val leftText = buildString {
                    if (pct != null && install.totalBytes > 0L) {
                        append("$pct% \u00b7 ")
                    }
                    if (install.totalBytes > 0L) {
                        append(formatCompactSize(install.downloadedBytes))
                        append(" / ")
                        append(formatCompactSize(install.totalBytes))
                    } else if (install.downloadedBytes > 0L) {
                        append(formatCompactSize(install.downloadedBytes))
                    }
                }
                val rightText = buildString {
                    if (install.speedBytesPerSec > 0L) {
                        append(formatCompactSize(install.speedBytesPerSec))
                        append("/s")
                    }
                    val eta = KitInstallReducer.formatEta(
                        install.downloadedBytes,
                        install.totalBytes,
                        install.speedBytesPerSec,
                    )
                    if (eta != null) {
                        if (isNotEmpty()) append(" \u00b7 ")
                        append(eta)
                    }
                }
                if (leftText.isNotEmpty() || rightText.isNotEmpty()) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                    ) {
                        Text(
                            text = leftText,
                            style = MaterialTheme.typography.labelSmall.copy(
                                fontFamily = FontFamily.Monospace,
                            ),
                            color = colors.onSurfaceVariant,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                            modifier = Modifier.weight(1f),
                        )
                        if (rightText.isNotEmpty()) {
                            Spacer(modifier = Modifier.size(6.dp))
                            Text(
                                text = rightText,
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
}

@Composable
internal fun KitInstallMiniBar(
    install: KitInstallState,
    onRestore: () -> Unit,
    onDismiss: () -> Unit,
) {
    val colors = MaterialTheme.colorScheme
    val kitName = stringResource(install.titleRes)
    val accent: Color = when (install.phase) {
        KitInstallPhase.FAILED -> colors.error
        else -> colors.primary
    }
    val statusText = when (install.phase) {
        KitInstallPhase.DONE -> stringResource(R.string.mini_kit_done, kitName)
        KitInstallPhase.FAILED -> stringResource(R.string.mini_kit_failed, kitName)
        KitInstallPhase.APPLYING_HANDOFF -> stringResource(R.string.dialog_kit_applying_handoff)
        else -> {
            val pct = install.percent
            if (pct != null && install.totalBytes > 0L) {
                stringResource(R.string.mini_kit_progress_pct, kitName, pct)
            } else {
                stringResource(
                    R.string.mini_kit_progress_step,
                    kitName,
                    install.activeStep,
                    install.steps.size.coerceAtLeast(1),
                )
            }
        }
    }
    val rowClick = if (install.phase == KitInstallPhase.DONE) onDismiss else onRestore
    Surface(
        color = colors.surfaceContainerHigh,
        border = BorderStroke(1.dp, accent.copy(alpha = 0.45f)),
        modifier = Modifier
            .fillMaxWidth()
            .clickable(onClick = rowClick),
    ) {
        Column(modifier = Modifier.fillMaxWidth()) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(start = 12.dp, end = if (install.active) 12.dp else 4.dp, top = 5.dp, bottom = 5.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                if (install.active) {
                    CircularProgressIndicator(
                        modifier = Modifier.size(12.dp),
                        strokeWidth = 1.8.dp,
                        color = accent,
                        trackColor = colors.outlineVariant,
                    )
                } else {
                    Surface(
                        shape = CircleShape,
                        color = accent,
                        modifier = Modifier.size(7.dp),
                    ) {}
                }
                Text(
                    text = statusText,
                    style = MaterialTheme.typography.labelMedium,
                    color = colors.onSurface,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.weight(1f),
                )
                if (install.active || install.phase == KitInstallPhase.FAILED) {
                    Text(
                        text = stringResource(R.string.action_kit_show_progress),
                        style = MaterialTheme.typography.labelSmall,
                        color = accent,
                    )
                }
                if (!install.active) {
                    TextButton(
                        onClick = onDismiss,
                        contentPadding = PaddingValues(horizontal = 8.dp, vertical = 0.dp),
                        modifier = Modifier.height(26.dp),
                    ) {
                        Text(
                            text = "✕",
                            style = MaterialTheme.typography.labelMedium,
                            color = colors.onSurfaceVariant,
                        )
                    }
                }
            }
            if (install.active && install.percent != null && install.totalBytes > 0L) {
                LinearProgressIndicator(
                    progress = { (install.percent / 100f).coerceIn(0f, 1f) },
                    modifier = Modifier.fillMaxWidth().height(2.dp),
                    color = accent,
                    trackColor = colors.surfaceContainerHighest,
                )
            }
        }
    }
}

private fun formatCompactSize(bytes: Long): String {
    val safe = bytes.coerceAtLeast(0L).toDouble()
    return when {
        safe >= 1024.0 * 1024.0 * 1024.0 ->
            String.format(Locale.US, "%.2f GB", safe / (1024.0 * 1024.0 * 1024.0))

        safe >= 1024.0 * 1024.0 ->
            String.format(Locale.US, "%.1f MB", safe / (1024.0 * 1024.0))

        safe >= 1024.0 ->
            String.format(Locale.US, "%.0f KB", safe / 1024.0)

        else -> "${bytes.coerceAtLeast(0L)} B"
    }
}
