// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0
package dev.nonbiri.pockd.ui

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.IntrinsicSize
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.LinkAnnotation
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.TextLinkStyles
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextDecoration
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import dev.nonbiri.pockd.BuildConfig
import dev.nonbiri.pockd.R
import dev.nonbiri.pockd.service.AppUpdater
import dev.nonbiri.pockd.service.BrowserLauncher
import dev.nonbiri.pockd.service.DaemonMode
import dev.nonbiri.pockd.service.LinuxState
import dev.nonbiri.pockd.service.PockdRelease
import dev.nonbiri.pockd.service.UpdateAllStage
import kotlin.math.roundToInt

internal sealed interface ChangelogBlock {
    data class Heading(val text: String, val level: Int) : ChangelogBlock
    data class Bullet(val text: String, val indent: Int = 0) : ChangelogBlock
    data class Quote(val text: String) : ChangelogBlock
    data class Paragraph(val text: String) : ChangelogBlock
    data object Divider : ChangelogBlock
}

internal data class ReleaseChangelogPreview(
    val title: String,
    val subtitle: String,
    val notes: String,
    val releaseUrl: String?,
    val primaryLabel: String? = null,
    val onPrimary: (() -> Unit)? = null,
)

private val FULL_CHANGELOG_LINE = Regex(
    """^\*{0,2}Full Changelog\*{0,2}:\s*(https://github\.com/\S+)\s*$""",
    RegexOption.IGNORE_CASE,
)
private val INLINE_CHANGELOG_TOKEN = Regex(
    """\[([^\]\n]+)\]\((https://[^\s)]+)\)|\*\*([^*\n]+)\*\*|`([^`\n]+)`|(https://[^\s)>,]+)""",
)

internal fun extractChangelogUrl(notes: String, fallbackUrl: String? = null): String? {
    val validFallback = fallbackUrl?.takeIf { AppUpdater.isAllowedReleaseUrl(it) }
    val fromBody = notes.replace("\r\n", "\n")
        .lineSequence()
        .mapNotNull { line -> FULL_CHANGELOG_LINE.matchEntire(line.trim())?.groupValues?.getOrNull(1) }
        .firstOrNull { AppUpdater.isAllowedReleaseUrl(it) }
    return validFallback ?: fromBody
}

internal fun parseChangelogBlocks(notes: String): List<ChangelogBlock> {
    val out = mutableListOf<ChangelogBlock>()
    for (raw in notes.replace("\r\n", "\n").lines()) {
        val leadingSpaces = raw.indexOfFirst { !it.isWhitespace() }.let { if (it < 0) 0 else it }
        val trimmed = raw.trim()
        if (trimmed.isEmpty()) continue
        if (FULL_CHANGELOG_LINE.matches(trimmed)) continue
        when {
            trimmed == "---" || trimmed == "***" -> out += ChangelogBlock.Divider
            trimmed.startsWith("### ") -> out += ChangelogBlock.Heading(trimmed.drop(4).trim(), 3)
            trimmed.startsWith("## ") -> out += ChangelogBlock.Heading(trimmed.drop(3).trim(), 2)
            trimmed.startsWith("# ") -> out += ChangelogBlock.Heading(trimmed.drop(2).trim(), 1)
            trimmed.startsWith("- ") || trimmed.startsWith("* ") ->
                out += ChangelogBlock.Bullet(trimmed.drop(2).trim(), if (leadingSpaces >= 2) 1 else 0)
            trimmed.startsWith("> ") -> out += ChangelogBlock.Quote(trimmed.drop(2).trim())
            else -> out += ChangelogBlock.Paragraph(trimmed)
        }
    }
    return out
}

internal fun formatCheckedAgo(
    checkedAtMs: Long,
    nowMs: Long,
    justNow: String = "just now",
    minutesAgo: (Long) -> String = { "${it}m ago" },
    hoursAgo: (Long) -> String = { "${it}h ago" },
): String? {
    if (checkedAtMs <= 0L || nowMs < checkedAtMs) return null
    val elapsedSec = (nowMs - checkedAtMs) / 1000L
    return when {
        elapsedSec < 60L -> justNow
        elapsedSec < 3600L -> minutesAgo(elapsedSec / 60L)
        else -> hoursAgo(elapsedSec / 3600L)
    }
}

@Composable
internal fun ControlsUpdateBanner(
    state: LinuxState,
    onOpenUpdates: () -> Unit,
) {
    val latest = state.update.latestRelease ?: return
    val appAvail = state.update.appUpdateAvailable
    val daemonAvail = state.update.daemonUpdateAvailable
    if (!appAvail && !daemonAvail) {
        return
    }
    val colors = MaterialTheme.colorScheme
    val title = when {
        appAvail && daemonAvail -> stringResource(R.string.updates_banner_both, latest.tag)
        appAvail -> stringResource(R.string.updates_banner_app, latest.tag)
        else -> stringResource(R.string.updates_banner_daemon, latest.tag)
    }
    val subtitle = buildList {
        if (appAvail && latest.apkSizeBytes > 0L) {
            add(stringResource(R.string.updates_meta_app_size, formatBytes(latest.apkSizeBytes)))
        }
        if (daemonAvail && latest.daemonSizeBytes > 0L) {
            add(stringResource(R.string.updates_meta_daemon_size, formatBytes(latest.daemonSizeBytes)))
        }
        if (latest.prerelease) {
            add(stringResource(R.string.updates_badge_prerelease))
        }
    }.joinToString(" · ").ifEmpty { stringResource(R.string.updates_banner_hint) }

    Card(
        onClick = onOpenUpdates,
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(14.dp),
        border = BorderStroke(1.dp, colors.primary.copy(alpha = 0.38f)),
        colors = CardDefaults.cardColors(
            containerColor = colors.primaryContainer,
            contentColor = colors.onPrimaryContainer,
        ),
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 12.dp, vertical = 9.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            Column(
                modifier = Modifier.weight(1f),
                verticalArrangement = Arrangement.spacedBy(2.dp),
            ) {
                Text(
                    text = title,
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.SemiBold,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
                Text(
                    text = subtitle,
                    style = MaterialTheme.typography.bodySmall.copy(fontFeatureSettings = "tnum"),
                    color = colors.onPrimaryContainer.copy(alpha = 0.85f),
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
            }
            Button(
                onClick = onOpenUpdates,
                shape = CircleShape,
                modifier = Modifier.height(30.dp),
                contentPadding = PaddingValues(horizontal = 12.dp, vertical = 0.dp),
            ) {
                Text(
                    text = stringResource(R.string.action_handoff_open_updates),
                    style = MaterialTheme.typography.labelMedium,
                    maxLines = 1,
                )
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
internal fun UpdatesCenterCard(
    state: LinuxState,
    viewModel: LinuxViewModel,
) {
    val colors = MaterialTheme.colorScheme
    val update = state.update
    val latest = update.latestRelease
    val busy = update.downloading || update.updatingDaemon || update.updateAllStage != UpdateAllStage.NONE
    val daemonVersion = state.status.version.ifBlank { "" }
    val canSelfUpdateDaemon = latest != null &&
        update.daemonUpdateAvailable &&
        state.status.selfUpdateSupported &&
        !state.daemonUpgradeRequired &&
        latest.daemonUrl != null &&
        latest.daemonSigUrl != null &&
        latest.sumsUrl != null
    val otherReleases = remember(update.releases) {
        if (update.releases.size > 1) update.releases.drop(1).take(8) else emptyList()
    }
    var showOtherReleases by rememberSaveable { mutableStateOf(false) }
    var changelogPreview by remember { mutableStateOf<ReleaseChangelogPreview?>(null) }

    LaunchedEffect(Unit) {
        if (!update.checking && update.lastCheckedAtMs == 0L) {
            viewModel.checkForUpdates(quiet = true)
        }
    }

    val preLabel = stringResource(R.string.updates_badge_prerelease)
    val daemonLabel = stringResource(R.string.updates_component_daemon)
    fun releaseMetaSubtitle(release: PockdRelease): String = buildList {
        release.publishedAt.take(10).takeIf { it.isNotBlank() }?.let { add(it) }
        if (release.apkSizeBytes > 0L) {
            add("APK ${formatBytes(release.apkSizeBytes)}")
        }
        if (release.daemonSizeBytes > 0L) {
            add("$daemonLabel ${formatBytes(release.daemonSizeBytes)}")
        }
        if (release.prerelease) {
            add(preLabel)
        }
    }.joinToString(" · ")

    SectionCard(
        title = stringResource(R.string.label_updates),
        trailing = {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(4.dp),
            ) {
                if (update.includePrereleases) {
                    UpdateBadgePill(
                        text = stringResource(R.string.updates_channel_pre_short),
                        containerColor = colors.tertiaryContainer,
                        contentColor = colors.onTertiaryContainer,
                    )
                }
                TextButton(
                    onClick = { viewModel.checkForUpdates(quiet = false) },
                    enabled = !update.checking && !busy,
                    contentPadding = PaddingValues(horizontal = 8.dp, vertical = 0.dp),
                    modifier = Modifier.height(28.dp),
                ) {
                    Text(
                        text = stringResource(
                            if (update.checking) R.string.action_checking_updates else R.string.updates_action_check,
                        ),
                        style = MaterialTheme.typography.labelMedium,
                        maxLines = 1,
                    )
                }
            }
        },
    ) {
        if (update.checking) {
            LinearProgressIndicator(
                modifier = Modifier
                    .fillMaxWidth()
                    .height(3.dp)
                    .clip(CircleShape),
                color = colors.primary,
                trackColor = colors.surfaceContainerHighest,
            )
        }

        update.message?.let { note ->
            UpdateMessageBanner(
                message = note,
                isError = update.isError,
                onDismiss = viewModel::clearUpdateMessage,
            )
        }

        Row(
            modifier = Modifier
                .fillMaxWidth()
                .height(IntrinsicSize.Min),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            UpdateSummaryTile(
                label = stringResource(R.string.updates_component_app),
                version = "v${BuildConfig.VERSION_NAME}",
                status = when {
                    latest != null && update.appUpdateAvailable -> "→ ${latest.tag}"
                    latest != null -> stringResource(R.string.updates_status_up_to_date)
                    else -> stringResource(R.string.updates_status_not_checked)
                },
                highlighted = update.appUpdateAvailable,
                errorTone = false,
                modifier = Modifier
                    .weight(1f)
                    .fillMaxHeight(),
            )
            UpdateSummaryTile(
                label = stringResource(R.string.updates_component_daemon),
                version = if (daemonVersion.isNotEmpty()) "v$daemonVersion" else "—",
                status = when {
                    state.daemonUpgradeRequired -> stringResource(R.string.updates_status_upgrade_needed)
                    latest != null && update.daemonUpdateAvailable -> "→ ${latest.tag}"
                    !state.reachable -> stringResource(R.string.updates_status_offline)
                    latest != null -> stringResource(R.string.updates_status_up_to_date)
                    else -> stringResource(R.string.updates_status_not_checked)
                },
                highlighted = update.daemonUpdateAvailable && !state.daemonUpgradeRequired,
                errorTone = state.daemonUpgradeRequired,
                modifier = Modifier
                    .weight(1f)
                    .fillMaxHeight(),
            )
        }

        val bothUpdatable = latest != null && update.appUpdateAvailable && canSelfUpdateDaemon
        val appCtaLabel = stringResource(
            if (update.cachedApkReady) R.string.updates_action_install_now else R.string.updates_action_download_install,
        )
        val updateAllLabel = stringResource(R.string.updates_action_update_all)
        val updateDaemonLabel = stringResource(R.string.updates_action_update_daemon)

        when {
            bothUpdatable -> {
                val release = latest
                val activeForLatest = busy &&
                    (update.activeReleaseTag == null || update.activeReleaseTag == release.tag)
                Surface(
                    color = colors.primaryContainer,
                    contentColor = colors.onPrimaryContainer,
                    shape = RoundedCornerShape(14.dp),
                    border = BorderStroke(1.dp, colors.primary.copy(alpha = 0.35f)),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Column(
                        modifier = Modifier.padding(12.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(6.dp),
                        ) {
                            Column(
                                modifier = Modifier.weight(1f),
                                verticalArrangement = Arrangement.spacedBy(2.dp),
                            ) {
                                Text(
                                    text = stringResource(R.string.updates_card_both_title, release.tag),
                                    style = MaterialTheme.typography.titleSmall,
                                    fontWeight = FontWeight.SemiBold,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                )
                                Text(
                                    text = buildList {
                                        add("v${BuildConfig.VERSION_NAME} → ${release.tag}")
                                        if (release.apkSizeBytes > 0L) {
                                            add(stringResource(R.string.updates_meta_app_size, formatBytes(release.apkSizeBytes)))
                                        }
                                        if (release.daemonSizeBytes > 0L) {
                                            add(stringResource(R.string.updates_meta_daemon_size, formatBytes(release.daemonSizeBytes)))
                                        }
                                        if (release.prerelease) {
                                            add(preLabel)
                                        }
                                    }.joinToString(" · "),
                                    style = MaterialTheme.typography.bodySmall.copy(fontFeatureSettings = "tnum"),
                                    color = colors.onPrimaryContainer.copy(alpha = 0.85f),
                                    maxLines = 2,
                                    overflow = TextOverflow.Ellipsis,
                                )
                            }
                            UpdateBadgePill(
                                text = stringResource(R.string.updates_badge_new),
                                containerColor = colors.primary,
                                contentColor = colors.onPrimary,
                            )
                        }
                        if (activeForLatest) {
                            UpdateProgressBlock(
                                stageLabel = when (update.updateAllStage) {
                                    UpdateAllStage.DAEMON -> stringResource(R.string.updates_stage_all_daemon)
                                    UpdateAllStage.APP -> stringResource(R.string.updates_stage_all_app)
                                    UpdateAllStage.NONE -> if (update.updatingDaemon) {
                                        stringResource(R.string.action_updating_daemon)
                                    } else {
                                        stringResource(R.string.action_downloading_update)
                                    }
                                },
                                bytes = update.downloadBytes,
                                totalBytes = update.downloadTotalBytes,
                                onCancel = viewModel::cancelUpdateDownload,
                            )
                        } else {
                            FlowRow(
                                horizontalArrangement = Arrangement.spacedBy(8.dp),
                                verticalArrangement = Arrangement.spacedBy(6.dp),
                            ) {
                                Button(
                                    onClick = viewModel::updateAll,
                                    enabled = !busy && !update.checking && !state.busy,
                                    shape = INNER_CONTROL_SHAPE,
                                    modifier = Modifier.height(CONTROLS_ACTION_HEIGHT),
                                    contentPadding = PaddingValues(horizontal = 14.dp, vertical = 0.dp),
                                ) {
                                    Text(
                                        text = updateAllLabel,
                                        style = MaterialTheme.typography.labelLarge,
                                        maxLines = 1,
                                    )
                                }
                                OutlinedButton(
                                    onClick = {
                                        changelogPreview = ReleaseChangelogPreview(
                                            title = release.title,
                                            subtitle = releaseMetaSubtitle(release),
                                            notes = release.notes,
                                            releaseUrl = release.htmlUrl.takeIf { it.isNotBlank() },
                                            primaryLabel = updateAllLabel,
                                            onPrimary = viewModel::updateAll,
                                        )
                                    },
                                    shape = INNER_CONTROL_SHAPE,
                                    border = BorderStroke(1.dp, colors.onPrimaryContainer.copy(alpha = 0.35f)),
                                    colors = ButtonDefaults.outlinedButtonColors(contentColor = colors.onPrimaryContainer),
                                    modifier = Modifier.height(CONTROLS_ACTION_HEIGHT),
                                    contentPadding = PaddingValues(horizontal = 12.dp, vertical = 0.dp),
                                ) {
                                    Text(
                                        text = stringResource(R.string.updates_action_changelog),
                                        style = MaterialTheme.typography.labelLarge,
                                        maxLines = 1,
                                    )
                                }
                            }
                            FlowRow(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.spacedBy(4.dp),
                                verticalArrangement = Arrangement.spacedBy(2.dp),
                            ) {
                                TextButton(
                                    onClick = { viewModel.updateDaemon(release) },
                                    enabled = !busy && !update.checking && !state.busy,
                                    contentPadding = PaddingValues(horizontal = 6.dp, vertical = 0.dp),
                                    modifier = Modifier.height(28.dp),
                                ) {
                                    Text(
                                        text = stringResource(R.string.updates_action_daemon_only),
                                        style = MaterialTheme.typography.labelMedium,
                                        color = colors.onPrimaryContainer,
                                        maxLines = 1,
                                    )
                                }
                                Text(
                                    text = "·",
                                    style = MaterialTheme.typography.labelMedium,
                                    color = colors.onPrimaryContainer.copy(alpha = 0.5f),
                                    modifier = Modifier.align(Alignment.CenterVertically),
                                )
                                TextButton(
                                    onClick = { viewModel.downloadAndInstallUpdate(release) },
                                    enabled = !busy && !update.checking,
                                    contentPadding = PaddingValues(horizontal = 6.dp, vertical = 0.dp),
                                    modifier = Modifier.height(28.dp),
                                ) {
                                    Text(
                                        text = stringResource(
                                            if (update.cachedApkReady) R.string.updates_action_install_app_only else R.string.updates_action_app_only,
                                        ),
                                        style = MaterialTheme.typography.labelMedium,
                                        color = colors.onPrimaryContainer,
                                        maxLines = 1,
                                    )
                                }
                            }
                        }
                    }
                }
            }

            latest != null && update.appUpdateAvailable -> {
                val release = latest
                val activeForLatest = (update.downloading || update.updateAllStage == UpdateAllStage.APP) &&
                    (update.activeReleaseTag == null || update.activeReleaseTag == release.tag)
                Surface(
                    color = colors.primaryContainer,
                    contentColor = colors.onPrimaryContainer,
                    shape = RoundedCornerShape(14.dp),
                    border = BorderStroke(1.dp, colors.primary.copy(alpha = 0.35f)),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Column(
                        modifier = Modifier.padding(12.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(6.dp),
                        ) {
                            Column(
                                modifier = Modifier.weight(1f),
                                verticalArrangement = Arrangement.spacedBy(2.dp),
                            ) {
                                Text(
                                    text = stringResource(R.string.updates_card_app_title, release.tag),
                                    style = MaterialTheme.typography.titleSmall,
                                    fontWeight = FontWeight.SemiBold,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                )
                                Text(
                                    text = buildList {
                                        add("v${BuildConfig.VERSION_NAME} → ${release.tag}")
                                        if (release.apkSizeBytes > 0L) {
                                            add(formatBytes(release.apkSizeBytes))
                                        }
                                        if (release.prerelease) {
                                            add(preLabel)
                                        }
                                    }.joinToString(" · "),
                                    style = MaterialTheme.typography.bodySmall.copy(fontFeatureSettings = "tnum"),
                                    color = colors.onPrimaryContainer.copy(alpha = 0.85f),
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                )
                            }
                            UpdateBadgePill(
                                text = stringResource(R.string.updates_badge_new),
                                containerColor = colors.primary,
                                contentColor = colors.onPrimary,
                            )
                        }
                        if (activeForLatest) {
                            UpdateProgressBlock(
                                stageLabel = stringResource(
                                    if (update.updateAllStage == UpdateAllStage.APP) {
                                        R.string.updates_stage_all_app
                                    } else {
                                        R.string.action_downloading_update
                                    },
                                ),
                                bytes = update.downloadBytes,
                                totalBytes = update.downloadTotalBytes,
                                onCancel = viewModel::cancelUpdateDownload,
                            )
                        } else {
                            FlowRow(
                                horizontalArrangement = Arrangement.spacedBy(8.dp),
                                verticalArrangement = Arrangement.spacedBy(6.dp),
                            ) {
                                Button(
                                    onClick = { viewModel.downloadAndInstallUpdate(release) },
                                    enabled = !busy && !update.checking,
                                    shape = INNER_CONTROL_SHAPE,
                                    modifier = Modifier.height(CONTROLS_ACTION_HEIGHT),
                                    contentPadding = PaddingValues(horizontal = 14.dp, vertical = 0.dp),
                                ) {
                                    Text(
                                        text = appCtaLabel,
                                        style = MaterialTheme.typography.labelLarge,
                                        maxLines = 1,
                                    )
                                }
                                val installShortLabel = stringResource(R.string.updates_action_install_now)
                                OutlinedButton(
                                    onClick = {
                                        changelogPreview = ReleaseChangelogPreview(
                                            title = release.title,
                                            subtitle = releaseMetaSubtitle(release),
                                            notes = release.notes,
                                            releaseUrl = release.htmlUrl.takeIf { it.isNotBlank() },
                                            primaryLabel = installShortLabel,
                                            onPrimary = { viewModel.downloadAndInstallUpdate(release) },
                                        )
                                    },
                                    shape = INNER_CONTROL_SHAPE,
                                    border = BorderStroke(1.dp, colors.onPrimaryContainer.copy(alpha = 0.35f)),
                                    colors = ButtonDefaults.outlinedButtonColors(contentColor = colors.onPrimaryContainer),
                                    modifier = Modifier.height(CONTROLS_ACTION_HEIGHT),
                                    contentPadding = PaddingValues(horizontal = 12.dp, vertical = 0.dp),
                                ) {
                                    Text(
                                        text = stringResource(R.string.updates_action_changelog),
                                        style = MaterialTheme.typography.labelLarge,
                                        maxLines = 1,
                                    )
                                }
                            }
                        }
                    }
                }
            }

            latest != null && canSelfUpdateDaemon -> {
                val release = latest
                val activeForLatest = update.updatingDaemon &&
                    (update.activeReleaseTag == null || update.activeReleaseTag == release.tag)
                Surface(
                    color = colors.secondaryContainer,
                    contentColor = colors.onSecondaryContainer,
                    shape = RoundedCornerShape(14.dp),
                    border = BorderStroke(1.dp, colors.secondary.copy(alpha = 0.35f)),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Column(
                        modifier = Modifier.padding(12.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(6.dp),
                        ) {
                            Column(
                                modifier = Modifier.weight(1f),
                                verticalArrangement = Arrangement.spacedBy(2.dp),
                            ) {
                                Text(
                                    text = stringResource(R.string.updates_card_daemon_title, release.tag),
                                    style = MaterialTheme.typography.titleSmall,
                                    fontWeight = FontWeight.SemiBold,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                )
                                Text(
                                    text = buildList {
                                        if (daemonVersion.isNotEmpty()) {
                                            add("v$daemonVersion → ${release.tag}")
                                        }
                                        if (release.daemonSizeBytes > 0L) {
                                            add(formatBytes(release.daemonSizeBytes))
                                        }
                                        add(stringResource(R.string.updates_badge_signed))
                                    }.joinToString(" · "),
                                    style = MaterialTheme.typography.bodySmall.copy(fontFeatureSettings = "tnum"),
                                    color = colors.onSecondaryContainer.copy(alpha = 0.85f),
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                )
                            }
                            UpdateBadgePill(
                                text = stringResource(R.string.updates_badge_new),
                                containerColor = colors.primary,
                                contentColor = colors.onPrimary,
                            )
                        }
                        if (activeForLatest) {
                            UpdateProgressBlock(
                                stageLabel = stringResource(R.string.action_updating_daemon),
                                bytes = update.downloadBytes,
                                totalBytes = update.downloadTotalBytes,
                                onCancel = viewModel::cancelUpdateDownload,
                            )
                        } else {
                            FlowRow(
                                horizontalArrangement = Arrangement.spacedBy(8.dp),
                                verticalArrangement = Arrangement.spacedBy(6.dp),
                            ) {
                                Button(
                                    onClick = { viewModel.updateDaemon(release) },
                                    enabled = !busy && !update.checking && !state.busy,
                                    shape = INNER_CONTROL_SHAPE,
                                    modifier = Modifier.height(CONTROLS_ACTION_HEIGHT),
                                    contentPadding = PaddingValues(horizontal = 14.dp, vertical = 0.dp),
                                ) {
                                    Text(
                                        text = updateDaemonLabel,
                                        style = MaterialTheme.typography.labelLarge,
                                        maxLines = 1,
                                    )
                                }
                                OutlinedButton(
                                    onClick = {
                                        changelogPreview = ReleaseChangelogPreview(
                                            title = release.title,
                                            subtitle = releaseMetaSubtitle(release),
                                            notes = release.notes,
                                            releaseUrl = release.htmlUrl.takeIf { it.isNotBlank() },
                                            primaryLabel = updateDaemonLabel,
                                            onPrimary = { viewModel.updateDaemon(release) },
                                        )
                                    },
                                    shape = INNER_CONTROL_SHAPE,
                                    border = BorderStroke(1.dp, colors.onSecondaryContainer.copy(alpha = 0.35f)),
                                    colors = ButtonDefaults.outlinedButtonColors(contentColor = colors.onSecondaryContainer),
                                    modifier = Modifier.height(CONTROLS_ACTION_HEIGHT),
                                    contentPadding = PaddingValues(horizontal = 12.dp, vertical = 0.dp),
                                ) {
                                    Text(
                                        text = stringResource(R.string.updates_action_changelog),
                                        style = MaterialTheme.typography.labelLarge,
                                        maxLines = 1,
                                    )
                                }
                            }
                        }
                    }
                }
            }

            latest != null && !update.appUpdateAvailable && !update.daemonUpdateAvailable && !state.daemonUpgradeRequired -> {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    Text(
                        text = stringResource(R.string.updates_all_current, latest.tag),
                        style = MaterialTheme.typography.bodySmall,
                        color = colors.onSurfaceVariant,
                        modifier = Modifier.weight(1f),
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                    if (latest.notes.isNotBlank() || latest.htmlUrl.isNotBlank()) {
                        TextButton(
                            onClick = {
                                changelogPreview = ReleaseChangelogPreview(
                                    title = latest.title,
                                    subtitle = releaseMetaSubtitle(latest),
                                    notes = latest.notes,
                                    releaseUrl = latest.htmlUrl.takeIf { it.isNotBlank() },
                                )
                            },
                            contentPadding = PaddingValues(horizontal = 8.dp, vertical = 0.dp),
                            modifier = Modifier.height(28.dp),
                        ) {
                            Text(
                                text = stringResource(R.string.updates_action_changelog),
                                style = MaterialTheme.typography.labelMedium,
                                maxLines = 1,
                            )
                        }
                    }
                }
            }
        }

        if (state.daemonUpgradeRequired) {
            Surface(
                color = colors.errorContainer,
                contentColor = colors.onErrorContainer,
                shape = RoundedCornerShape(12.dp),
                modifier = Modifier.fillMaxWidth(),
            ) {
                Text(
                    text = stringResource(R.string.subtitle_daemon_upgrade_required),
                    style = MaterialTheme.typography.bodySmall,
                    modifier = Modifier.padding(10.dp),
                )
            }
        } else if (latest != null && update.daemonUpdateAvailable && !canSelfUpdateDaemon) {
            Surface(
                color = colors.surfaceContainerHigh,
                contentColor = colors.onSurfaceVariant,
                shape = RoundedCornerShape(12.dp),
                border = BorderStroke(1.dp, colors.outlineVariant),
                modifier = Modifier.fillMaxWidth(),
            ) {
                Text(
                    text = if (state.mode == DaemonMode.UNIX) {
                        stringResource(R.string.subtitle_daemon_update_rom, latest.tag)
                    } else {
                        stringResource(R.string.subtitle_daemon_update_available, latest.tag)
                    },
                    style = MaterialTheme.typography.bodySmall,
                    modifier = Modifier.padding(10.dp),
                )
            }
        }

        UpdateChannelSelector(
            includePrereleases = update.includePrereleases,
            enabled = !update.checking && !busy,
            onSelect = viewModel::setIncludePrereleases,
        )

        if (otherReleases.isNotEmpty()) {
            HorizontalDivider(color = colors.outlineVariant.copy(alpha = 0.6f))
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(8.dp))
                    .clickable { showOtherReleases = !showOtherReleases }
                    .padding(vertical = 4.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(
                    text = stringResource(R.string.updates_other_releases, otherReleases.size),
                    style = MaterialTheme.typography.labelLarge,
                    color = colors.onSurfaceVariant,
                    modifier = Modifier.weight(1f),
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
                Text(
                    text = if (showOtherReleases) "▲" else "▼",
                    style = MaterialTheme.typography.labelSmall,
                    color = colors.onSurfaceVariant,
                )
            }
            AnimatedVisibility(visible = showOtherReleases) {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    otherReleases.forEach { release ->
                        val isCurrentApp = AppUpdater.compareVersions(release.version, BuildConfig.VERSION_NAME) == 0
                        val isNewerApp = AppUpdater.compareVersions(release.version, BuildConfig.VERSION_NAME) > 0 &&
                            release.apkUrl != null && release.sumsUrl != null
                        val isNewerDaemon = daemonVersion.isNotEmpty() &&
                            AppUpdater.compareVersions(release.version, daemonVersion) > 0 &&
                            state.status.selfUpdateSupported &&
                            !state.daemonUpgradeRequired &&
                            release.daemonUrl != null &&
                            release.daemonSigUrl != null &&
                            release.sumsUrl != null
                        val activeForItem = busy && update.activeReleaseTag == release.tag
                        Surface(
                            color = colors.surfaceContainer,
                            shape = RoundedCornerShape(12.dp),
                            border = BorderStroke(1.dp, colors.outlineVariant),
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            Column(
                                modifier = Modifier.padding(horizontal = 10.dp, vertical = 8.dp),
                                verticalArrangement = Arrangement.spacedBy(6.dp),
                            ) {
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                                ) {
                                    Text(
                                        text = release.tag,
                                        style = MaterialTheme.typography.labelLarge.copy(fontFeatureSettings = "tnum"),
                                        fontWeight = FontWeight.SemiBold,
                                        color = colors.onSurface,
                                        modifier = Modifier.weight(1f),
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis,
                                    )
                                    if (isCurrentApp) {
                                        UpdateBadgePill(
                                            text = stringResource(R.string.updates_badge_installed),
                                            containerColor = colors.surfaceContainerHighest,
                                            contentColor = colors.onSurfaceVariant,
                                        )
                                    }
                                    if (release.prerelease) {
                                        UpdateBadgePill(
                                            text = stringResource(R.string.updates_channel_pre_short),
                                            containerColor = colors.tertiaryContainer,
                                            contentColor = colors.onTertiaryContainer,
                                        )
                                    }
                                }
                                val meta = releaseMetaSubtitle(release)
                                if (meta.isNotEmpty()) {
                                    Text(
                                        text = meta,
                                        style = MaterialTheme.typography.labelSmall.copy(fontFeatureSettings = "tnum"),
                                        color = colors.onSurfaceVariant,
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis,
                                    )
                                }
                                if (activeForItem) {
                                    UpdateProgressBlock(
                                        stageLabel = if (update.updatingDaemon) {
                                            stringResource(R.string.action_updating_daemon)
                                        } else {
                                            stringResource(R.string.action_downloading_update)
                                        },
                                        bytes = update.downloadBytes,
                                        totalBytes = update.downloadTotalBytes,
                                        onCancel = viewModel::cancelUpdateDownload,
                                    )
                                } else {
                                    FlowRow(
                                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                                        verticalArrangement = Arrangement.spacedBy(4.dp),
                                    ) {
                                        if (isNewerApp) {
                                            FilledTonalButton(
                                                onClick = { viewModel.downloadAndInstallUpdate(release) },
                                                enabled = !busy && !update.checking,
                                                shape = INNER_CONTROL_SHAPE,
                                                modifier = Modifier.height(COMPACT_ACTION_HEIGHT),
                                                contentPadding = PaddingValues(horizontal = 10.dp, vertical = 0.dp),
                                            ) {
                                                Text(
                                                    text = stringResource(R.string.updates_action_app_only),
                                                    style = MaterialTheme.typography.labelMedium,
                                                    maxLines = 1,
                                                )
                                            }
                                        }
                                        if (isNewerDaemon) {
                                            FilledTonalButton(
                                                onClick = { viewModel.updateDaemon(release) },
                                                enabled = !busy && !update.checking && !state.busy,
                                                shape = INNER_CONTROL_SHAPE,
                                                modifier = Modifier.height(COMPACT_ACTION_HEIGHT),
                                                contentPadding = PaddingValues(horizontal = 10.dp, vertical = 0.dp),
                                            ) {
                                                Text(
                                                    text = stringResource(R.string.updates_action_daemon_only),
                                                    style = MaterialTheme.typography.labelMedium,
                                                    maxLines = 1,
                                                )
                                            }
                                        }
                                        OutlinedButton(
                                            onClick = {
                                                changelogPreview = ReleaseChangelogPreview(
                                                    title = release.title,
                                                    subtitle = meta,
                                                    notes = release.notes,
                                                    releaseUrl = release.htmlUrl.takeIf { it.isNotBlank() },
                                                )
                                            },
                                            shape = INNER_CONTROL_SHAPE,
                                            border = BorderStroke(1.dp, colors.outlineVariant),
                                            modifier = Modifier.height(COMPACT_ACTION_HEIGHT),
                                            contentPadding = PaddingValues(horizontal = 10.dp, vertical = 0.dp),
                                        ) {
                                            Text(
                                                text = stringResource(R.string.updates_action_changelog),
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
            }
        }

        val justNowText = stringResource(R.string.updates_checked_just_now)
        val checkedLabel = if (update.lastCheckedAtMs > 0L) {
            val nowMs = System.currentTimeMillis()
            val elapsedSec = ((nowMs - update.lastCheckedAtMs) / 1000L).coerceAtLeast(0L)
            when {
                nowMs < update.lastCheckedAtMs -> null
                elapsedSec < 60L -> justNowText
                elapsedSec < 3600L -> stringResource(R.string.updates_checked_minutes_ago, elapsedSec / 60L)
                else -> stringResource(R.string.updates_checked_hours_ago, elapsedSec / 3600L)
            }
        } else {
            null
        }
        val footerText = if (checkedLabel != null) {
            stringResource(R.string.updates_footer_checked, BuildConfig.GITHUB_REPO, checkedLabel)
        } else {
            BuildConfig.GITHUB_REPO
        }
        Text(
            text = footerText,
            style = MaterialTheme.typography.labelSmall.copy(fontFeatureSettings = "tnum"),
            color = colors.onSurfaceVariant.copy(alpha = 0.78f),
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
        )
    }

    changelogPreview?.let { preview ->
        ReleaseChangelogDialog(
            preview = preview,
            primaryEnabled = !busy && !update.checking && !state.busy,
            onDismiss = { changelogPreview = null },
        )
    }
}

@Composable
private fun UpdateSummaryTile(
    label: String,
    version: String,
    status: String,
    highlighted: Boolean,
    errorTone: Boolean,
    modifier: Modifier = Modifier,
) {
    val colors = MaterialTheme.colorScheme
    val bg = when {
        errorTone -> colors.errorContainer
        highlighted -> colors.primaryContainer
        else -> colors.surfaceContainerHigh
    }
    val fg = when {
        errorTone -> colors.onErrorContainer
        highlighted -> colors.onPrimaryContainer
        else -> colors.onSurface
    }
    val borderColor = when {
        errorTone -> colors.error.copy(alpha = 0.4f)
        highlighted -> colors.primary.copy(alpha = 0.35f)
        else -> colors.outlineVariant
    }
    val statusColor = when {
        errorTone -> colors.error
        highlighted -> colors.primary
        else -> fg.copy(alpha = 0.75f)
    }
    Surface(
        color = bg,
        contentColor = fg,
        shape = RoundedCornerShape(12.dp),
        border = BorderStroke(1.dp, borderColor),
        modifier = modifier,
    ) {
        Column(
            modifier = Modifier.padding(horizontal = 10.dp, vertical = 8.dp),
            verticalArrangement = Arrangement.spacedBy(2.dp),
        ) {
            Text(
                text = label,
                style = MaterialTheme.typography.labelSmall,
                color = fg.copy(alpha = 0.78f),
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
            Text(
                text = version,
                style = MaterialTheme.typography.labelMedium.copy(fontFeatureSettings = "tnum"),
                fontWeight = FontWeight.SemiBold,
                maxLines = 1,
                softWrap = false,
                overflow = TextOverflow.Ellipsis,
            )
            Text(
                text = status,
                style = MaterialTheme.typography.labelSmall.copy(fontFeatureSettings = "tnum"),
                fontWeight = if (highlighted || errorTone) FontWeight.SemiBold else FontWeight.Medium,
                color = statusColor,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
        }
    }
}

@Composable
private fun UpdateBadgePill(
    text: String,
    containerColor: Color,
    contentColor: Color,
) {
    Surface(
        color = containerColor,
        contentColor = contentColor,
        shape = CircleShape,
    ) {
        Text(
            text = text,
            style = MaterialTheme.typography.labelSmall,
            fontWeight = FontWeight.SemiBold,
            maxLines = 1,
            modifier = Modifier.padding(horizontal = 7.dp, vertical = 2.dp),
        )
    }
}

@Composable
private fun UpdateMessageBanner(
    message: String,
    isError: Boolean,
    onDismiss: () -> Unit,
) {
    val colors = MaterialTheme.colorScheme
    Surface(
        color = if (isError) colors.errorContainer else colors.surfaceContainerHigh,
        contentColor = if (isError) colors.onErrorContainer else colors.onSurfaceVariant,
        shape = RoundedCornerShape(12.dp),
        border = if (isError) {
            BorderStroke(1.dp, colors.error.copy(alpha = 0.35f))
        } else {
            BorderStroke(1.dp, colors.outlineVariant)
        },
        modifier = Modifier.fillMaxWidth(),
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(start = 10.dp, end = 4.dp, top = 6.dp, bottom = 6.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(6.dp),
        ) {
            Text(
                text = message,
                style = MaterialTheme.typography.bodySmall,
                modifier = Modifier.weight(1f),
            )
            TextButton(
                onClick = onDismiss,
                contentPadding = PaddingValues(horizontal = 6.dp, vertical = 0.dp),
                modifier = Modifier.height(26.dp),
            ) {
                Text(
                    text = "✕",
                    style = MaterialTheme.typography.labelMedium,
                    color = if (isError) colors.onErrorContainer else colors.onSurfaceVariant,
                )
            }
        }
    }
}

@Composable
private fun UpdateChannelSelector(
    includePrereleases: Boolean,
    enabled: Boolean,
    onSelect: (Boolean) -> Unit,
) {
    val colors = MaterialTheme.colorScheme
    Row(
        modifier = Modifier.fillMaxWidth(),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        Text(
            text = stringResource(R.string.updates_channel_label),
            style = MaterialTheme.typography.bodySmall,
            color = colors.onSurfaceVariant,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
            modifier = Modifier.weight(1f),
        )
        Surface(
            shape = CircleShape,
            color = colors.surfaceContainerHigh,
            border = BorderStroke(1.dp, colors.outlineVariant),
            modifier = Modifier.height(30.dp),
        ) {
            Row(
                modifier = Modifier.padding(2.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                ChannelPillOption(
                    label = stringResource(R.string.updates_channel_stable),
                    selected = !includePrereleases,
                    enabled = enabled,
                    onClick = { onSelect(false) },
                )
                ChannelPillOption(
                    label = stringResource(R.string.updates_channel_prerelease),
                    selected = includePrereleases,
                    enabled = enabled,
                    onClick = { onSelect(true) },
                )
            }
        }
    }
}

@Composable
private fun ChannelPillOption(
    label: String,
    selected: Boolean,
    enabled: Boolean,
    onClick: () -> Unit,
) {
    val colors = MaterialTheme.colorScheme
    Surface(
        shape = CircleShape,
        color = if (selected) colors.primaryContainer else Color.Transparent,
        contentColor = if (selected) colors.onPrimaryContainer else colors.onSurfaceVariant,
        modifier = Modifier
            .fillMaxHeight()
            .clip(CircleShape)
            .clickable(enabled = enabled, onClick = onClick),
    ) {
        Box(
            contentAlignment = Alignment.Center,
            modifier = Modifier.padding(horizontal = 10.dp),
        ) {
            Text(
                text = label,
                style = MaterialTheme.typography.labelSmall,
                fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Medium,
                maxLines = 1,
            )
        }
    }
}

@Composable
private fun UpdateProgressBlock(
    stageLabel: String,
    bytes: Long,
    totalBytes: Long,
    onCancel: () -> Unit,
) {
    val colors = MaterialTheme.colorScheme
    Column(
        modifier = Modifier.fillMaxWidth(),
        verticalArrangement = Arrangement.spacedBy(5.dp),
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(6.dp),
        ) {
            Text(
                text = stageLabel,
                style = MaterialTheme.typography.labelMedium,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
                modifier = Modifier.weight(1f),
            )
            if (totalBytes > 0L) {
                val pct = ((bytes.toFloat() / totalBytes.toFloat()).coerceIn(0f, 1f) * 100f).roundToInt()
                Text(
                    text = "$pct%",
                    style = MaterialTheme.typography.labelMedium.copy(fontFeatureSettings = "tnum"),
                    fontWeight = FontWeight.SemiBold,
                    color = colors.primary,
                    maxLines = 1,
                )
            }
        }
        if (totalBytes > 0L) {
            val fraction = (bytes.toFloat() / totalBytes.toFloat()).coerceIn(0f, 1f)
            LinearProgressIndicator(
                progress = { fraction },
                modifier = Modifier
                    .fillMaxWidth()
                    .height(5.dp)
                    .clip(CircleShape),
                color = colors.primary,
                trackColor = colors.surfaceContainerHighest,
                gapSize = 0.dp,
                drawStopIndicator = {},
            )
        } else {
            LinearProgressIndicator(
                modifier = Modifier
                    .fillMaxWidth()
                    .height(5.dp)
                    .clip(CircleShape),
                color = colors.primary,
                trackColor = colors.surfaceContainerHighest,
            )
        }
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            Text(
                text = when {
                    totalBytes > 0L -> "${formatBytes(bytes)} / ${formatBytes(totalBytes)}"
                    bytes > 0L -> formatBytes(bytes)
                    else -> ""
                },
                style = MaterialTheme.typography.labelSmall.copy(fontFeatureSettings = "tnum"),
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
                modifier = Modifier.weight(1f),
            )
            TextButton(
                onClick = onCancel,
                contentPadding = PaddingValues(horizontal = 8.dp, vertical = 0.dp),
                modifier = Modifier.height(26.dp),
            ) {
                Text(
                    text = stringResource(R.string.action_cancel),
                    style = MaterialTheme.typography.labelMedium,
                    color = colors.error,
                )
            }
        }
    }
}

@Composable
internal fun ReleaseChangelogDialog(
    preview: ReleaseChangelogPreview,
    primaryEnabled: Boolean = true,
    onDismiss: () -> Unit,
) {
    val context = LocalContext.current
    val colors = MaterialTheme.colorScheme
    val blocks = remember(preview.notes) { parseChangelogBlocks(preview.notes) }
    val linkUrl = remember(preview.notes, preview.releaseUrl) {
        extractChangelogUrl(preview.notes, preview.releaseUrl)
    }
    PockdDialog(
        title = preview.title,
        onDismissRequest = onDismiss,
        footerLeading = if (linkUrl != null) {
            {
                PockdDialogAction(
                    text = stringResource(R.string.updates_open_github),
                    color = colors.onSurfaceVariant,
                    onClick = { BrowserLauncher.launch(context, linkUrl, foreground = true) },
                )
            }
        } else {
            null
        },
        dismissButton = if (preview.primaryLabel != null && preview.onPrimary != null) {
            {
                PockdDialogAction(
                    text = stringResource(R.string.action_close),
                    color = colors.onSurfaceVariant,
                    onClick = onDismiss,
                )
            }
        } else {
            null
        },
        confirmButton = {
            if (preview.primaryLabel != null && preview.onPrimary != null) {
                PockdDialogAction(
                    text = preview.primaryLabel,
                    enabled = primaryEnabled,
                    onClick = {
                        onDismiss()
                        preview.onPrimary.invoke()
                    },
                )
            } else {
                PockdDialogAction(
                    text = stringResource(R.string.action_close),
                    onClick = onDismiss,
                )
            }
        },
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .heightIn(max = 360.dp)
                .verticalScroll(rememberScrollState()),
            verticalArrangement = Arrangement.spacedBy(6.dp),
        ) {
            if (preview.subtitle.isNotBlank()) {
                Text(
                    text = preview.subtitle,
                    style = MaterialTheme.typography.labelSmall.copy(fontFeatureSettings = "tnum"),
                    color = colors.onSurfaceVariant,
                )
            }
            if (blocks.isEmpty()) {
                Text(
                    text = stringResource(R.string.updates_changelog_empty),
                    style = MaterialTheme.typography.bodySmall,
                    color = colors.onSurfaceVariant,
                )
            } else {
                blocks.forEach { block ->
                    when (block) {
                        is ChangelogBlock.Heading -> Text(
                            text = rememberFormattedChangelogText(block.text),
                            style = if (block.level <= 2) {
                                MaterialTheme.typography.titleSmall
                            } else {
                                MaterialTheme.typography.labelLarge
                            },
                            fontWeight = FontWeight.SemiBold,
                            color = if (block.level <= 2) colors.primary else colors.onSurface,
                            modifier = Modifier.padding(top = if (block.level <= 2) 4.dp else 2.dp),
                        )

                        is ChangelogBlock.Bullet -> Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(start = (block.indent * 12).dp),
                            horizontalArrangement = Arrangement.spacedBy(6.dp),
                            verticalAlignment = Alignment.Top,
                        ) {
                            Text(
                                text = if (block.indent == 0) "•" else "◦",
                                style = MaterialTheme.typography.bodySmall,
                                color = colors.primary,
                            )
                            Text(
                                text = rememberFormattedChangelogText(block.text),
                                style = MaterialTheme.typography.bodySmall,
                                color = colors.onSurface,
                                modifier = Modifier.weight(1f),
                            )
                        }

                        is ChangelogBlock.Quote -> Text(
                            text = rememberFormattedChangelogText(block.text),
                            style = MaterialTheme.typography.labelSmall,
                            color = colors.onSurfaceVariant,
                            modifier = Modifier.padding(top = 2.dp),
                        )

                        is ChangelogBlock.Paragraph -> Text(
                            text = rememberFormattedChangelogText(block.text),
                            style = MaterialTheme.typography.bodySmall,
                            color = colors.onSurface,
                        )

                        ChangelogBlock.Divider -> HorizontalDivider(
                            modifier = Modifier.padding(vertical = 2.dp),
                            color = colors.outlineVariant.copy(alpha = 0.6f),
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun rememberFormattedChangelogText(text: String): AnnotatedString {
    val linkColor = MaterialTheme.colorScheme.primary
    val codeBg = MaterialTheme.colorScheme.surfaceContainerHighest
    return remember(text, linkColor, codeBg) {
        buildAnnotatedString {
            var cursor = 0
            for (match in INLINE_CHANGELOG_TOKEN.findAll(text)) {
                if (match.range.first > cursor) {
                    append(text.substring(cursor, match.range.first))
                }
                val mdLabel = match.groups[1]?.value
                val mdUrl = match.groups[2]?.value
                val boldText = match.groups[3]?.value
                val codeText = match.groups[4]?.value
                val bareUrl = match.groups[5]?.value
                when {
                    mdLabel != null && mdUrl != null -> {
                        if (AppUpdater.isAllowedReleaseUrl(mdUrl)) {
                            pushLink(
                                LinkAnnotation.Url(
                                    url = mdUrl,
                                    styles = TextLinkStyles(
                                        style = SpanStyle(
                                            color = linkColor,
                                            textDecoration = TextDecoration.Underline,
                                        ),
                                    ),
                                ),
                            )
                            append(mdLabel)
                            pop()
                        } else {
                            append(mdLabel)
                        }
                    }

                    boldText != null -> {
                        pushStyle(SpanStyle(fontWeight = FontWeight.SemiBold))
                        append(boldText)
                        pop()
                    }

                    codeText != null -> {
                        pushStyle(SpanStyle(fontFamily = FontFamily.Monospace, background = codeBg))
                        append(" $codeText ")
                        pop()
                    }

                    bareUrl != null -> {
                        val cleanUrl = bareUrl.trimEnd('.', ',', ';')
                        val suffix = bareUrl.removePrefix(cleanUrl)
                        if (AppUpdater.isAllowedReleaseUrl(cleanUrl)) {
                            pushLink(
                                LinkAnnotation.Url(
                                    url = cleanUrl,
                                    styles = TextLinkStyles(
                                        style = SpanStyle(
                                            color = linkColor,
                                            textDecoration = TextDecoration.Underline,
                                        ),
                                    ),
                                ),
                            )
                            append(cleanUrl.removePrefix("https://"))
                            pop()
                        } else {
                            append(cleanUrl)
                        }
                        if (suffix.isNotEmpty()) {
                            append(suffix)
                        }
                    }
                }
                cursor = match.range.last + 1
            }
            if (cursor < text.length) {
                append(text.substring(cursor))
            }
        }
    }
}
