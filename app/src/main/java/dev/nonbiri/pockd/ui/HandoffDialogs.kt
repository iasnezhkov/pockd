// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0
package dev.nonbiri.pockd.ui

import android.Manifest
import android.app.Activity
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.ContextWrapper
import android.content.Intent
import android.content.pm.PackageManager
import android.util.Size
import android.view.ViewGroup
import android.widget.FrameLayout
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.camera.core.CameraSelector
import androidx.camera.core.ImageAnalysis
import androidx.camera.core.Preview
import androidx.camera.core.resolutionselector.ResolutionSelector
import androidx.camera.core.resolutionselector.ResolutionStrategy
import androidx.camera.lifecycle.ProcessCameraProvider
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.aspectRatio
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.sizeIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.FilterChip
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.drawscope.drawIntoCanvas
import androidx.compose.ui.graphics.nativeCanvas
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextDirection
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.viewinterop.AndroidView
import androidx.core.content.ContextCompat
import androidx.lifecycle.compose.LocalLifecycleOwner
import dev.nonbiri.pockd.R
import dev.nonbiri.pockd.protocol.HandoffCodec
import dev.nonbiri.pockd.protocol.HandoffKind
import dev.nonbiri.pockd.protocol.HandoffPairedSender
import dev.nonbiri.pockd.protocol.HandoffPointerCodec
import dev.nonbiri.pockd.protocol.HandoffSchema
import dev.nonbiri.pockd.service.HandoffEnvStatus
import dev.nonbiri.pockd.service.HandoffPairingOffer
import dev.nonbiri.pockd.service.HandoffPreviewState
import dev.nonbiri.pockd.service.HandoffQrRequest
import dev.nonbiri.pockd.service.HandoffStage
import dev.nonbiri.pockd.service.HandoffTargets
import dev.nonbiri.pockd.service.KitEligibility
import dev.nonbiri.pockd.service.KitProbe
import dev.nonbiri.pockd.service.KitRules
import java.util.concurrent.Executors
import kotlin.math.floor
import kotlinx.coroutines.delay

private val MONO_BLOCK_MAX_HEIGHT = 130.dp
private val CAMERA_MAX_HEIGHT = 220.dp
private val QR_MAX_EDGE = 220.dp
private val QR_ACTION_HEIGHT = 34.dp
private const val ANALYSIS_EDGE = 1280
private const val QUIET_ZONE_MODULES = 4
private const val HANDOFF_CLIP_LABEL = "pockd-handoff"

private tailrec fun Context.unwrapActivity(): Activity? = when (this) {
    is Activity -> this
    is ContextWrapper -> baseContext.unwrapActivity()
    else -> null
}

@Composable
fun HandoffScanDialog(
    onDismiss: () -> Unit,
    onPayload: (String) -> Unit,
    onPasteInstead: () -> Unit,
    onCameraDenied: () -> Unit,
) {
    val context = LocalContext.current
    val colors = MaterialTheme.colorScheme
    var granted by remember {
        mutableStateOf(
            context.checkSelfPermission(Manifest.permission.CAMERA) ==
                PackageManager.PERMISSION_GRANTED,
        )
    }
    var requested by remember { mutableStateOf(false) }
    var bindFailed by remember { mutableStateOf(false) }
    val launcher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.RequestPermission(),
    ) { allowed ->
        granted = allowed
        if (!allowed) {
            onCameraDenied()
            onPasteInstead()
        }
    }
    LaunchedEffect(granted) {
        if (!granted && !requested) {
            requested = true
            launcher.launch(Manifest.permission.CAMERA)
        }
    }

    PockdDialog(
        title = stringResource(R.string.dialog_handoff_scan),
        onDismissRequest = onDismiss,
        dismissButton = {
            PockdDialogAction(
                text = stringResource(R.string.action_cancel),
                onClick = onDismiss,
            )
        },
        confirmButton = {
            PockdDialogAction(
                text = stringResource(R.string.action_handoff_paste),
                onClick = onPasteInstead,
            )
        },
    ) {
        Column(
            modifier = Modifier.fillMaxWidth().verticalScroll(rememberScrollState()),
            verticalArrangement = Arrangement.spacedBy(8.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
        ) {
            Text(
                text = stringResource(R.string.body_handoff_scan),
                style = MaterialTheme.typography.bodySmall,
                color = colors.onSurfaceVariant,
                modifier = Modifier.fillMaxWidth(),
            )
            if (granted && !bindFailed) {
                CameraPreviewPane(
                    onPayload = onPayload,
                    onBindError = { bindFailed = true },
                )
            } else {
                Surface(
                    shape = RoundedCornerShape(12.dp),
                    color = colors.surfaceContainer,
                    border = BorderStroke(1.dp, colors.outlineVariant),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Text(
                        text = stringResource(
                            if (bindFailed) {
                                R.string.warning_handoff_camera_bind
                            } else {
                                R.string.warning_handoff_camera
                            },
                        ),
                        style = MaterialTheme.typography.bodySmall,
                        color = colors.onSurfaceVariant,
                        modifier = Modifier.padding(12.dp),
                    )
                }
            }
        }
    }
}

@android.annotation.SuppressLint("MissingPermission")
@Composable
private fun CameraPreviewPane(
    onPayload: (String) -> Unit,
    onBindError: () -> Unit,
) {
    val lifecycleOwner = LocalLifecycleOwner.current
    val context = LocalContext.current
    val mainExecutor = remember(context) { ContextCompat.getMainExecutor(context) }
    val executor = remember { Executors.newSingleThreadExecutor() }
    val analyzer = remember(mainExecutor, onPayload) {
        QrFrameAnalyzer { raw ->
            mainExecutor.execute { onPayload(raw) }
        }
    }
    val binding = remember { CameraBinding() }
    DisposableEffect(Unit) {
        onDispose {
            binding.disposed = true
            analyzer.stop()
            val provider = binding.provider
            val preview = binding.preview
            val analysis = binding.analysis
            analysis?.clearAnalyzer()
            if (provider != null && preview != null && analysis != null) {
                runCatching { provider.unbind(preview, analysis) }
            }
            binding.provider = null
            binding.preview = null
            binding.analysis = null
            executor.shutdown()
        }
    }
    AndroidView(
        modifier = Modifier
            .sizeIn(maxWidth = CAMERA_MAX_HEIGHT, maxHeight = CAMERA_MAX_HEIGHT)
            .fillMaxWidth()
            .aspectRatio(1f),
        factory = { viewContext ->
            val host = FrameLayout(viewContext).apply {
                layoutParams = ViewGroup.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT,
                    ViewGroup.LayoutParams.MATCH_PARENT,
                )
            }
            val surface = androidx.camera.view.PreviewView(viewContext)
            host.addView(surface)
            val future = ProcessCameraProvider.getInstance(viewContext)
            future.addListener({
                if (binding.disposed) {
                    return@addListener
                }
                val provider = runCatching { future.get() }.getOrNull()
                if (provider == null || binding.disposed) {
                    if (!binding.disposed) {
                        onBindError()
                    }
                    return@addListener
                }
                val selector = ResolutionSelector.Builder()
                    .setResolutionStrategy(
                        ResolutionStrategy(
                            Size(ANALYSIS_EDGE, ANALYSIS_EDGE),
                            ResolutionStrategy.FALLBACK_RULE_CLOSEST_HIGHER_THEN_LOWER,
                        ),
                    )
                    .build()
                val analysis = ImageAnalysis.Builder()
                    .setResolutionSelector(selector)
                    .setBackpressureStrategy(ImageAnalysis.STRATEGY_KEEP_ONLY_LATEST)
                    .build()
                analysis.setAnalyzer(executor, analyzer)
                val preview = Preview.Builder().build()
                preview.setSurfaceProvider(surface.surfaceProvider)
                binding.provider = provider
                binding.preview = preview
                binding.analysis = analysis
                val started = runCatching {
                    provider.unbindAll()
                    provider.bindToLifecycle(
                        lifecycleOwner,
                        CameraSelector.DEFAULT_BACK_CAMERA,
                        preview,
                        analysis,
                    )
                }
                if (started.isFailure || binding.disposed) {
                    analysis.clearAnalyzer()
                    runCatching { provider.unbind(preview, analysis) }
                    binding.provider = null
                    binding.preview = null
                    binding.analysis = null
                    if (!binding.disposed) {
                        onBindError()
                    }
                }
            }, ContextCompat.getMainExecutor(viewContext))
            host
        },
    )
}

private class CameraBinding {
    @Volatile
    var disposed: Boolean = false

    var provider: ProcessCameraProvider? = null
    var preview: Preview? = null
    var analysis: ImageAnalysis? = null
}

@Composable
fun HandoffPasteDialog(
    errorMessage: String? = null,
    onDismiss: () -> Unit,
    onImport: (String) -> Unit,
) {
    val context = LocalContext.current
    val colors = MaterialTheme.colorScheme
    var text by remember { mutableStateOf("") }
    PockdDialog(
        title = stringResource(R.string.dialog_handoff_paste),
        onDismissRequest = onDismiss,
        footerLeading = {
            OutlinedButton(
                onClick = {
                    val clip = context.getSystemService(ClipboardManager::class.java)
                        ?.primaryClip
                        ?.takeIf { it.itemCount > 0 }
                        ?.getItemAt(0)
                        ?.coerceToText(context)
                        ?.toString()
                        .orEmpty()
                    if (clip.isNotBlank()) {
                        text = clip.trim()
                    }
                },
                shape = RoundedCornerShape(10.dp),
                border = BorderStroke(1.dp, colors.outlineVariant),
                colors = ButtonDefaults.outlinedButtonColors(
                    containerColor = colors.surfaceContainer,
                    contentColor = colors.onSurface,
                ),
                modifier = Modifier.height(QR_ACTION_HEIGHT),
                contentPadding = PaddingValues(horizontal = 12.dp, vertical = 0.dp),
            ) {
                Text(
                    text = stringResource(R.string.action_paste_clipboard),
                    style = MaterialTheme.typography.labelMedium,
                    maxLines = 1,
                )
            }
        },
        dismissButton = {
            PockdDialogAction(
                text = stringResource(R.string.action_cancel),
                onClick = onDismiss,
            )
        },
        confirmButton = {
            PockdDialogAction(
                text = stringResource(R.string.action_handoff_import),
                enabled = text.isNotBlank(),
                onClick = { onImport(text) },
            )
        },
    ) {
        Column(
            modifier = Modifier.fillMaxWidth().verticalScroll(rememberScrollState()),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            Text(
                text = stringResource(R.string.body_handoff_paste),
                style = MaterialTheme.typography.bodySmall,
                color = colors.onSurfaceVariant,
            )
            OutlinedTextField(
                value = text,
                onValueChange = { text = it },
                modifier = Modifier.fillMaxWidth(),
                label = { Text(text = stringResource(R.string.label_handoff_payload)) },
                placeholder = { Text(text = stringResource(R.string.hint_handoff_payload)) },
                minLines = 2,
                maxLines = 4,
                textStyle = MaterialTheme.typography.bodySmall.copy(
                    fontFamily = FontFamily.Monospace,
                ),
            )
            if (!errorMessage.isNullOrBlank()) {
                Surface(
                    shape = RoundedCornerShape(10.dp),
                    color = colors.errorContainer,
                    contentColor = colors.onErrorContainer,
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Text(
                        text = HandoffSchema.sanitizeForDisplay(errorMessage),
                        style = MaterialTheme.typography.bodySmall,
                        modifier = Modifier.padding(10.dp),
                    )
                }
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun HandoffPreviewDialog(
    preview: HandoffPreviewState,
    stage: HandoffStage = HandoffStage.IDLE,
    envStatus: HandoffEnvStatus = HandoffEnvStatus.Ready(),
    probe: KitProbe? = null,
    errorMessage: String? = null,
    onDismiss: () -> Unit,
    onReview: () -> Unit,
    onSelectTarget: (String) -> Unit,
    onSelectAgent: (String) -> Unit,
    onFetch: () -> Unit,
    onOpenUpdates: () -> Unit = {},
    onRetryProbe: () -> Unit = {},
    onApply: () -> Unit,
) {
    val colors = MaterialTheme.colorScheme
    val needsFetch = preview.kind == HandoffKind.BUNDLE && !preview.fetched
    val busy = stage != HandoffStage.IDLE
    val agentOptions = remember(preview.agent) {
        if (preview.agent in HandoffSchema.UI_AGENTS) {
            HandoffSchema.UI_AGENTS
        } else {
            HandoffSchema.UI_AGENTS + preview.agent
        }
    }
    PockdDialog(
        title = stringResource(R.string.dialog_handoff_preview),
        onDismissRequest = { if (!busy) onDismiss() },
        dismissOnBackPress = !busy,
        dismissOnClickOutside = !busy,
        dismissButton = {
            PockdDialogAction(
                text = stringResource(R.string.action_cancel),
                enabled = !busy,
                onClick = onDismiss,
            )
        },
        confirmButton = {
            when {
                needsFetch -> PockdDialogAction(
                    text = stringResource(
                        if (stage == HandoffStage.FETCHING) {
                            R.string.action_handoff_fetching
                        } else {
                            R.string.action_handoff_fetch
                        },
                    ),
                    enabled = !busy,
                    onClick = onFetch,
                )

                !preview.reviewed -> PockdDialogAction(
                    text = stringResource(R.string.action_handoff_review),
                    enabled = !busy,
                    onClick = onReview,
                )

                envStatus is HandoffEnvStatus.ProbeFailed -> PockdDialogAction(
                    text = stringResource(R.string.action_retry),
                    enabled = !busy,
                    onClick = onRetryProbe,
                )

                envStatus is HandoffEnvStatus.MissingHandoffHelper -> PockdDialogAction(
                    text = stringResource(R.string.action_handoff_open_updates),
                    enabled = !busy,
                    onClick = onOpenUpdates,
                )

                envStatus is HandoffEnvStatus.MissingAgentKit -> PockdDialogAction(
                    text = stringResource(
                        if (busy) {
                            R.string.action_handoff_applying
                        } else {
                            R.string.action_handoff_install_and_apply
                        },
                    ),
                    enabled = !busy && envStatus.eligibility is KitEligibility.Ok,
                    onClick = onApply,
                )

                envStatus is HandoffEnvStatus.ContainerStopped -> PockdDialogAction(
                    text = stringResource(
                        if (busy) {
                            R.string.action_handoff_applying
                        } else {
                            R.string.action_handoff_start_and_apply
                        },
                    ),
                    enabled = !busy,
                    onClick = onApply,
                )

                else -> PockdDialogAction(
                    text = stringResource(
                        if (busy) {
                            R.string.action_handoff_applying
                        } else {
                            R.string.action_handoff_apply_short
                        },
                    ),
                    enabled = !busy && envStatus !is HandoffEnvStatus.Checking,
                    onClick = onApply,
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
            TrustBanner(preview)
            if (busy) {
                LinearProgressIndicator(
                    modifier = Modifier.fillMaxWidth().height(4.dp),
                    color = colors.primary,
                    trackColor = colors.surfaceContainerHighest,
                )
            }
            if (!errorMessage.isNullOrBlank()) {
                Surface(
                    shape = RoundedCornerShape(10.dp),
                    color = colors.errorContainer,
                    contentColor = colors.onErrorContainer,
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Text(
                        text = HandoffSchema.sanitizeForDisplay(errorMessage),
                        style = MaterialTheme.typography.bodySmall,
                        modifier = Modifier.padding(10.dp),
                    )
                }
            }
            preview.brief?.let { brief ->
                HandoffReadout(stringResource(R.string.readout_handoff_repo), brief.repo)
                HandoffReadout(stringResource(R.string.readout_handoff_branch), brief.branch)
                HandoffReadout(
                    stringResource(R.string.readout_handoff_commit),
                    if (brief.commit.isEmpty()) {
                        stringResource(R.string.value_handoff_no_commit)
                    } else {
                        brief.commit.take(12)
                    },
                )
                brief.url?.takeIf { it.isNotEmpty() }?.let {
                    HandoffReadout(stringResource(R.string.readout_handoff_remote), it)
                }
                brief.title?.takeIf { it.isNotEmpty() }?.let {
                    HandoffReadout(stringResource(R.string.readout_handoff_title), it)
                }
                if (brief.done.isNotEmpty()) {
                    HandoffList(stringResource(R.string.label_handoff_done), brief.done)
                }
                if (brief.next.isNotEmpty()) {
                    HandoffList(stringResource(R.string.label_handoff_next), brief.next)
                }
                MonospaceBlock(
                    title = stringResource(R.string.label_handoff_prompt),
                    body = HandoffSchema.sanitizeForDisplay(brief.prompt),
                )
            }
            preview.pointer?.let { pointer ->
                HandoffReadout(
                    stringResource(R.string.readout_handoff_sender),
                    "${pointer.ip}:${pointer.port}",
                )
                HandoffReadout(
                    stringResource(R.string.readout_handoff_size),
                    stringResource(R.string.value_handoff_bytes, pointer.size),
                )
                if (needsFetch) {
                    val ttlLeft = pointer.secondsLeft(System.currentTimeMillis() / 1000L)
                    HandoffReadout(
                        stringResource(R.string.readout_handoff_ttl),
                        if (ttlLeft > 0L) {
                            stringResource(R.string.value_handoff_ttl, ttlLeft.toInt())
                        } else {
                            stringResource(R.string.body_handoff_qr_expired)
                        },
                    )
                }
            }
            preview.bundle?.let { bundle ->
                HandoffReadout(
                    stringResource(R.string.readout_handoff_repo),
                    bundle.manifestRepo,
                )
                HandoffReadout(
                    stringResource(R.string.readout_handoff_branch),
                    bundle.manifestBranch,
                )
                HandoffReadout(
                    stringResource(R.string.readout_handoff_commit),
                    if (bundle.manifestCommit.isEmpty()) {
                        stringResource(R.string.value_handoff_no_commit)
                    } else {
                        bundle.manifestCommit.take(12)
                    },
                )
                bundle.diffStat?.let { stat ->
                    HandoffReadout(
                        stringResource(R.string.readout_handoff_diff),
                        stringResource(
                            R.string.value_handoff_diff,
                            stat.files,
                            stat.added,
                            stat.removed,
                        ),
                    )
                }
                if (bundle.transcriptRecords > 0) {
                    HandoffReadout(
                        stringResource(R.string.readout_handoff_transcript),
                        stringResource(
                            R.string.value_handoff_transcript,
                            bundle.transcriptRecords,
                        ),
                    )
                }
                if (bundle.redactions.isNotEmpty()) {
                    HandoffList(
                        stringResource(R.string.label_handoff_redactions),
                        bundle.redactions,
                    )
                }
                val memberLabels = bundle.members.map { member ->
                    "${member.name} (${stringResource(R.string.value_handoff_bytes, member.size)})"
                }
                HandoffList(stringResource(R.string.label_handoff_members), memberLabels)
                if (bundle.fileList.isNotEmpty()) {
                    HandoffList(
                        stringResource(R.string.label_handoff_files),
                        bundle.fileList,
                    )
                }
                if (bundle.patchHead.isNotEmpty()) {
                    MonospaceBlock(
                        title = stringResource(R.string.label_handoff_patch),
                        body = bundle.patchHead.joinToString("\n"),
                    )
                }
                if (bundle.briefMarkdown.isNotEmpty()) {
                    MonospaceBlock(
                        title = stringResource(R.string.label_handoff_brief),
                        body = bundle.briefMarkdown,
                    )
                }
            }
            if (preview.targets.isNotEmpty()) {
                Text(
                    text = stringResource(R.string.label_handoff_target),
                    style = MaterialTheme.typography.labelLarge,
                    color = colors.onSurface,
                )
                FlowRow(
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                    verticalArrangement = Arrangement.spacedBy(4.dp),
                ) {
                    preview.targets.forEach { target ->
                        FilterChip(
                            selected = target == preview.selectedTarget,
                            enabled = !busy,
                            onClick = { onSelectTarget(target) },
                            label = {
                                Text(
                                    text = HandoffTargets.shortDescribe(target),
                                    style = MaterialTheme.typography.labelSmall,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                )
                            },
                        )
                    }
                }
            }
            if (!needsFetch) {
                Text(
                    text = stringResource(R.string.label_handoff_agent),
                    style = MaterialTheme.typography.labelLarge,
                    color = colors.onSurface,
                )
                FlowRow(
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                    verticalArrangement = Arrangement.spacedBy(4.dp),
                ) {
                    agentOptions.forEach { agent ->
                        FilterChip(
                            selected = agent == preview.agent,
                            enabled = !busy,
                            onClick = { onSelectAgent(agent) },
                            label = {
                                Text(
                                    text = agent,
                                    style = MaterialTheme.typography.labelSmall,
                                    maxLines = 1,
                                )
                            },
                        )
                    }
                }
                HandoffEnvBanner(
                    envStatus = envStatus,
                    probe = probe,
                    selectedAgent = preview.agent,
                    enabled = !busy,
                    onSwitchToShell = { onSelectAgent("shell") },
                    onRetryProbe = onRetryProbe,
                )
            }
            Text(
                text = if (preview.reviewed && !needsFetch) {
                    stringResource(
                        R.string.action_handoff_apply,
                        HandoffTargets.shortDescribe(preview.selectedTarget),
                    )
                } else {
                    stringResource(R.string.warning_handoff_confirm)
                },
                style = MaterialTheme.typography.bodySmall,
                color = if (preview.reviewed && !needsFetch) colors.primary else colors.onSurfaceVariant,
            )
        }
    }
}

@Composable
private fun HandoffEnvBanner(
    envStatus: HandoffEnvStatus,
    probe: KitProbe?,
    selectedAgent: String,
    enabled: Boolean,
    onSwitchToShell: () -> Unit,
    onRetryProbe: () -> Unit,
) {
    val colors = MaterialTheme.colorScheme
    when (envStatus) {
        HandoffEnvStatus.Checking -> Row(
            modifier = Modifier.fillMaxWidth().padding(vertical = 2.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            CircularProgressIndicator(
                modifier = Modifier.size(12.dp),
                strokeWidth = 1.8.dp,
                color = colors.primary,
                trackColor = colors.outlineVariant,
            )
            Text(
                text = stringResource(R.string.handoff_env_checking),
                style = MaterialTheme.typography.bodySmall,
                color = colors.onSurfaceVariant,
            )
        }

        is HandoffEnvStatus.Ready -> Row(
            modifier = Modifier.fillMaxWidth().padding(vertical = 2.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(7.dp),
        ) {
            Surface(
                shape = CircleShape,
                color = colors.primary,
                modifier = Modifier.size(6.dp),
            ) {}
            Text(
                text = if (!envStatus.agentVersion.isNullOrBlank()) {
                    stringResource(R.string.handoff_env_ready_ver, selectedAgent, envStatus.agentVersion)
                } else {
                    stringResource(R.string.handoff_env_ready, selectedAgent)
                },
                style = MaterialTheme.typography.bodySmall,
                color = colors.onSurfaceVariant,
            )
        }

        HandoffEnvStatus.ContainerStopped -> Surface(
            shape = RoundedCornerShape(10.dp),
            color = colors.surfaceContainer,
            border = BorderStroke(1.dp, colors.outlineVariant),
            modifier = Modifier.fillMaxWidth(),
        ) {
            Column(
                modifier = Modifier.padding(10.dp),
                verticalArrangement = Arrangement.spacedBy(3.dp),
            ) {
                Text(
                    text = stringResource(R.string.handoff_env_stopped),
                    style = MaterialTheme.typography.labelMedium,
                    color = colors.onSurface,
                )
                Text(
                    text = stringResource(R.string.handoff_env_stopped_detail),
                    style = MaterialTheme.typography.bodySmall,
                    color = colors.onSurfaceVariant,
                )
            }
        }

        is HandoffEnvStatus.ProbeFailed -> Surface(
            shape = RoundedCornerShape(10.dp),
            color = colors.errorContainer,
            contentColor = colors.onErrorContainer,
            modifier = Modifier.fillMaxWidth(),
        ) {
            Column(
                modifier = Modifier.padding(10.dp),
                verticalArrangement = Arrangement.spacedBy(4.dp),
            ) {
                Text(
                    text = stringResource(R.string.handoff_env_probe_failed),
                    style = MaterialTheme.typography.labelMedium,
                )
                Text(
                    text = HandoffSchema.sanitizeForDisplay(envStatus.message),
                    style = MaterialTheme.typography.bodySmall,
                )
                TextButton(
                    onClick = onRetryProbe,
                    enabled = enabled,
                    contentPadding = PaddingValues(horizontal = 0.dp, vertical = 2.dp),
                    modifier = Modifier.height(28.dp),
                ) {
                    Text(
                        text = stringResource(R.string.action_retry),
                        style = MaterialTheme.typography.labelMedium,
                        color = colors.onErrorContainer,
                    )
                }
            }
        }

        HandoffEnvStatus.MissingHandoffHelper -> Surface(
            shape = RoundedCornerShape(10.dp),
            color = colors.errorContainer,
            contentColor = colors.onErrorContainer,
            modifier = Modifier.fillMaxWidth(),
        ) {
            Column(
                modifier = Modifier.padding(10.dp),
                verticalArrangement = Arrangement.spacedBy(3.dp),
            ) {
                Text(
                    text = stringResource(R.string.handoff_env_missing_helper),
                    style = MaterialTheme.typography.labelMedium,
                )
                Text(
                    text = stringResource(R.string.handoff_env_missing_helper_detail),
                    style = MaterialTheme.typography.bodySmall,
                )
            }
        }

        is HandoffEnvStatus.MissingAgentKit -> {
            val kitTitle = stringResource(envStatus.kit.titleRes)
            val blocked = envStatus.eligibility as? KitEligibility.Blocked
            val containerColor = if (blocked != null) {
                colors.errorContainer
            } else {
                colors.surfaceContainer
            }
            val borderColor = if (blocked != null) {
                colors.error.copy(alpha = 0.6f)
            } else {
                colors.primary.copy(alpha = 0.55f)
            }
            val titleColor = if (blocked != null) colors.onErrorContainer else colors.onSurface
            val bodyColor = if (blocked != null) colors.onErrorContainer else colors.onSurfaceVariant
            Surface(
                shape = RoundedCornerShape(10.dp),
                color = containerColor,
                border = BorderStroke(1.dp, borderColor),
                modifier = Modifier.fillMaxWidth(),
            ) {
                Column(
                    modifier = Modifier.padding(10.dp),
                    verticalArrangement = Arrangement.spacedBy(4.dp),
                ) {
                    Text(
                        text = stringResource(R.string.handoff_env_missing_kit, kitTitle),
                        style = MaterialTheme.typography.labelMedium,
                        color = titleColor,
                    )
                    Text(
                        text = if (blocked != null) {
                            when {
                                blocked.reasonRes == R.string.kit_block_space -> stringResource(
                                    R.string.kit_block_space,
                                    formatBytes(KitRules.requiredBytes(envStatus.kit, probe)),
                                )

                                blocked.arg != null -> stringResource(blocked.reasonRes, blocked.arg)
                                else -> stringResource(blocked.reasonRes)
                            }
                        } else {
                            stringResource(R.string.handoff_env_missing_kit_detail, kitTitle)
                        },
                        style = MaterialTheme.typography.bodySmall,
                        color = bodyColor,
                    )
                    if (selectedAgent != "shell") {
                        TextButton(
                            onClick = onSwitchToShell,
                            enabled = enabled,
                            contentPadding = PaddingValues(horizontal = 0.dp, vertical = 2.dp),
                            modifier = Modifier.height(28.dp),
                        ) {
                            Text(
                                text = stringResource(R.string.action_handoff_use_shell),
                                style = MaterialTheme.typography.labelMedium,
                                color = if (blocked != null) colors.onErrorContainer else colors.primary,
                            )
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun TrustBanner(preview: HandoffPreviewState) {
    val colors = MaterialTheme.colorScheme
    val verified = preview.verified
    Surface(
        shape = RoundedCornerShape(10.dp),
        color = if (verified) colors.primaryContainer else colors.errorContainer,
        contentColor = if (verified) colors.onPrimaryContainer else colors.onErrorContainer,
        modifier = Modifier.fillMaxWidth(),
    ) {
        Column(modifier = Modifier.padding(10.dp)) {
            Text(
                text = if (verified) {
                    stringResource(R.string.banner_handoff_verified, preview.senderLabel.orEmpty())
                } else {
                    stringResource(R.string.banner_handoff_unverified)
                },
                style = MaterialTheme.typography.titleSmall,
                fontWeight = FontWeight.SemiBold,
            )
            Text(
                text = stringResource(
                    if (verified) {
                        R.string.banner_handoff_verified_detail
                    } else {
                        R.string.banner_handoff_detail
                    },
                ),
                style = MaterialTheme.typography.bodySmall,
            )
        }
    }
}

@Composable
private fun HandoffReadout(label: String, value: String) {
    val colors = MaterialTheme.colorScheme
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.spacedBy(8.dp),
        verticalAlignment = Alignment.Top,
    ) {
        Text(
            text = label,
            style = MaterialTheme.typography.bodySmall,
            color = colors.onSurfaceVariant,
            modifier = Modifier.weight(0.42f),
            maxLines = 2,
            overflow = TextOverflow.Ellipsis,
        )
        Text(
            text = HandoffSchema.sanitizeForDisplay(value),
            style = MaterialTheme.typography.bodySmall.copy(
                fontFamily = FontFamily.Monospace,
                textDirection = TextDirection.Ltr,
            ),
            color = colors.onSurface,
            textAlign = TextAlign.End,
            modifier = Modifier.weight(0.58f),
            maxLines = 2,
            overflow = TextOverflow.Ellipsis,
        )
    }
}

@Composable
private fun HandoffList(label: String, items: List<String>) {
    val colors = MaterialTheme.colorScheme
    Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
        Text(
            text = label,
            style = MaterialTheme.typography.labelLarge,
            color = colors.onSurface,
        )
        items.forEach { item ->
            Text(
                text = "• ${HandoffSchema.sanitizeForDisplay(item)}",
                style = MaterialTheme.typography.bodySmall.copy(
                    fontFamily = FontFamily.Monospace,
                    textDirection = TextDirection.Ltr,
                ),
                color = colors.onSurfaceVariant,
            )
        }
    }
}

@Composable
private fun MonospaceBlock(title: String, body: String) {
    val colors = MaterialTheme.colorScheme
    Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
        Text(
            text = title,
            style = MaterialTheme.typography.labelLarge,
            color = colors.onSurface,
        )
        Surface(
            shape = RoundedCornerShape(10.dp),
            color = colors.surfaceContainer,
            border = BorderStroke(1.dp, colors.outlineVariant),
            modifier = Modifier.fillMaxWidth(),
        ) {
            Text(
                text = body,
                style = MaterialTheme.typography.bodySmall.copy(
                    fontFamily = FontFamily.Monospace,
                    textDirection = TextDirection.Ltr,
                ),
                color = colors.onSurfaceVariant,
                modifier = Modifier
                    .fillMaxWidth()
                    .heightIn(max = MONO_BLOCK_MAX_HEIGHT)
                    .verticalScroll(rememberScrollState())
                    .padding(8.dp),
            )
        }
    }
}

private fun summarizeOutgoingPayload(payload: String): String? {
    val trimmed = payload.trim()
    if (trimmed.startsWith(HandoffPointerCodec.PREFIX)) {
        val pointer = runCatching { HandoffPointerCodec.parse(trimmed, emptyMap()) }.getOrNull()
            ?: return null
        return "${pointer.ip}:${pointer.port}"
    }
    val brief = runCatching {
        val envelope = HandoffCodec.decodeBriefText(trimmed, emptyMap())
        val json = HandoffCodec.inflateRaw(envelope.body, HandoffCodec.BRIEF_JSON_MAX)
            .toString(Charsets.UTF_8)
        HandoffSchema.parse(json)
    }.getOrNull() ?: return null
    val branch = brief.branch.takeIf { it.isNotEmpty() && it != "none" }
    return if (branch != null) "${brief.repo} · $branch" else brief.repo
}

@Composable
fun HandoffQrDialog(request: HandoffQrRequest, onDismiss: () -> Unit) {
    val context = LocalContext.current
    val colors = MaterialTheme.colorScheme
    val view = LocalView.current
    val isBundle = request.mode == HandoffKind.BUNDLE.wire
    val matrix = remember(request.payload) {
        runCatching { QrMatrix.encode(request.payload) }.getOrNull()
    }
    val decodedSummary = remember(request.payload) {
        summarizeOutgoingPayload(request.payload)
    }
    val deadlineSeconds = request.receivedAtSeconds + request.expiresSeconds.toLong()
    var remainingSeconds by remember(request.payload, request.receivedAtSeconds, request.expiresSeconds) {
        mutableLongStateOf(
            (deadlineSeconds - System.currentTimeMillis() / 1000L).coerceAtLeast(0L),
        )
    }
    var copied by remember(request.payload) { mutableStateOf(false) }

    LaunchedEffect(isBundle, deadlineSeconds) {
        if (!isBundle) {
            return@LaunchedEffect
        }
        while (true) {
            val left = (deadlineSeconds - System.currentTimeMillis() / 1000L).coerceAtLeast(0L)
            remainingSeconds = left
            if (left <= 0L) {
                break
            }
            delay(1000L)
        }
    }
    LaunchedEffect(copied) {
        if (copied) {
            delay(1600L)
            copied = false
        }
    }

    val modulePaint = remember {
        android.graphics.Paint().apply {
            isAntiAlias = false
            isDither = false
            isFilterBitmap = false
            style = android.graphics.Paint.Style.FILL
        }
    }
    DisposableEffect(request.payload) {
        val window = view.context.unwrapActivity()?.window
        val previous = window?.attributes?.screenBrightness
        if (window != null) {
            window.attributes = window.attributes.also { it.screenBrightness = 1f }
        }
        onDispose {
            if (window != null && previous != null) {
                window.attributes = window.attributes.also { it.screenBrightness = previous }
            }
        }
    }
    val modeLabel = stringResource(
        if (isBundle) R.string.handoff_mode_bundle else R.string.handoff_mode_brief,
    )
    PockdDialog(
        title = HandoffSchema.sanitizeForDisplay(request.title)
            .ifEmpty { stringResource(R.string.dialog_handoff_qr) },
        onDismissRequest = onDismiss,
        centerTitle = true,
        titleDirectionLtr = true,
        confirmButton = {
            PockdDialogAction(
                text = stringResource(R.string.action_handoff_close),
                onClick = onDismiss,
            )
        },
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .verticalScroll(rememberScrollState()),
            verticalArrangement = Arrangement.spacedBy(8.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
        ) {
            if (matrix == null) {
                Text(
                    text = stringResource(R.string.warning_handoff_qr_failed),
                    style = MaterialTheme.typography.bodySmall,
                    color = colors.error,
                    textAlign = TextAlign.Center,
                )
            } else {
                Surface(
                    color = Color.White,
                    shape = RoundedCornerShape(6.dp),
                    modifier = Modifier
                        .sizeIn(maxWidth = QR_MAX_EDGE, maxHeight = QR_MAX_EDGE)
                        .fillMaxWidth(0.84f)
                        .aspectRatio(1f),
                ) {
                    Canvas(modifier = Modifier.fillMaxSize()) {
                        val modules = matrix.size
                        if (modules <= 0) {
                            return@Canvas
                        }
                        val span = modules + 2 * QUIET_ZONE_MODULES
                        val cell = floor(size.minDimension / span)
                        if (cell < 1f) {
                            return@Canvas
                        }
                        val edge = cell * span
                        val originX = floor((size.width - edge) / 2f)
                        val originY = floor((size.height - edge) / 2f)
                        val inset = cell * QUIET_ZONE_MODULES
                        drawIntoCanvas { target ->
                            modulePaint.color = android.graphics.Color.WHITE
                            target.nativeCanvas.drawRect(
                                originX,
                                originY,
                                originX + edge,
                                originY + edge,
                                modulePaint,
                            )
                            modulePaint.color = android.graphics.Color.BLACK
                            for (row in 0 until modules) {
                                for (column in 0 until matrix[row].size) {
                                    if (!matrix[row][column]) {
                                        continue
                                    }
                                    val left = originX + inset + column * cell
                                    val top = originY + inset + row * cell
                                    target.nativeCanvas.drawRect(
                                        left,
                                        top,
                                        left + cell,
                                        top + cell,
                                        modulePaint,
                                    )
                                }
                            }
                        }
                    }
                }
                Text(
                    text = when {
                        !isBundle -> stringResource(
                            R.string.body_handoff_qr_offline,
                            matrix.size,
                        )

                        remainingSeconds <= 0L -> stringResource(R.string.body_handoff_qr_expired)
                        else -> stringResource(
                            R.string.body_handoff_qr,
                            matrix.size,
                            remainingSeconds.toInt(),
                        )
                    },
                    style = MaterialTheme.typography.bodySmall,
                    color = if (isBundle && remainingSeconds <= 0L) {
                        colors.error
                    } else {
                        colors.onSurfaceVariant
                    },
                    textAlign = TextAlign.Center,
                )
            }
            Text(
                text = if (decodedSummary != null) {
                    "$modeLabel · ${HandoffSchema.sanitizeForDisplay(decodedSummary)}"
                } else {
                    stringResource(R.string.body_handoff_qr_mode, modeLabel)
                },
                style = MaterialTheme.typography.labelSmall,
                color = colors.onSurfaceVariant,
                textAlign = TextAlign.Center,
                maxLines = 2,
                overflow = TextOverflow.Ellipsis,
            )
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                OutlinedButton(
                    onClick = {
                        runCatching {
                            context.getSystemService(ClipboardManager::class.java)
                                ?.setPrimaryClip(
                                    ClipData.newPlainText(HANDOFF_CLIP_LABEL, request.payload),
                                )
                            copied = true
                        }
                    },
                    shape = RoundedCornerShape(10.dp),
                    border = BorderStroke(1.dp, colors.outlineVariant),
                    colors = ButtonDefaults.outlinedButtonColors(
                        containerColor = colors.surfaceContainer,
                        contentColor = colors.onSurface,
                    ),
                    modifier = Modifier.weight(1f).height(QR_ACTION_HEIGHT),
                    contentPadding = PaddingValues(horizontal = 10.dp, vertical = 0.dp),
                ) {
                    Text(
                        text = stringResource(
                            if (copied) R.string.body_handoff_qr_copied else R.string.action_copy,
                        ),
                        style = MaterialTheme.typography.labelLarge,
                        maxLines = 1,
                    )
                }
                OutlinedButton(
                    onClick = {
                        runCatching {
                            val sendIntent = Intent(Intent.ACTION_SEND).apply {
                                type = "text/plain"
                                putExtra(Intent.EXTRA_TEXT, request.payload)
                            }
                            context.startActivity(Intent.createChooser(sendIntent, null))
                        }
                    },
                    shape = RoundedCornerShape(10.dp),
                    border = BorderStroke(1.dp, colors.outlineVariant),
                    colors = ButtonDefaults.outlinedButtonColors(
                        containerColor = colors.surfaceContainer,
                        contentColor = colors.onSurface,
                    ),
                    modifier = Modifier.weight(1f).height(QR_ACTION_HEIGHT),
                    contentPadding = PaddingValues(horizontal = 10.dp, vertical = 0.dp),
                ) {
                    Text(
                        text = stringResource(R.string.action_share),
                        style = MaterialTheme.typography.labelLarge,
                        maxLines = 1,
                    )
                }
            }
        }
    }
}

@Composable
fun HandoffPairingDialog(
    offer: HandoffPairingOffer,
    onDismiss: () -> Unit,
    onTrust: () -> Unit,
) {
    val colors = MaterialTheme.colorScheme
    PockdDialog(
        title = stringResource(
            if (offer.conflictingKid != null) {
                R.string.dialog_handoff_pairing_conflict
            } else {
                R.string.dialog_handoff_pairing
            },
        ),
        onDismissRequest = onDismiss,
        dismissButton = {
            PockdDialogAction(
                text = stringResource(R.string.action_cancel),
                onClick = onDismiss,
            )
        },
        confirmButton = {
            PockdDialogAction(
                text = stringResource(
                    when {
                        offer.conflictingKid != null -> R.string.action_handoff_trust_anyway
                        offer.replacedLabel != null -> R.string.action_handoff_replace
                        else -> R.string.action_handoff_trust
                    },
                ),
                onClick = onTrust,
            )
        },
    ) {
        Column(
            modifier = Modifier.fillMaxWidth().verticalScroll(rememberScrollState()),
            verticalArrangement = Arrangement.spacedBy(6.dp),
        ) {
            if (offer.conflictingKid != null) {
                Surface(
                    shape = RoundedCornerShape(10.dp),
                    color = colors.errorContainer,
                    contentColor = colors.onErrorContainer,
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Column(modifier = Modifier.padding(10.dp)) {
                        Text(
                            text = stringResource(
                                R.string.banner_handoff_pairing_conflict,
                                HandoffSchema.sanitizeForDisplay(offer.label),
                            ),
                            style = MaterialTheme.typography.titleSmall,
                            fontWeight = FontWeight.SemiBold,
                        )
                        Text(
                            text = stringResource(R.string.body_handoff_pairing_conflict),
                            style = MaterialTheme.typography.bodySmall,
                        )
                    }
                }
            }
            HandoffReadout(stringResource(R.string.readout_handoff_label), offer.label)
            HandoffReadout(stringResource(R.string.readout_handoff_kid), offer.kidHex)
            offer.conflictingKid?.let { conflicting ->
                HandoffReadout(
                    stringResource(R.string.readout_handoff_kid_trusted),
                    conflicting,
                )
            }
            if (offer.conflictingKid == null) {
                Text(
                    text = if (offer.replacedLabel != null) {
                        stringResource(R.string.body_handoff_pairing_replace, offer.replacedLabel)
                    } else {
                        stringResource(R.string.body_handoff_pairing_new)
                    },
                    style = MaterialTheme.typography.bodySmall,
                    color = colors.onSurfaceVariant,
                )
            }
        }
    }
}

@Composable
fun HandoffSendersDialog(
    senders: List<HandoffPairedSender>,
    onDismiss: () -> Unit,
    onForget: (String) -> Unit,
    onScanPair: (() -> Unit)? = null,
) {
    val colors = MaterialTheme.colorScheme
    PockdDialog(
        title = stringResource(R.string.dialog_handoff_senders),
        onDismissRequest = onDismiss,
        dismissButton = if (senders.isEmpty() && onScanPair != null) {
            {
                PockdDialogAction(
                    text = stringResource(R.string.action_handoff_scan),
                    onClick = onScanPair,
                )
            }
        } else {
            null
        },
        confirmButton = {
            PockdDialogAction(
                text = stringResource(R.string.action_handoff_close),
                onClick = onDismiss,
            )
        },
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .verticalScroll(rememberScrollState()),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            if (senders.isEmpty()) {
                Text(
                    text = stringResource(R.string.empty_handoff_senders),
                    style = MaterialTheme.typography.bodyMedium,
                    color = colors.onSurface,
                )
                Text(
                    text = stringResource(R.string.empty_handoff_senders_hint),
                    style = MaterialTheme.typography.bodySmall,
                    color = colors.onSurfaceVariant,
                )
            }
            senders.forEach { sender ->
                Surface(
                    shape = RoundedCornerShape(10.dp),
                    color = colors.surfaceContainer,
                    border = BorderStroke(1.dp, colors.outlineVariant),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Row(
                        modifier = Modifier.fillMaxWidth().padding(10.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = HandoffSchema.sanitizeForDisplay(sender.label),
                                style = MaterialTheme.typography.bodyMedium,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                            )
                            Text(
                                text = sender.kidHex,
                                style = MaterialTheme.typography.labelSmall.copy(
                                    fontFamily = FontFamily.Monospace,
                                ),
                                color = colors.onSurfaceVariant,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                            )
                        }
                        TextButton(onClick = { onForget(sender.kidHex) }) {
                            Text(text = stringResource(R.string.action_handoff_forget))
                        }
                    }
                }
            }
        }
    }
}
