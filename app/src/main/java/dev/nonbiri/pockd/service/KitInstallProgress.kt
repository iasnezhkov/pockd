// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0
package dev.nonbiri.pockd.service

import dev.nonbiri.pockd.protocol.HandoffKind
import dev.nonbiri.pockd.protocol.HandoffSchema
import org.json.JSONObject

enum class KitStepState {
    PENDING,
    RUNNING,
    DONE,
    FAILED,
}

enum class KitInstallPhase {
    STARTING,
    RUNNING,
    APPLYING_HANDOFF,
    DONE,
    FAILED,
}

data class KitInstallStep(
    val index: Int,
    val label: String,
    val state: KitStepState = KitStepState.PENDING,
    val detail: String = "",
)

data class PendingHandoffContinuation(
    val id: String,
    val kind: HandoffKind,
    val target: String,
    val agent: String,
    val launchCommand: String,
    val shellFallbackCommand: String,
    val title: String,
)

data class KitProgressEvent(
    val kitId: String,
    val step: Int,
    val total: Int,
    val phase: String,
    val label: String,
    val downloadedBytes: Long,
    val totalBytes: Long,
    val speedBytesPerSec: Long,
    val percent: Int?,
    val state: String,
    val detail: String,
)

data class KitInstallState(
    val kitId: String,
    val titleRes: Int,
    val sessionName: String,
    val steps: List<KitInstallStep>,
    val activeStep: Int = 1,
    val phaseKey: String = "init",
    val downloadedBytes: Long = 0L,
    val totalBytes: Long = 0L,
    val speedBytesPerSec: Long = 0L,
    val percent: Int? = null,
    val phase: KitInstallPhase = KitInstallPhase.STARTING,
    val version: String? = null,
    val errorDetail: String? = null,
    val minimized: Boolean = false,
    val pendingHandoff: PendingHandoffContinuation? = null,
    val generation: Long = 0L,
    val acceptingEvents: Boolean = true,
) {
    val active: Boolean
        get() = phase == KitInstallPhase.STARTING ||
            phase == KitInstallPhase.RUNNING ||
            phase == KitInstallPhase.APPLYING_HANDOFF

    val downloading: Boolean
        get() = phase == KitInstallPhase.RUNNING &&
            (phaseKey == "download" || phaseKey == "node") &&
            (downloadedBytes > 0L || totalBytes > 0L || percent != null)
}

object KitProgressParser {
    private const val MAX_STEPS = 8
    private const val MAX_LABEL_LEN = 64
    private const val MAX_DETAIL_LEN = 140
    private const val MAX_BYTES = 2L * 1024L * 1024L * 1024L

    fun parse(tag: String?, body: String): KitProgressEvent? {
        val kitId = KitCatalog.progressTagToId(tag) ?: return null
        val json = runCatching { JSONObject(body) }.getOrNull() ?: return null
        if (json.optInt("v", 0) != 1) {
            return null
        }
        val total = json.optInt("n", 0)
        val step = json.optInt("s", 0)
        if (total !in 1..MAX_STEPS || step !in 0..total) {
            return null
        }
        val state = json.optString("st", "")
        if (state !in setOf("running", "done", "failed")) {
            return null
        }
        val phase = HandoffSchema.sanitizeForDisplay(json.optString("p", "")).take(24)
        val label = HandoffSchema.sanitizeForDisplay(json.optString("l", "")).take(MAX_LABEL_LEN)
        val detail = HandoffSchema.sanitizeForDisplay(json.optString("m", "")).take(MAX_DETAIL_LEN)
        val downloaded = json.optLong("d", 0L).coerceIn(0L, MAX_BYTES)
        val totalBytes = json.optLong("t", 0L).coerceIn(0L, MAX_BYTES)
        val speed = json.optLong("r", 0L).coerceIn(0L, MAX_BYTES)
        val rawPct = json.optInt("pct", -1)
        val pct = if (rawPct in 0..100) rawPct else null
        return KitProgressEvent(
            kitId = kitId,
            step = step,
            total = total,
            phase = phase,
            label = label,
            downloadedBytes = downloaded,
            totalBytes = totalBytes,
            speedBytesPerSec = speed,
            percent = pct,
            state = state,
            detail = detail,
        )
    }
}

object KitInstallReducer {
    private val VERSION_DETAIL_REGEX = Regex("^v(\\d[\\w.+-]*)")

    fun initial(
        kit: Kit,
        needsNode22: Boolean,
        pendingHandoff: PendingHandoffContinuation? = null,
        handoffStepLabel: String = "Launch transferred session",
        minimized: Boolean = false,
        generation: Long = 0L,
        acceptingEvents: Boolean = true,
    ): KitInstallState {
        val labels = KitCatalog.defaultStepsFor(kit, needsNode22)
        val steps = labels.mapIndexed { idx, label ->
            KitInstallStep(
                index = idx + 1,
                label = label,
                state = if (idx == 0) KitStepState.RUNNING else KitStepState.PENDING,
            )
        }.toMutableList()
        if (pendingHandoff != null) {
            steps.add(
                KitInstallStep(
                    index = steps.size + 1,
                    label = handoffStepLabel,
                    state = KitStepState.PENDING,
                ),
            )
        }
        return KitInstallState(
            kitId = kit.id,
            titleRes = kit.titleRes,
            sessionName = KitCatalog.sessionName(kit.id),
            steps = steps,
            activeStep = 1,
            phase = KitInstallPhase.STARTING,
            minimized = minimized,
            pendingHandoff = pendingHandoff,
            generation = generation,
            acceptingEvents = acceptingEvents,
        )
    }

    fun attachPendingHandoff(
        current: KitInstallState,
        pendingHandoff: PendingHandoffContinuation,
        handoffStepLabel: String,
    ): KitInstallState {
        val updatedSteps = if (current.pendingHandoff != null) {
            current.steps
        } else {
            current.steps + KitInstallStep(
                index = current.steps.size + 1,
                label = handoffStepLabel,
                state = KitStepState.PENDING,
            )
        }
        return current.copy(
            steps = updatedSteps,
            pendingHandoff = pendingHandoff,
        )
    }

    fun applyProgress(current: KitInstallState, event: KitProgressEvent): KitInstallState {
        if (current.kitId != event.kitId || !current.acceptingEvents) {
            return current
        }
        if (current.phase == KitInstallPhase.DONE ||
            current.phase == KitInstallPhase.FAILED ||
            current.phase == KitInstallPhase.APPLYING_HANDOFF
        ) {
            return current
        }
        val hasHandoffStep = current.pendingHandoff != null
        val baseCount = event.total
        val totalSteps = baseCount + if (hasHandoffStep) 1 else 0
        val existingByIndex = current.steps.associateBy { it.index }
        val handoffLabel = current.steps.lastOrNull()?.takeIf { hasHandoffStep }?.label
            ?: "Launch transferred session"
        val updatedSteps = (1..totalSteps).map { idx ->
            if (hasHandoffStep && idx == totalSteps) {
                val existing = existingByIndex[idx]
                KitInstallStep(
                    index = idx,
                    label = handoffLabel,
                    state = existing?.state ?: KitStepState.PENDING,
                    detail = existing?.detail.orEmpty(),
                )
            } else {
                val existing = existingByIndex[idx]
                val label = when {
                    idx == event.step && event.label.isNotEmpty() -> event.label
                    existing != null -> existing.label
                    else -> "Step $idx"
                }
                val stepState = when (event.state) {
                    "done" -> KitStepState.DONE
                    "failed" -> when {
                        idx < event.step -> KitStepState.DONE
                        idx == event.step || (event.step == 0 && idx == 1) -> KitStepState.FAILED
                        else -> KitStepState.PENDING
                    }
                    else -> when {
                        idx < event.step -> KitStepState.DONE
                        idx == event.step -> KitStepState.RUNNING
                        else -> KitStepState.PENDING
                    }
                }
                val detail = when {
                    idx == event.step && event.detail.isNotEmpty() -> event.detail
                    idx < event.step -> existing?.detail.orEmpty()
                    else -> ""
                }
                KitInstallStep(index = idx, label = label, state = stepState, detail = detail)
            }
        }
        val nextPhase = when (event.state) {
            "done" -> if (hasHandoffStep) KitInstallPhase.APPLYING_HANDOFF else KitInstallPhase.DONE
            "failed" -> KitInstallPhase.FAILED
            else -> KitInstallPhase.RUNNING
        }
        val finalSteps = if (nextPhase == KitInstallPhase.APPLYING_HANDOFF && hasHandoffStep) {
            updatedSteps.mapIndexed { i, step ->
                if (i == updatedSteps.lastIndex) step.copy(state = KitStepState.RUNNING) else step
            }
        } else {
            updatedSteps
        }
        val version = if (event.state != "failed") {
            val matched = VERSION_DETAIL_REGEX.find(event.detail)?.groupValues?.getOrNull(1)
            when {
                matched != null -> matched
                event.state == "done" && event.detail.isNotEmpty() && event.detail.first().isDigit() ->
                    event.detail.substringBefore(" ")

                else -> current.version
            }
        } else {
            current.version
        }
        val error = if (event.state == "failed") {
            event.detail.ifEmpty { current.errorDetail ?: "install failed" }
        } else {
            null
        }
        return current.copy(
            steps = finalSteps,
            activeStep = event.step.coerceAtLeast(1),
            phaseKey = event.phase,
            downloadedBytes = event.downloadedBytes,
            totalBytes = event.totalBytes,
            speedBytesPerSec = event.speedBytesPerSec,
            percent = event.percent,
            phase = nextPhase,
            version = version,
            errorDetail = error,
        )
    }

    fun applyDone(current: KitInstallState, version: String? = null): KitInstallState {
        val hasHandoffStep = current.pendingHandoff != null
        val steps = current.steps.mapIndexed { idx, step ->
            if (hasHandoffStep && idx == current.steps.lastIndex) {
                step.copy(state = KitStepState.RUNNING)
            } else {
                step.copy(state = KitStepState.DONE)
            }
        }
        return current.copy(
            steps = steps,
            phase = if (hasHandoffStep) KitInstallPhase.APPLYING_HANDOFF else KitInstallPhase.DONE,
            percent = 100,
            version = version ?: current.version,
            errorDetail = null,
        )
    }

    fun applyFailed(current: KitInstallState, reason: String?): KitInstallState {
        if (current.phase == KitInstallPhase.DONE) {
            return current
        }
        val cleanReason = HandoffSchema.sanitizeForDisplay(reason.orEmpty()).take(200)
            .ifEmpty { current.errorDetail ?: "install failed" }
        val steps = current.steps.map { step ->
            if (step.state == KitStepState.RUNNING) {
                step.copy(state = KitStepState.FAILED)
            } else {
                step
            }
        }
        return current.copy(
            steps = steps,
            phase = KitInstallPhase.FAILED,
            errorDetail = cleanReason,
        )
    }

    fun formatEta(downloadedBytes: Long, totalBytes: Long, speedBytesPerSec: Long): String? {
        if (speedBytesPerSec <= 0L || totalBytes <= downloadedBytes) {
            return null
        }
        val remaining = (totalBytes - downloadedBytes) / speedBytesPerSec
        if (remaining <= 0L || remaining > 86_400L) {
            return null
        }
        val minutes = remaining / 60L
        val seconds = remaining % 60L
        return if (minutes > 0L) {
            "~${minutes}m ${seconds.toString().padStart(2, '0')}s"
        } else {
            "~${seconds}s"
        }
    }
}
