// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0
package dev.nonbiri.pockd.service

import dev.nonbiri.pockd.protocol.DaemonStatus
import dev.nonbiri.pockd.protocol.HandoffBrief
import dev.nonbiri.pockd.protocol.HandoffBundle
import dev.nonbiri.pockd.protocol.HandoffBundlePreview
import dev.nonbiri.pockd.protocol.HandoffCodec
import dev.nonbiri.pockd.protocol.HandoffKind
import dev.nonbiri.pockd.protocol.HandoffLaunch
import dev.nonbiri.pockd.protocol.HandoffPairedSender
import dev.nonbiri.pockd.protocol.HandoffPointer
import dev.nonbiri.pockd.protocol.HandoffPointerCodec
import dev.nonbiri.pockd.protocol.HandoffSchema

class HandoffDirectionException(message: String) : Exception(message)

enum class HandoffNotice {
    PUT_UNSUPPORTED,
}

enum class HandoffStage {
    IDLE,
    FETCHING,
    WRITING,
    LAUNCHING,
}

data class HandoffQrRequest(
    val mode: String,
    val payload: String,
    val title: String,
    val expiresSeconds: Int,
    val receivedAtSeconds: Long,
)

data class HandoffPairingOffer(
    val label: String,
    val kidHex: String,
    val key: ByteArray,
    val replacedLabel: String?,
    val conflictingKid: String? = null,
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) {
            return true
        }
        val typed = other as? HandoffPairingOffer ?: return false
        return label == typed.label && kidHex == typed.kidHex && key.contentEquals(typed.key) &&
            replacedLabel == typed.replacedLabel && conflictingKid == typed.conflictingKid
    }

    override fun hashCode(): Int {
        var result = label.hashCode()
        result = result * 31 + kidHex.hashCode()
        result = result * 31 + key.contentHashCode()
        result = result * 31 + (replacedLabel?.hashCode() ?: 0)
        return result * 31 + (conflictingKid?.hashCode() ?: 0)
    }
}

data class HandoffPreviewState(
    val kind: HandoffKind,
    val brief: HandoffBrief? = null,
    val bundle: HandoffBundlePreview? = null,
    val pointer: HandoffPointer? = null,
    val senderLabel: String? = null,
    val kidHex: String? = null,
    val targets: List<String> = emptyList(),
    val selectedTarget: String = "",
    val agent: String = HandoffSchema.AGENTS.first(),
    val reviewed: Boolean = false,
    val fetched: Boolean = false,
    val expiresAtSeconds: Long = 0L,
) {
    val verified: Boolean get() = senderLabel != null
}

data class HandoffState(
    val stage: HandoffStage = HandoffStage.IDLE,
    val scanOpen: Boolean = false,
    val pasteOpen: Boolean = false,
    val cameraDenied: Boolean = false,
    val preview: HandoffPreviewState? = null,
    val qr: HandoffQrRequest? = null,
    val pairing: HandoffPairingOffer? = null,
    val senders: List<HandoffPairedSender> = emptyList(),
    val message: String? = null,
    val notice: HandoffNotice? = null,
) {
    val busy: Boolean get() = stage != HandoffStage.IDLE
}

object HandoffTargets {
    const val WORK_ROOT: String = "work"

    fun candidates(repo: String, cwdHint: String?): List<String> {
        val out = LinkedHashSet<String>()
        cwdHint?.takeIf { it.isNotEmpty() && HandoffLaunch.isSafeRelativeTarget(it) }?.let {
            out.add(it)
        }
        if (repo.isNotEmpty() && HandoffLaunch.isSafeRelativeTarget(repo)) {
            out.add(repo)
        }
        out.add("")
        return out.toList()
    }

    fun describe(containerHome: String, relative: String): String = when {
        relative.isEmpty() -> "$containerHome/$WORK_ROOT"
        else -> "$containerHome/$WORK_ROOT/$relative"
    }

    fun shortDescribe(relative: String): String = when {
        relative.isEmpty() -> "~/$WORK_ROOT"
        else -> "~/$WORK_ROOT/$relative"
    }
}

sealed class HandoffScan {
    data class Brief(
        val brief: HandoffBrief,
        val kidHex: String?,
        val verified: Boolean,
    ) : HandoffScan()

    data class Pointer(val pointer: HandoffPointer) : HandoffScan()

    data class Pairing(val label: String, val key: ByteArray) : HandoffScan() {
        override fun equals(other: Any?): Boolean {
            if (this === other) {
                return true
            }
            val typed = other as? Pairing ?: return false
            return label == typed.label && key.contentEquals(typed.key)
        }

        override fun hashCode(): Int = label.hashCode() * 31 + key.contentHashCode()
    }
}

object HandoffReader {
    const val MAX_SCAN_LENGTH: Int = 8192

    fun classify(raw: String, pairKeys: Map<String, ByteArray>): HandoffScan {
        val text = raw.trim()
        if (text.isEmpty()) {
            throw IllegalArgumentException("the scanned payload is empty")
        }
        if (text.length > MAX_SCAN_LENGTH) {
            throw IllegalArgumentException("the scanned payload exceeds $MAX_SCAN_LENGTH characters")
        }
        if (text.startsWith(HandoffCodec.PAIR_PREFIX)) {
            val (label, key) = HandoffCodec.decodePairPayload(text)
            return HandoffScan.Pairing(label, key)
        }
        if (text.startsWith(HandoffPointerCodec.PREFIX)) {
            val pointer = HandoffPointerCodec.parse(text, pairKeys)
            if (pointer.role != HandoffPointerCodec.ROLE_GET) {
                throw HandoffDirectionException(
                    "this pointer asks the phone to upload over wi-fi, which pockd cannot do yet",
                )
            }
            return HandoffScan.Pointer(pointer)
        }
        val envelope = HandoffCodec.decodeBriefText(text, pairKeys)
        val json = HandoffCodec.inflateRaw(envelope.body, HandoffCodec.BRIEF_JSON_MAX)
            .toString(Charsets.UTF_8)
        return HandoffScan.Brief(HandoffSchema.parse(json), envelope.kidHex, envelope.verified)
    }

    fun briefPreview(
        scan: HandoffScan.Brief,
        senderLabel: String?,
        nowSeconds: Long,
    ): HandoffPreviewState {
        val brief = scan.brief
        val targets = HandoffTargets.candidates(brief.repo, brief.cwdHint)
        val isVerified = scan.verified && senderLabel != null
        return HandoffPreviewState(
            kind = HandoffKind.BRIEF,
            brief = brief,
            senderLabel = if (isVerified) senderLabel else null,
            kidHex = scan.kidHex,
            targets = targets,
            selectedTarget = targets.first(),
            agent = brief.agent,
            reviewed = isVerified,
            expiresAtSeconds = nowSeconds,
        )
    }

    fun pointerPreview(
        pointer: HandoffPointer,
        senderLabel: String?,
    ): HandoffPreviewState = HandoffPreviewState(
        kind = HandoffKind.BUNDLE,
        pointer = pointer,
        senderLabel = if (pointer.verified) senderLabel else null,
        kidHex = pointer.kidHex,
        expiresAtSeconds = pointer.expiresAt,
    )

    fun bundlePreview(
        pointer: HandoffPointer,
        tar: ByteArray,
        senderLabel: String?,
    ): HandoffPreviewState {
        val preview = HandoffBundle.preview(tar)
        val targets = HandoffTargets.candidates(preview.manifestRepo, null)
        val isVerified = pointer.verified && senderLabel != null
        return HandoffPreviewState(
            kind = HandoffKind.BUNDLE,
            bundle = preview,
            pointer = pointer,
            senderLabel = if (isVerified) senderLabel else null,
            kidHex = pointer.kidHex,
            targets = targets,
            selectedTarget = targets.first(),
            agent = preview.manifestAgent.takeIf { it in HandoffSchema.AGENTS }
                ?: HandoffSchema.AGENTS.first(),
            reviewed = isVerified && preview.redactions.isEmpty(),
            fetched = true,
            expiresAtSeconds = pointer.expiresAt,
        )
    }

    fun confirmedBriefJson(preview: HandoffPreviewState): String {
        val brief = preview.brief
            ?: throw IllegalStateException("this preview carries no brief")
        if (preview.agent !in HandoffSchema.AGENTS) {
            throw IllegalArgumentException("the chosen agent is not supported")
        }
        val target = preview.selectedTarget
        val hint = if (target.isEmpty()) null else HandoffSchema.validateCwdHint(target)
        return HandoffSchema.reserialize(brief.copy(agent = preview.agent, cwdHint = hint))
    }

    fun launchCommand(kind: HandoffKind, id: String): String = when (kind) {
        HandoffKind.BRIEF -> HandoffLaunch.commandFor(HandoffLaunch.COMMAND_RESUME, id)
        HandoffKind.BUNDLE -> HandoffLaunch.commandFor(HandoffLaunch.COMMAND_APPLY, id)
    }

    fun launchCommand(preview: HandoffPreviewState, id: String): String = when (preview.kind) {
        HandoffKind.BRIEF -> HandoffLaunch.commandFor(HandoffLaunch.COMMAND_RESUME, id)
        HandoffKind.BUNDLE -> HandoffLaunch.applyCommand(id, preview.selectedTarget, preview.agent)
    }

    fun shellFallbackCommand(preview: HandoffPreviewState, id: String): String = when (preview.kind) {
        HandoffKind.BRIEF -> HandoffLaunch.resumeCommand(id, "shell")
        HandoffKind.BUNDLE -> HandoffLaunch.applyCommand(id, preview.selectedTarget, "shell")
    }
}

sealed interface HandoffEnvStatus {
    data object ContainerStopped : HandoffEnvStatus
    data object Checking : HandoffEnvStatus
    data class ProbeFailed(val message: String) : HandoffEnvStatus
    data object MissingHandoffHelper : HandoffEnvStatus
    data class MissingAgentKit(val kit: Kit, val eligibility: KitEligibility) : HandoffEnvStatus
    data class Ready(val agentVersion: String? = null) : HandoffEnvStatus
}

object HandoffReadiness {
    fun evaluate(
        status: DaemonStatus,
        probe: KitProbe?,
        kitsRefreshing: Boolean,
        kitsMessage: String?,
        agent: String,
    ): HandoffEnvStatus {
        if (!status.isRunning) {
            return HandoffEnvStatus.ContainerStopped
        }
        if (probe == null) {
            return if (kitsRefreshing) {
                HandoffEnvStatus.Checking
            } else if (!kitsMessage.isNullOrBlank()) {
                HandoffEnvStatus.ProbeFailed(kitsMessage)
            } else {
                HandoffEnvStatus.Checking
            }
        }
        if (!probe.handoffHelper) {
            return HandoffEnvStatus.MissingHandoffHelper
        }
        val kitId = KitCatalog.kitIdForHandoffAgent(agent) ?: return HandoffEnvStatus.Ready(null)
        val kit = KitCatalog.byId(kitId) ?: return HandoffEnvStatus.Ready(null)
        return when (val kitStatus = KitRules.status(kit, probe)) {
            is KitStatus.Installed -> HandoffEnvStatus.Ready(kitStatus.version)
            is KitStatus.UpdateAvailable -> HandoffEnvStatus.Ready(kitStatus.installed)
            KitStatus.NotInstalled, KitStatus.Unknown -> HandoffEnvStatus.MissingAgentKit(
                kit = kit,
                eligibility = KitRules.eligibility(kit, status, probe),
            )
        }
    }
}
