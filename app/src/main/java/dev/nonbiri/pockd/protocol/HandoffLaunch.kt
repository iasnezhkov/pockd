// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0
package dev.nonbiri.pockd.protocol

class HandoffLaunchException(message: String) : Exception(message)

enum class HandoffKind(val wire: String, val suffix: String, val maxBytes: Int) {
    BRIEF("brief", ".json", 65536),
    BUNDLE("bundle", ".pkdz", 8388608),
}

object HandoffLaunch {
    const val ID_LENGTH: Int = 16
    const val TAB_PREFIX: String = "ho"
    const val TAB_SUFFIX_LENGTH: Int = 4
    const val COMMAND_RESUME: String = "resume"
    const val COMMAND_APPLY: String = "apply"

    private val ID_PATTERN = Regex("^[0-9a-f]{16}$")
    private val TAB_PATTERN = Regex("^ho[0-9a-f]{4}$")
    private val SAFE_TARGET_SEGMENT = Regex("^[A-Za-z0-9_][A-Za-z0-9._-]{0,63}$")

    fun isValidId(id: String): Boolean = ID_PATTERN.matches(id)

    fun newId(): String = HandoffCrypto.toHex(HandoffCrypto.randomBytes(ID_LENGTH / 2))

    fun isHandoffTab(name: String): Boolean = TAB_PATTERN.matches(name)

    fun allocateTabName(existing: Set<String>): String {
        for (attempt in 0 until 64) {
            val candidate = TAB_PREFIX +
                HandoffCrypto.toHex(HandoffCrypto.randomBytes(TAB_SUFFIX_LENGTH / 2))
            if (candidate !in existing) {
                return candidate
            }
        }
        throw HandoffLaunchException("cannot allocate a fresh handoff tab name")
    }

    fun commandFor(command: String, id: String): String {
        if (command != COMMAND_RESUME && command != COMMAND_APPLY) {
            throw HandoffLaunchException("a handoff tab only runs resume or apply")
        }
        if (!isValidId(id)) {
            throw HandoffLaunchException("handoff id must be exactly 16 lower-case hex characters")
        }
        return "pockd-handoff $command $id\n"
    }

    fun resumeCommand(id: String, agent: String): String {
        if (!isValidId(id)) {
            throw HandoffLaunchException("handoff id must be exactly 16 lower-case hex characters")
        }
        if (agent !in HandoffSchema.AGENTS) {
            throw HandoffLaunchException("unknown handoff agent $agent")
        }
        return "pockd-handoff $COMMAND_RESUME $id --agent $agent\n"
    }

    fun isSafeRelativeTarget(relativeTarget: String): Boolean {
        if (relativeTarget.isEmpty()) {
            return true
        }
        if (relativeTarget.length > HandoffSchema.MAX_CWD_HINT) {
            return false
        }
        val validated = runCatching { HandoffSchema.validateCwdHint(relativeTarget) }.getOrNull()
            ?: return false
        return validated.split("/").all { SAFE_TARGET_SEGMENT.matches(it) }
    }

    fun applyCommand(id: String, relativeTarget: String, agent: String): String {
        if (!isValidId(id)) {
            throw HandoffLaunchException("handoff id must be exactly 16 lower-case hex characters")
        }
        if (agent !in HandoffSchema.AGENTS) {
            throw HandoffLaunchException("unknown handoff agent $agent")
        }
        if (!isSafeRelativeTarget(relativeTarget)) {
            throw HandoffLaunchException("handoff target path contains unsafe characters")
        }
        val repoArg = if (relativeTarget.isEmpty()) "~/work" else "~/work/$relativeTarget"
        return "pockd-handoff $COMMAND_APPLY $id --repo-dir $repoArg --agent $agent\n"
    }

    fun writeLine(id: String, kind: HandoffKind, bytes: Int): String {
        if (!isValidId(id)) {
            throw HandoffLaunchException("handoff id must be exactly 16 lower-case hex characters")
        }
        if (bytes < 1 || bytes > kind.maxBytes) {
            throw HandoffLaunchException(
                "a ${kind.wire} body must be between 1 and ${kind.maxBytes} bytes",
            )
        }
        return "HANDOFF_WRITE $id ${kind.wire} $bytes\n"
    }
}
