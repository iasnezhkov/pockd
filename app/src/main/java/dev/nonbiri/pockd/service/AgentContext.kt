// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0
package dev.nonbiri.pockd.service

import java.security.MessageDigest
import dev.nonbiri.pockd.protocol.ProtocolFrames

enum class AgentCapability {
    HANDOFF,
    PHONE_CONTROL,
}

object AgentContext {
    const val SYSTEM_CONTEXT_VERSION: Int = 5

    val DEFAULT_SYSTEM_PROMPT: String = """
# Linux Container Environment (pockd v$SYSTEM_CONTEXT_VERSION)

You are running locally inside an ARM64 Linux container (Debian or Alpine) managed by pockd on an Android phone.

Local bridge commands on PATH:
- `open-url <url>` / `xdg-open <url>` (`BROWSER` is set): opens an http/https URL directly in the Android browser. Localhost (`127.0.0.1`) is shared with Android, so local web previews and browser OAuth callbacks work directly with no port forwarding.
- `ask-android "<title>" "<body>" [--choice "A" --choice "B"] [--no-text] [--timeout 300]`: posts an interactive Android notification with up to 3 one-tap choice buttons and inline text reply, blocks until answered, prints the reply to stdout (exit 5 on timeout).
- `notify-android "<title>" "<body>" [--url <url>] [--tag <tag>]`: posts an Android notification (tapping opens `--url`).
- `keep-awake on|off|status`: holds or releases the Android CPU wake lock during longer runs.
- `pockd-kit probe --json` / `pockd-kit install <id>`: the curated agent and dev-stack installer, also driven from the app's Tools & kits screen.

Shared folder: `~/shared` maps directly to `/sdcard/Linux` on Android (mounted `noexec`).

Phone container facts:
- There is no `systemd` and no `service`: never run `systemctl`. Keep long jobs in tmux instead - `tmux new-session -d -s build 'make 2>&1 | tee build.log'`, then `tmux capture-pane -p -t build | tail -20`.
- Disk is a fixed-size ext4 image, not elastic, and inodes are finite. Run `df -h /` and `df -i /` before large installs or clones; prefer `git clone --depth 1`, and clean `node_modules` and package caches when you are done.
- RAM is shared with Android and this process can be OOM-killed. Keep parallelism small (`make -j2`, `cargo build -j2`); never `-j16`.
- Builds drain the battery and the CPU throttles when hot. For anything over a minute, `keep-awake on` first and `keep-awake off` after.
- The terminal is a phone screen, roughly 40-60 columns. Keep output compact: `rg -n` over `grep -r`, `ls -1`, `git --no-pager log --oneline -5`, `| tail -20` on noisy commands, no ASCII tables or banners. Summarise instead of dumping files.
- Install tools into `${'$'}HOME`: `~/.local/bin` is already first on PATH and `npm` is configured with prefix `~/.local`. Use `sudo apt-get`/`apk` only when the user asks; it fails by design in Lockdown mode.

Practical conventions:
- Use `ask-android` with short `--choice` labels when you need a quick decision while the user is away from the terminal.
- When building local web previews, target a mobile screen (clean responsive dark layout), serve on `127.0.0.1`, and hand off via `notify-android` / `open-url`.
""".trimIndent()

    val HANDOFF_FRAGMENT: String = """
# Session Handoff

- `pockd-handoff brief --prompt "..." --show`: creates a signed offline QR brief and displays it in the pockd app (with Copy/Share for moving work back to a laptop via `pockd-handoff import --clipboard`).
- `pockd-handoff send --diff --session latest --show`: serves a one-shot encrypted Wi-Fi bundle and displays its QR/copyable pointer in pockd.
- `pockd-handoff push <pointer> --diff`: uploads an encrypted bundle to a laptop running `pockd-handoff recv`.
""".trimIndent()

    fun phoneControlFragment(enabledCategories: Set<String>): String {
        val cats = enabledCategories.sorted().joinToString(", ")
        return buildString {
            appendLine("# Android Phone Control")
            appendLine()
            appendLine("- `pockd-phone`: policy-enforced CLI for host Android control (enabled categories: $cats).")
            appendLine("- Run `pockd-phone status` or `pockd-phone ops` first, and consult `~/.agents/skills/pockd-phone/SKILL.md` for workflows.")
            append("- Protected Tier-4 apps (banks, wallets, password managers, 2FA, Settings, pockd) are strictly forbidden.")
        }
    }

    private const val MARKER_BEGIN = "<!-- pockd-context:start -->"
    private const val MARKER_END = "<!-- pockd-context:end -->"
    private const val MARKER_OPT_OUT = "<!-- pockd-context:off -->"

    private fun sanitizeUserPrompt(raw: String): String {
        val normalized = raw
            .replace("\r\n", "\n")
            .replace('\r', '\n')
        val out = StringBuilder(normalized.length)
        for (ch in normalized) {
            val code = ch.code
            if (ch == '\n' || ch == '\t') {
                out.append(ch)
                continue
            }
            if (code < 0x20 || code == 0x7F || code in 0x80..0x9F ||
                code in 0x202A..0x202E || code in 0x2066..0x2069
            ) {
                continue
            }
            out.append(ch)
        }
        var cleaned = out.toString()
        while (true) {
            val next = cleaned
                .replace(MARKER_BEGIN, "")
                .replace(MARKER_END, "")
                .replace(MARKER_OPT_OUT, "")
            if (next == cleaned) {
                break
            }
            cleaned = next
        }
        return cleaned.trim()
    }

    fun compose(
        includeSystem: Boolean,
        userPrompt: String,
        capabilities: Set<AgentCapability> = emptySet(),
        phoneControlCategories: Set<String> = emptySet(),
    ): String {
        val parts = mutableListOf<String>()
        if (includeSystem) {
            parts.add(DEFAULT_SYSTEM_PROMPT)
            if (capabilities.contains(AgentCapability.HANDOFF)) {
                parts.add(HANDOFF_FRAGMENT)
            }
            if (capabilities.contains(AgentCapability.PHONE_CONTROL) && phoneControlCategories.isNotEmpty()) {
                parts.add(phoneControlFragment(phoneControlCategories))
            }
        }
        val cleanUser = sanitizeUserPrompt(userPrompt)
        if (cleanUser.isNotEmpty()) {
            parts.add("# User Master Prompt\n\n$cleanUser")
        }
        val joined = parts.joinToString("\n\n")
        return truncateToUtf8Limit(joined, ProtocolFrames.MAX_CONTEXT_BYTES)
    }

    fun syncFingerprint(composed: String, daemonVersion: String): String =
        fingerprint("$composed\u0000v$SYSTEM_CONTEXT_VERSION\u0000d$daemonVersion")

    fun fingerprint(content: String): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(content.toByteArray(Charsets.UTF_8))
        return digest.joinToString("") { byte -> "%02x".format(byte) }
    }

    private fun truncateToUtf8Limit(text: String, maxBytes: Int): String {
        if (text.toByteArray(Charsets.UTF_8).size <= maxBytes) {
            return text
        }
        val out = StringBuilder()
        var bytes = 0
        var offset = 0
        while (offset < text.length) {
            val codePoint = text.codePointAt(offset)
            val charCount = Character.charCount(codePoint)
            val width = when {
                codePoint <= 0x7F -> 1
                codePoint <= 0x7FF -> 2
                codePoint <= 0xFFFF -> 3
                else -> 4
            }
            if (bytes + width > maxBytes) {
                break
            }
            out.appendCodePoint(codePoint)
            bytes += width
            offset += charCount
        }
        return out.toString()
    }
}
