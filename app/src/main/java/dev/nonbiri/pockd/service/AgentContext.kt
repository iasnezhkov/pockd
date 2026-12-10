// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0
package dev.nonbiri.pockd.service

import java.security.MessageDigest
import dev.nonbiri.pockd.protocol.ProtocolFrames

object AgentContext {
    const val SYSTEM_CONTEXT_VERSION: Int = 3

    val DEFAULT_SYSTEM_PROMPT: String = """
# Linux Container Environment (pockd v$SYSTEM_CONTEXT_VERSION)

You are running locally inside an ARM64 Linux container (Debian or Alpine) managed by pockd on an Android phone.

Local bridge commands on PATH:
- `open-url <url>` / `xdg-open <url>` (`BROWSER` is set): opens an http/https URL directly in the Android browser. Localhost (`127.0.0.1`) is shared with Android, so local web previews and browser OAuth callbacks work directly with no port forwarding.
- `ask-android "<title>" "<body>" [--choice "A" --choice "B"] [--no-text] [--timeout 300]`: posts an interactive Android notification with up to 3 one-tap choice buttons and inline text reply from the notification shade, blocks until answered, and prints the user's reply to stdout (exit 5 on timeout).
- `notify-android "<title>" "<body>" [--url <url>] [--tag <tag>]`: posts an Android notification (tapping opens `--url` in the browser if given).
- `keep-awake on|off|status`: holds or releases the Android CPU wake lock during longer runs.

Shared folder: `~/shared` maps directly to `/sdcard/Linux` on Android (mounted `noexec`).

Practical conventions:
- Use `ask-android` with short `--choice` labels when you need a quick decision while the user is away from the terminal.
- When building local web previews, target a mobile screen (clean responsive dark layout), serve on `127.0.0.1`, and hand off via `notify-android` / `open-url`.
""".trimIndent()

    private const val MARKER_BEGIN = "<!-- pockd-context:start -->"
    private const val MARKER_END = "<!-- pockd-context:end -->"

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
            if (next == cleaned) {
                break
            }
            cleaned = next
        }
        return cleaned.trim()
    }

    fun compose(includeSystem: Boolean, userPrompt: String): String {
        val parts = mutableListOf<String>()
        if (includeSystem) {
            parts.add(DEFAULT_SYSTEM_PROMPT)
        }
        val cleanUser = sanitizeUserPrompt(userPrompt)
        if (cleanUser.isNotEmpty()) {
            parts.add("# User Master Prompt\n\n$cleanUser")
        }
        val joined = parts.joinToString("\n\n")
        return truncateToUtf8Limit(joined, ProtocolFrames.MAX_CONTEXT_BYTES)
    }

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
