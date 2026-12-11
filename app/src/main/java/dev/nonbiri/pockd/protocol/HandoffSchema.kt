// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0
package dev.nonbiri.pockd.protocol

import org.json.JSONArray
import org.json.JSONException
import org.json.JSONObject

class HandoffSchemaException(message: String) : Exception(message)

data class HandoffBrief(
    val repo: String,
    val branch: String,
    val agent: String,
    val prompt: String,
    val commit: String,
    val created: Long,
    val url: String?,
    val cwdHint: String?,
    val title: String?,
    val done: List<String>,
    val next: List<String>,
)

object HandoffSchema {
    const val SCHEMA_VERSION: Int = 1
    const val TYPE_BRIEF: String = "brief"
    const val MAX_REPO: Int = 64
    const val MAX_URL: Int = 256
    const val MAX_BRANCH: Int = 128
    const val MAX_CWD_HINT: Int = 128
    const val MAX_TITLE: Int = 120
    const val MAX_PROMPT: Int = 8192
    const val MAX_LIST_ITEMS: Int = 16
    const val MAX_LIST_ITEM: Int = 200
    const val MAX_CWD_COMPONENTS: Int = 8

    val AGENTS: List<String> = listOf("claude", "codex", "gemini", "agy", "shell")
    val UI_AGENTS: List<String> = listOf("claude", "codex", "agy", "shell")

    private val ALLOWED_KEYS = setOf(
        "v", "t", "repo", "url", "branch", "commit", "agent", "cwd_hint", "title", "prompt",
        "done", "next", "created",
    )
    private val REQUIRED_KEYS = listOf("v", "t", "repo", "branch", "agent", "prompt", "created")
    private val REPO_PATTERN = Regex("^[A-Za-z0-9._-]{1,64}$")
    private val COMMIT_PATTERN = Regex("^(?:[0-9a-f]{40}|[0-9a-f]{64})$")

    fun isForbiddenScalar(code: Int, allowNewline: Boolean): Boolean {
        if (allowNewline && code == 0x0A) {
            return false
        }
        if (code < 0x20 || code == 0x7F) {
            return true
        }
        if (code in 0x80..0x9F) {
            return true
        }
        return code in 0x202A..0x202E || code in 0x2066..0x2069
    }

    fun isPlainLabel(text: String): Boolean =
        text.isNotEmpty() && text.none { isForbiddenScalar(it.code, false) || it.isSurrogate() }

    fun sanitizeForDisplay(text: String): String {
        val builder = StringBuilder(text.length)
        for (symbol in text) {
            val code = symbol.code
            if (code == 0x0A) {
                builder.append('\n')
                continue
            }
            if (symbol.isSurrogate() || isForbiddenScalar(code, false)) {
                continue
            }
            if (code == 0x1B || code == 0x9B || code == 0x9D || code == 0xFEFF) {
                continue
            }
            if (code in 0x200B..0x200F || code == 0x2028 || code == 0x2029) {
                continue
            }
            builder.append(symbol)
        }
        return builder.toString()
    }

    fun parse(json: String): HandoffBrief {
        val document = try {
            JSONObject(json)
        } catch (error: JSONException) {
            throw HandoffSchemaException("handoff brief is not a json object")
        }
        return parse(document)
    }

    fun parse(document: JSONObject): HandoffBrief {
        for (key in document.keys()) {
            if (key !in ALLOWED_KEYS) {
                throw HandoffSchemaException("handoff brief carries unknown field $key")
            }
        }
        for (key in REQUIRED_KEYS) {
            if (!document.has(key)) {
                throw HandoffSchemaException("handoff brief is missing field $key")
            }
        }
        if (document.optInt("v", -1) != SCHEMA_VERSION) {
            throw HandoffSchemaException("handoff brief schema version must be $SCHEMA_VERSION")
        }
        if (document.optString("t", "") != TYPE_BRIEF) {
            throw HandoffSchemaException("handoff brief type must be $TYPE_BRIEF")
        }
        val repo = requireText(document, "repo", MAX_REPO, false)
        if (!REPO_PATTERN.matches(repo)) {
            throw HandoffSchemaException(
                "field repo allows only letters, digits, dot, underscore and hyphen",
            )
        }
        val branch = requireText(document, "branch", MAX_BRANCH, false)
        if (branch.isEmpty() || branch.startsWith("-") || branch.contains(' ')) {
            throw HandoffSchemaException(
                "field branch must be a single non-empty token without a leading dash",
            )
        }
        val agent = document.optString("agent", "")
        if (agent !in AGENTS) {
            throw HandoffSchemaException("field agent must be one of ${AGENTS.joinToString(", ")}")
        }
        val prompt = requireText(document, "prompt", MAX_PROMPT, true)
        val created = when (val createdValue = document.opt("created")) {
            is Int -> createdValue.toLong()
            is Long -> createdValue
            else -> throw HandoffSchemaException("field created must be a unix second count")
        }
        if (created < 0L || created > (1L shl 41)) {
            throw HandoffSchemaException("field created must be a unix second count")
        }
        val commit = if (document.has("commit")) {
            requireText(document, "commit", 64, false)
        } else {
            ""
        }
        if (commit.isNotEmpty() && !COMMIT_PATTERN.matches(commit)) {
            throw HandoffSchemaException("field commit must be empty or 40/64 lower-case hex")
        }
        val url = if (document.has("url")) requireText(document, "url", MAX_URL, false) else null
        if (url != null && url.isNotEmpty() &&
            !(url.startsWith("https://") || url.startsWith("git@"))
        ) {
            throw HandoffSchemaException("field url must be an https or git@ remote")
        }
        val cwdHint = if (document.has("cwd_hint")) {
            validateCwdHint(requireText(document, "cwd_hint", MAX_CWD_HINT, false))
        } else {
            null
        }
        val title = if (document.has("title")) {
            requireText(document, "title", MAX_TITLE, false)
        } else {
            null
        }
        return HandoffBrief(
            repo = repo,
            branch = branch,
            agent = agent,
            prompt = prompt,
            commit = commit,
            created = created,
            url = url,
            cwdHint = cwdHint,
            title = title,
            done = requireList(document, "done"),
            next = requireList(document, "next"),
        )
    }

    fun reserialize(brief: HandoffBrief): String {
        val document = JSONObject()
        document.put("v", SCHEMA_VERSION)
        document.put("t", TYPE_BRIEF)
        document.put("repo", brief.repo)
        document.put("branch", brief.branch)
        document.put("agent", brief.agent)
        document.put("prompt", brief.prompt)
        document.put("commit", brief.commit)
        document.put("created", brief.created)
        brief.url?.takeIf { it.isNotEmpty() }?.let { document.put("url", it) }
        brief.cwdHint?.takeIf { it.isNotEmpty() }?.let { document.put("cwd_hint", it) }
        brief.title?.takeIf { it.isNotEmpty() }?.let { document.put("title", it) }
        if (brief.done.isNotEmpty()) {
            document.put("done", JSONArray(brief.done))
        }
        if (brief.next.isNotEmpty()) {
            document.put("next", JSONArray(brief.next))
        }
        return document.toString()
    }

    fun validateCwdHint(hint: String): String {
        if (hint.startsWith("/") || hint.startsWith("~")) {
            throw HandoffSchemaException("field cwd_hint must be relative")
        }
        if (hint.contains('\\')) {
            throw HandoffSchemaException("field cwd_hint must not contain a backslash")
        }
        val parts = hint.split("/")
        if (parts.any { it.isEmpty() || it == "." || it == ".." }) {
            throw HandoffSchemaException(
                "field cwd_hint must not contain an empty or dot component",
            )
        }
        if (parts.size > MAX_CWD_COMPONENTS) {
            throw HandoffSchemaException(
                "field cwd_hint has more than $MAX_CWD_COMPONENTS components",
            )
        }
        return hint
    }

    private fun requireText(
        document: JSONObject,
        field: String,
        limit: Int,
        allowNewline: Boolean,
    ): String {
        val raw = document.opt(field)
        if (raw !is String) {
            throw HandoffSchemaException("field $field must be a string")
        }
        return validateText(raw, field, limit, allowNewline)
    }

    fun validateText(raw: String, field: String, limit: Int, allowNewline: Boolean): String {
        if (raw.toByteArray(Charsets.UTF_8).size > limit) {
            throw HandoffSchemaException("field $field exceeds $limit bytes")
        }
        var index = 0
        while (index < raw.length) {
            val symbol = raw[index]
            if (symbol.isHighSurrogate()) {
                if (index + 1 >= raw.length || !raw[index + 1].isLowSurrogate()) {
                    throw HandoffSchemaException(
                        "field $field contains a control, bidi or surrogate codepoint",
                    )
                }
                index += 2
                continue
            }
            if (symbol.isLowSurrogate() || isForbiddenScalar(symbol.code, allowNewline)) {
                throw HandoffSchemaException(
                    "field $field contains a control, bidi or surrogate codepoint",
                )
            }
            index += 1
        }
        return raw
    }

    private fun requireList(document: JSONObject, field: String): List<String> {
        if (!document.has(field)) {
            return emptyList()
        }
        val array = document.opt(field)
        if (array !is JSONArray) {
            throw HandoffSchemaException("field $field must be an array")
        }
        if (array.length() > MAX_LIST_ITEMS) {
            throw HandoffSchemaException("field $field exceeds $MAX_LIST_ITEMS items")
        }
        val out = ArrayList<String>(array.length())
        for (index in 0 until array.length()) {
            val item = array.opt(index)
            if (item !is String) {
                throw HandoffSchemaException("field $field must be an array")
            }
            out.add(validateText(item, field, MAX_LIST_ITEM, false))
        }
        return out
    }

    fun markdown(brief: HandoffBrief): String {
        val lines = mutableListOf("# pockd handoff", "")
        brief.title?.takeIf { it.isNotEmpty() }?.let {
            lines.add("## $it")
            lines.add("")
        }
        lines.add("- repo: ${brief.repo}")
        lines.add("- branch: ${brief.branch}")
        if (brief.commit.isNotEmpty()) {
            lines.add("- commit: ${brief.commit}")
        }
        brief.url?.takeIf { it.isNotEmpty() }?.let { lines.add("- remote: $it") }
        lines.add("- agent: ${brief.agent}")
        brief.cwdHint?.takeIf { it.isNotEmpty() }?.let { lines.add("- directory hint: $it") }
        if (brief.done.isNotEmpty()) {
            lines.add("")
            lines.add("## Done")
            brief.done.forEach { lines.add("- $it") }
        }
        if (brief.next.isNotEmpty()) {
            lines.add("")
            lines.add("## Next")
            brief.next.forEach { lines.add("- $it") }
        }
        lines.add("")
        lines.add("## Prompt")
        lines.add("")
        lines.add(brief.prompt)
        lines.add("")
        return lines.joinToString("\n")
    }
}
