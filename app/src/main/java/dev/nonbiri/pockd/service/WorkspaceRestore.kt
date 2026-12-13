// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0
package dev.nonbiri.pockd.service

import org.json.JSONArray
import org.json.JSONObject
import dev.nonbiri.pockd.protocol.DaemonStatus
import dev.nonbiri.pockd.protocol.ProtocolFrames
import dev.nonbiri.pockd.protocol.SessionInfo
import dev.nonbiri.pockd.protocol.WorkspaceTab

data class RestoredTabBanner(
    val session: String,
    val cwd: String,
    val agent: String,
    val agentSessionId: String,
)

data class RestoredWorkspaceCache(
    val pid: Long,
    val activeTab: String?,
    val tabs: List<String>,
    val banners: Map<String, RestoredTabBanner>,
    val autoResumeArmed: Boolean,
)

object WorkspaceRestoreRules {
    const val DEFAULT_CONTAINER_HOME: String = "/home/pockd"
    private const val MAX_SHORT_PATH_CHARS: Int = 28

    fun buildResumeCommand(agent: String, sessionId: String): String? {
        if (!ProtocolFrames.isAllowedWorkspaceAgent(agent)) {
            return null
        }
        if (!ProtocolFrames.isValidAgentSessionId(agent, sessionId)) {
            return null
        }
        return when (agent) {
            "claude" -> if (sessionId.isNotEmpty()) {
                "claude --resume $sessionId"
            } else {
                "claude --continue"
            }

            "codex" -> if (sessionId.isNotEmpty()) {
                "codex resume $sessionId"
            } else {
                "codex resume --last"
            }

            "gemini" -> "gemini"
            "agy" -> "agy"
            "opencode" -> if (sessionId.isNotEmpty()) {
                "opencode --session $sessionId"
            } else {
                "opencode --continue"
            }
            else -> null
        }
    }

    fun formatRestoredScrollbackBytes(scrollback: List<String>): ByteArray {
        if (scrollback.isEmpty()) {
            return ByteArray(0)
        }
        val limit = scrollback.size.coerceAtMost(ProtocolFrames.MAX_WORKSPACE_SCROLLBACK_LINES)
        val cleaned = ArrayList<String>(limit)
        for (index in 0 until limit) {
            cleaned.add(ProtocolFrames.sanitizeWorkspaceScrollbackLine(scrollback[index]))
        }
        while (cleaned.isNotEmpty() && cleaned.last().isEmpty()) {
            cleaned.removeAt(cleaned.lastIndex)
        }
        if (cleaned.isEmpty()) {
            return ByteArray(0)
        }
        val out = StringBuilder()
        for (clean in cleaned) {
            val hasSgr = clean.indexOf('\u001b') >= 0
            out.append(clean)
            if (hasSgr && !clean.endsWith("\u001b[0m") && !clean.endsWith("\u001b[m")) {
                out.append("\u001b[0m")
            }
            out.append("\r\n")
        }
        return out.toString().toByteArray(Charsets.UTF_8)
    }

    fun shortenPath(cwd: String, home: String = DEFAULT_CONTAINER_HOME): String {
        val clean = ProtocolFrames.sanitizeWorkspaceLine(cwd)
        if (clean == home) {
            return "~"
        }
        val prefix = if (home.endsWith("/")) home else "$home/"
        val compact = if (clean.startsWith(prefix)) {
            "~/" + clean.removePrefix(prefix)
        } else {
            clean
        }
        if (compact.length <= MAX_SHORT_PATH_CHARS) {
            return compact
        }
        val trimmed = compact.trimEnd('/')
        val lastSlash = trimmed.lastIndexOf('/')
        if (lastSlash <= 0 || lastSlash >= trimmed.lastIndex) {
            return compact
        }
        val tail = trimmed.substring(lastSlash + 1)
        return when {
            compact.startsWith("~/") -> "~/\u2026/$tail"
            compact.startsWith("/") -> "/\u2026/$tail"
            else -> compact
        }
    }

    fun agentLabel(agent: String): String = when (agent) {
        "claude" -> "Claude"
        "codex" -> "Codex"
        "agy" -> "Antigravity"
        "gemini" -> "Gemini"
        "opencode" -> "OpenCode"
        else -> ""
    }

    fun bannersFromRestored(tabs: List<WorkspaceTab>): Map<String, RestoredTabBanner> {
        val out = LinkedHashMap<String, RestoredTabBanner>()
        for (tab in tabs) {
            if (tab.agent.isEmpty()) {
                continue
            }
            if (buildResumeCommand(tab.agent, tab.agentSessionId) == null) {
                continue
            }
            out[tab.session] = RestoredTabBanner(
                session = tab.session,
                cwd = tab.cwd,
                agent = tab.agent,
                agentSessionId = tab.agentSessionId,
            )
        }
        return out
    }

    fun boundTabOrder(tabs: List<String>, activeTab: String): List<String> {
        val valid = LinkedHashSet<String>()
        for (name in tabs) {
            if (ProtocolFrames.isValidSessionName(name)) {
                valid.add(name)
            }
        }
        if (valid.size <= ProtocolFrames.MAX_WORKSPACE_TABS) {
            return valid.toList()
        }
        val trimmed = valid.take(ProtocolFrames.MAX_WORKSPACE_TABS).toMutableList()
        if (activeTab.isNotEmpty() && ProtocolFrames.isValidSessionName(activeTab) && !trimmed.contains(activeTab)) {
            trimmed[trimmed.lastIndex] = activeTab
        }
        return trimmed
    }

    fun encodeRestoredCache(cache: RestoredWorkspaceCache): String {
        val obj = JSONObject()
            .put("pid", cache.pid)
            .put("active_tab", cache.activeTab.orEmpty())
            .put("auto_resume_armed", cache.autoResumeArmed)
        val tabsArr = JSONArray()
        for (tab in cache.tabs.take(ProtocolFrames.MAX_WORKSPACE_TABS)) {
            if (ProtocolFrames.isValidSessionName(tab)) {
                tabsArr.put(tab)
            }
        }
        obj.put("tabs", tabsArr)
        val bannersArr = JSONArray()
        for (banner in cache.banners.values.take(ProtocolFrames.MAX_WORKSPACE_TABS)) {
            if (buildResumeCommand(banner.agent, banner.agentSessionId) == null) {
                continue
            }
            bannersArr.put(
                JSONObject()
                    .put("session", banner.session)
                    .put("cwd", banner.cwd)
                    .put("agent", banner.agent)
                    .put("agent_session_id", banner.agentSessionId),
            )
        }
        obj.put("banners", bannersArr)
        return obj.toString()
    }

    fun decodeRestoredCache(raw: String?): RestoredWorkspaceCache? {
        if (raw.isNullOrBlank()) {
            return null
        }
        return runCatching {
            val obj = JSONObject(raw)
            val pid = obj.optLong("pid", -1L)
            if (pid <= 0L) {
                return null
            }
            val tabsArr = obj.optJSONArray("tabs") ?: return null
            val tabs = mutableListOf<String>()
            val seen = HashSet<String>()
            for (index in 0 until tabsArr.length().coerceAtMost(ProtocolFrames.MAX_WORKSPACE_TABS)) {
                val name = tabsArr.opt(index) as? String ?: continue
                if (ProtocolFrames.isValidSessionName(name) && seen.add(name)) {
                    tabs.add(name)
                }
            }
            if (tabs.isEmpty()) {
                return null
            }
            val rawActive = (obj.opt("active_tab") as? String).orEmpty()
            val activeTab = rawActive.takeIf { it.isNotEmpty() && tabs.contains(it) }
            val banners = LinkedHashMap<String, RestoredTabBanner>()
            val bannersArr = obj.optJSONArray("banners")
            if (bannersArr != null) {
                for (index in 0 until bannersArr.length().coerceAtMost(ProtocolFrames.MAX_WORKSPACE_TABS)) {
                    val item = bannersArr.optJSONObject(index) ?: continue
                    val session = item.opt("session") as? String ?: continue
                    val cwd = item.opt("cwd") as? String ?: continue
                    val agent = item.opt("agent") as? String ?: continue
                    val sessionId = (item.opt("agent_session_id") as? String).orEmpty()
                    if (!ProtocolFrames.isValidSessionName(session) ||
                        !ProtocolFrames.isSafeWorkspaceCwd(cwd) ||
                        !tabs.contains(session) ||
                        buildResumeCommand(agent, sessionId) == null
                    ) {
                        continue
                    }
                    banners[session] = RestoredTabBanner(
                        session = session,
                        cwd = cwd,
                        agent = agent,
                        agentSessionId = sessionId,
                    )
                }
            }
            RestoredWorkspaceCache(
                pid = pid,
                activeTab = activeTab,
                tabs = tabs,
                banners = banners,
                autoResumeArmed = obj.optBoolean("auto_resume_armed", false),
            )
        }.getOrNull()
    }

    fun shouldAutoRestoreOnConnect(
        restoreEnabled: Boolean,
        status: DaemonStatus,
        liveSessions: List<SessionInfo>,
        alreadyRestoredPid: Long,
    ): Boolean {
        if (!restoreEnabled || !status.isRunning || status.workspaceTabs <= 0) {
            return false
        }
        if (liveSessions.isNotEmpty()) {
            return false
        }
        if (status.pid > 0L && status.pid == alreadyRestoredPid) {
            return false
        }
        return true
    }
}
