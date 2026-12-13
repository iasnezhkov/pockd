// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0
package dev.nonbiri.pockd

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import dev.nonbiri.pockd.protocol.DaemonStatus
import dev.nonbiri.pockd.protocol.ProtocolException
import dev.nonbiri.pockd.protocol.ProtocolFrames
import dev.nonbiri.pockd.protocol.SessionInfo
import dev.nonbiri.pockd.protocol.WorkspaceTab
import dev.nonbiri.pockd.service.RestoredTabBanner
import dev.nonbiri.pockd.service.RestoredWorkspaceCache
import dev.nonbiri.pockd.service.WorkspaceRestoreRules
import dev.nonbiri.pockd.terminal.AnsiParser
import dev.nonbiri.pockd.terminal.CellAttr
import dev.nonbiri.pockd.terminal.TerminalBuffer
import dev.nonbiri.pockd.terminal.TerminalColor

class WorkspaceRestoreTest {
    @Test
    fun buildResumeCommandEnforcesAgentAllowListAndSafeSessionIds() {
        val uuid = "550e8400-e29b-41d4-a716-446655440000"
        assertEquals("claude --resume $uuid", WorkspaceRestoreRules.buildResumeCommand("claude", uuid))
        assertEquals("claude --continue", WorkspaceRestoreRules.buildResumeCommand("claude", ""))
        assertNull(WorkspaceRestoreRules.buildResumeCommand("claude", "not-a-uuid"))
        assertNull(WorkspaceRestoreRules.buildResumeCommand("claude", "--dangerously-skip-permissions"))
        assertNull(WorkspaceRestoreRules.buildResumeCommand("claude", "$uuid; rm -rf /"))

        assertEquals("codex resume thread-42", WorkspaceRestoreRules.buildResumeCommand("codex", "thread-42"))
        assertEquals("codex resume --last", WorkspaceRestoreRules.buildResumeCommand("codex", ""))
        assertNull(WorkspaceRestoreRules.buildResumeCommand("codex", "-bad"))
        assertNull(WorkspaceRestoreRules.buildResumeCommand("codex", "id; id"))

        assertEquals("agy", WorkspaceRestoreRules.buildResumeCommand("agy", ""))
        assertEquals("gemini", WorkspaceRestoreRules.buildResumeCommand("gemini", ""))
        assertEquals("opencode --session ses_42", WorkspaceRestoreRules.buildResumeCommand("opencode", "ses_42"))
        assertEquals("opencode --continue", WorkspaceRestoreRules.buildResumeCommand("opencode", ""))
        assertNull(WorkspaceRestoreRules.buildResumeCommand("opencode", "-bad"))

        for (disallowed in listOf("", "bash", "sh", "rm", "git", "python3", "claude;id")) {
            assertNull("disallowed agent $disallowed must return null", WorkspaceRestoreRules.buildResumeCommand(disallowed, ""))
        }
    }

    @Test
    fun protocolFramesBuildsAndStrictlyParsesWorkspacePayloads() {
        assertEquals("WORKSPACE_SNAPSHOT\n", ProtocolFrames.workspaceSnapshotGetLine())
        assertEquals("WORKSPACE_SNAPSHOT clear\n", ProtocolFrames.workspaceSnapshotClearLine())
        assertEquals("WORKSPACE_RESTORE\n", ProtocolFrames.workspaceRestoreLine(scrollback = true))
        assertEquals(
            "WORKSPACE_RESTORE {\"scrollback\":false}\n",
            ProtocolFrames.workspaceRestoreLine(scrollback = false),
        )
        assertEquals("WORKSPACE_SNAPSHOT save\n", ProtocolFrames.workspaceSnapshotSaveLine())
        val saveLine = ProtocolFrames.workspaceSnapshotSaveLine("work", listOf("main", "work"))
        assertTrue(saveLine.startsWith("WORKSPACE_SNAPSHOT save {"))
        assertTrue(saveLine.contains("\"active_tab\":\"work\""))
        assertTrue(saveLine.contains("\"tab_order\":[\"main\",\"work\"]"))

        val badTab = runCatching { ProtocolFrames.workspaceSnapshotSaveLine("-bad", emptyList()) }
        assertTrue(badTab.exceptionOrNull() is ProtocolException)

        val uuid = "550e8400-e29b-41d4-a716-446655440000"
        val reply = "OK {\"schema\":1,\"saved_at\":1796950000,\"active_tab\":\"work\",\"tabs\":[" +
            "{\"session\":\"main\",\"cwd\":\"/home/pockd\",\"agent\":\"\",\"agent_session_id\":\"\",\"scrollback\":[\"ok\"]}," +
            "{\"session\":\"work\",\"cwd\":\"/home/pockd/work/pockd\",\"agent\":\"claude\",\"agent_session_id\":\"$uuid\",\"scrollback\":[\"\\u001b[31m\\u001b[2J\\u001b]52;c;YWJj\\u0007hi\\u001b[0m\"]}" +
            "]}"
        val snap = ProtocolFrames.parseWorkspaceSnapshot(reply)
        assertEquals(1, snap.schema)
        assertEquals("work", snap.activeTab)
        assertEquals(2, snap.tabs.size)
        assertEquals("claude", snap.tabs[1].agent)
        assertEquals(uuid, snap.tabs[1].agentSessionId)
        assertEquals(listOf("\u001b[31mhi\u001b[0m"), snap.tabs[1].scrollback)

        val restoreReply = "OK {\"active_tab\":\"work\",\"restored\":[" +
            "{\"session\":\"work\",\"cwd\":\"/home/pockd/work\",\"agent\":\"codex\",\"agent_session_id\":\"sess_1\",\"scrollback\":[\"line1\"]}" +
            "]}"
        val restored = ProtocolFrames.parseWorkspaceRestore(restoreReply)
        assertEquals("work", restored.activeTab)
        assertEquals(1, restored.restored.size)
        assertEquals("codex", restored.restored[0].agent)
        assertEquals("sess_1", restored.restored[0].agentSessionId)

        val status = ProtocolFrames.parseStatus(
            "OK {\"state\":\"running\",\"distro\":\"debian\",\"rootfs\":\"/x\",\"keep_awake\":false,\"sessions\":[],\"pid\":42,\"uptime_sec\":1,\"workspace_tabs\":3}",
        )
        assertEquals(3, status.workspaceTabs)

        val disallowedAgent = runCatching {
            ProtocolFrames.parseWorkspaceSnapshot(
                "OK {\"schema\":1,\"saved_at\":1,\"active_tab\":\"main\",\"tabs\":[{\"session\":\"main\",\"cwd\":\"/home/pockd\",\"agent\":\"rm\",\"agent_session_id\":\"\",\"scrollback\":[]}]}",
            )
        }
        assertTrue(disallowedAgent.isFailure)

        val traversalCwd = runCatching {
            ProtocolFrames.parseWorkspaceRestore(
                "OK {\"active_tab\":\"main\",\"restored\":[{\"session\":\"main\",\"cwd\":\"/home/../etc\",\"agent\":\"\",\"agent_session_id\":\"\",\"scrollback\":[]}]}",
            )
        }
        assertTrue(traversalCwd.isFailure)

        val badClaudeId = runCatching {
            ProtocolFrames.parseWorkspaceRestore(
                "OK {\"active_tab\":\"main\",\"restored\":[{\"session\":\"main\",\"cwd\":\"/home/pockd\",\"agent\":\"claude\",\"agent_session_id\":\"bad\",\"scrollback\":[]}]}",
            )
        }
        assertTrue(badClaudeId.isFailure)

        val nullSessionId = runCatching {
            ProtocolFrames.parseWorkspaceRestore(
                "OK {\"active_tab\":\"main\",\"restored\":[{\"session\":\"main\",\"cwd\":\"/home/pockd\",\"agent\":\"codex\",\"agent_session_id\":null,\"scrollback\":[]}]}",
            )
        }
        assertTrue(nullSessionId.isFailure)

        val missingSchema = runCatching {
            ProtocolFrames.parseWorkspaceSnapshot(
                "OK {\"saved_at\":1,\"active_tab\":\"main\",\"tabs\":[]}",
            )
        }
        assertTrue(missingSchema.isFailure)

        val unknownKey = runCatching {
            ProtocolFrames.parseWorkspaceSnapshot(
                "OK {\"schema\":1,\"saved_at\":1,\"active_tab\":\"main\",\"extra\":true,\"tabs\":[]}",
            )
        }
        assertTrue(unknownKey.isFailure)

        val unknownTabKey = runCatching {
            ProtocolFrames.parseWorkspaceRestore(
                "OK {\"active_tab\":\"main\",\"restored\":[{\"session\":\"main\",\"cwd\":\"/home/pockd\",\"cmd\":\"id\"}]}",
            )
        }
        assertTrue(unknownTabKey.isFailure)

        val nonObjectTab = runCatching {
            ProtocolFrames.parseWorkspaceRestore(
                "OK {\"active_tab\":\"main\",\"restored\":[\"main\"]}",
            )
        }
        assertTrue(nonObjectTab.isFailure)

        val duplicateSessions = runCatching {
            ProtocolFrames.parseWorkspaceSnapshot(
                "OK {\"schema\":1,\"saved_at\":1,\"active_tab\":\"main\",\"tabs\":[" +
                    "{\"session\":\"main\",\"cwd\":\"/home/pockd\"}," +
                    "{\"session\":\"main\",\"cwd\":\"/home/pockd/work\"}" +
                    "]}",
            )
        }
        assertTrue(duplicateSessions.isFailure)

        val tooManyTabsJson = (0..ProtocolFrames.MAX_WORKSPACE_TABS).joinToString(",") { idx ->
            "{\"session\":\"tab$idx\",\"cwd\":\"/home/pockd\"}"
        }
        val tooManyTabs = runCatching {
            ProtocolFrames.parseWorkspaceSnapshot(
                "OK {\"schema\":1,\"saved_at\":1,\"active_tab\":\"tab0\",\"tabs\":[$tooManyTabsJson]}",
            )
        }
        assertTrue(tooManyTabs.isFailure)

        val invalidActiveTab = runCatching {
            ProtocolFrames.parseWorkspaceRestore(
                "OK {\"active_tab\":\"-bad\",\"restored\":[]}",
            )
        }
        assertTrue(invalidActiveTab.isFailure)

        assertEquals(
            "abcdef",
            ProtocolFrames.sanitizeWorkspaceLine("a\u061Cb\u200Ec\u2028d\uFEFFe\u200Bf"),
        )
        assertFalse(ProtocolFrames.isSafeWorkspaceCwd("/home/pockd/\u200Edir"))
    }

    @Test
    fun restoredScrollbackPreservesSafeSgrStripsDangerousEscapesWithoutDimOrDivider() {
        val bytes = WorkspaceRestoreRules.formatRestoredScrollbackBytes(
            listOf(
                "\u001b[31merror:\u001b[0m \u001b[2J\u001b]52;c;YWJj\u0007\u001bP1\$r0m\u001b\\hello\u202E",
                "\u001b[32msecond line",
                "\u001b[0m   ",
            ),
        )
        val buffer = TerminalBuffer(60, 10)
        val parser = AnsiParser(buffer)
        parser.feed(bytes)

        assertEquals("error: hello", buffer.activeLine(0).trimmedText())
        assertEquals("second line", buffer.activeLine(1).trimmedText())
        assertEquals("", buffer.activeLine(2).trimmedText())
        assertEquals(TerminalColor.palette(1), buffer.activeLine(0).foreground[0])
        assertEquals(TerminalColor.palette(2), buffer.activeLine(1).foreground[0])
        assertEquals(0, buffer.activeLine(0).attributes[0] and CellAttr.DIM)
        assertEquals(0, buffer.activeLine(1).attributes[0] and CellAttr.DIM)
        assertEquals(CellAttr.NONE, buffer.currentAttributes)
        assertEquals(TerminalColor.DEFAULT, buffer.currentForeground)
        assertTrue(WorkspaceRestoreRules.formatRestoredScrollbackBytes(listOf("\u001b[0m   ")).isEmpty())
    }

    @Test
    fun bannerSelectionPathShorteningAndAutoRestoreGating() {
        assertEquals("~", WorkspaceRestoreRules.shortenPath("/home/pockd"))
        assertEquals("~/work/pockd", WorkspaceRestoreRules.shortenPath("/home/pockd/work/pockd"))
        assertEquals("/tmp/test", WorkspaceRestoreRules.shortenPath("/tmp/test"))
        assertEquals(
            "~/\u2026/mindone",
            WorkspaceRestoreRules.shortenPath("/home/pockd/work/android/kernels/mindone"),
        )
        assertEquals(
            "/\u2026/service",
            WorkspaceRestoreRules.shortenPath("/opt/very/long/deployment/path/service"),
        )

        val bounded = WorkspaceRestoreRules.boundTabOrder(
            (1..20).map { "tab$it" },
            "tab20",
        )
        assertEquals(ProtocolFrames.MAX_WORKSPACE_TABS, bounded.size)
        assertTrue(bounded.contains("tab20"))

        val uuid = "550e8400-e29b-41d4-a716-446655440000"
        val cache = RestoredWorkspaceCache(
            pid = 4242L,
            activeTab = "work",
            tabs = listOf("main", "work"),
            banners = mapOf(
                "work" to RestoredTabBanner("work", "/home/pockd/work", "claude", uuid),
            ),
            autoResumeArmed = true,
        )
        val decoded = WorkspaceRestoreRules.decodeRestoredCache(
            WorkspaceRestoreRules.encodeRestoredCache(cache),
        )
        assertEquals(cache, decoded)
        assertNull(WorkspaceRestoreRules.decodeRestoredCache("{\"pid\":0,\"tabs\":[\"main\"]}"))
        assertNull(WorkspaceRestoreRules.decodeRestoredCache("not-json"))

        assertEquals("Claude", WorkspaceRestoreRules.agentLabel("claude"))
        assertEquals("Codex", WorkspaceRestoreRules.agentLabel("codex"))
        assertEquals("Antigravity", WorkspaceRestoreRules.agentLabel("agy"))
        assertEquals("Gemini", WorkspaceRestoreRules.agentLabel("gemini"))
        assertEquals("OpenCode", WorkspaceRestoreRules.agentLabel("opencode"))
        assertEquals("", WorkspaceRestoreRules.agentLabel("bash"))

        val tabs = listOf(
            WorkspaceTab("main", "/home/pockd", "", "", emptyList()),
            WorkspaceTab("work", "/home/pockd/work", "claude", "", emptyList()),
            WorkspaceTab("bad", "/home/pockd", "rm", "", emptyList()),
        )
        val banners = WorkspaceRestoreRules.bannersFromRestored(tabs)
        assertEquals(setOf("work"), banners.keys)

        val running = DaemonStatus(
            state = DaemonStatus.STATE_RUNNING,
            distro = "debian",
            rootfs = "/data/rootfs.img",
            keepAwake = false,
            sessions = emptyList(),
            pid = 777L,
            uptimeSeconds = 5L,
            workspaceTabs = 2,
        )
        assertTrue(WorkspaceRestoreRules.shouldAutoRestoreOnConnect(true, running, emptyList(), -1L))
        assertFalse(WorkspaceRestoreRules.shouldAutoRestoreOnConnect(false, running, emptyList(), -1L))
        assertFalse(WorkspaceRestoreRules.shouldAutoRestoreOnConnect(true, running, emptyList(), 777L))
        assertFalse(
            WorkspaceRestoreRules.shouldAutoRestoreOnConnect(
                true,
                running,
                listOf(SessionInfo("main", 1, 80, 24)),
                -1L,
            ),
        )
        assertFalse(
            WorkspaceRestoreRules.shouldAutoRestoreOnConnect(
                true,
                running.copy(workspaceTabs = 0),
                emptyList(),
                -1L,
            ),
        )
        assertFalse(
            WorkspaceRestoreRules.shouldAutoRestoreOnConnect(
                true,
                running.copy(state = DaemonStatus.STATE_STOPPED),
                emptyList(),
                -1L,
            ),
        )
    }
}
