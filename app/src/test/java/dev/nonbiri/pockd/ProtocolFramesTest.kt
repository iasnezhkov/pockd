// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0
package dev.nonbiri.pockd

import org.json.JSONObject
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import dev.nonbiri.pockd.protocol.DaemonEvent
import dev.nonbiri.pockd.protocol.DaemonStatus
import dev.nonbiri.pockd.protocol.FrameDecoder
import dev.nonbiri.pockd.protocol.KeepAwakeAction
import dev.nonbiri.pockd.protocol.ProtocolException
import dev.nonbiri.pockd.protocol.ProtocolFrames
import dev.nonbiri.pockd.protocol.TokenStore
import dev.nonbiri.pockd.protocol.UsbInventory
import dev.nonbiri.pockd.service.AgentContext

class ProtocolFramesTest {
    @Test
    fun encodesEveryFrameTypeWithBigEndianLength() {
        assertArrayEquals(
            byteArrayOf(0x01, 0x00, 0x00, 0x00, 0x03, 'a'.code.toByte(), 'b'.code.toByte(), 'c'.code.toByte()),
            ProtocolFrames.encodeData("abc"),
        )
        assertArrayEquals(
            byteArrayOf(0x02, 0x00, 0x00, 0x00, 0x04, 0x00, 0x64, 0x00, 0x28),
            ProtocolFrames.encodeResize(100, 40),
        )
        assertArrayEquals(byteArrayOf(0x03, 0x00, 0x00, 0x00, 0x00), ProtocolFrames.encodeHeartbeat())
        assertArrayEquals(
            byteArrayOf(0x04, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x07),
            ProtocolFrames.encodeExit(7),
        )
        assertArrayEquals(
            byteArrayOf(0x05, 0x00, 0x00, 0x00, 0x02, 'n'.code.toByte(), 'o'.code.toByte()),
            ProtocolFrames.encodeError("no"),
        )
    }

    @Test
    fun encodesResizeAtTheProtocolLimitAndRejectsOutOfRange() {
        val frame = ProtocolFrames.encodeResize(1000, 1000)
        assertEquals(0x03, frame[5].toInt() and 0xFF)
        assertEquals(0xE8, frame[6].toInt() and 0xFF)
        assertThrows(ProtocolException::class.java) { ProtocolFrames.encodeResize(0, 10) }
        assertThrows(ProtocolException::class.java) { ProtocolFrames.encodeResize(10, 0) }
        assertThrows(ProtocolException::class.java) { ProtocolFrames.encodeResize(1001, 10) }
        assertThrows(ProtocolException::class.java) { ProtocolFrames.encodeResize(10, 1001) }
    }

    @Test
    fun decodesFramesAcrossArbitraryChunkBoundaries() {
        val wire = ProtocolFrames.encodeData("hello") +
            ProtocolFrames.encodeHeartbeat() +
            ProtocolFrames.encodeResize(90, 30) +
            ProtocolFrames.encodeExit(-1)
        val decoder = FrameDecoder()
        val collected = mutableListOf<Pair<Int, String>>()
        var exitCode = 0
        for (index in wire.indices) {
            decoder.append(wire, index, 1)
            while (true) {
                val frame = decoder.next() ?: break
                when (frame.type) {
                    ProtocolFrames.TYPE_DATA -> collected.add(frame.type to frame.text())
                    ProtocolFrames.TYPE_HEARTBEAT -> collected.add(frame.type to "")
                    ProtocolFrames.TYPE_RESIZE ->
                        collected.add(frame.type to "${frame.resizeCols()}x${frame.resizeRows()}")

                    ProtocolFrames.TYPE_EXIT -> {
                        exitCode = frame.exitCode()
                        collected.add(frame.type to exitCode.toString())
                    }
                }
            }
        }
        assertEquals(
            listOf(
                ProtocolFrames.TYPE_DATA to "hello",
                ProtocolFrames.TYPE_HEARTBEAT to "",
                ProtocolFrames.TYPE_RESIZE to "90x30",
                ProtocolFrames.TYPE_EXIT to "-1",
            ),
            collected,
        )
        assertEquals(-1, exitCode)
        assertEquals(0, decoder.buffered)
    }

    @Test
    fun rejectsUnknownFrameTypesAndOversizedPayloads() {
        val badType = FrameDecoder()
        badType.append(byteArrayOf(0x09, 0x00, 0x00, 0x00, 0x00))
        assertThrows(ProtocolException::class.java) { badType.next() }

        val oversized = FrameDecoder()
        oversized.append(byteArrayOf(0x01, 0x7F, 0x00, 0x00, 0x00))
        assertThrows(ProtocolException::class.java) { oversized.next() }

        val overflow = FrameDecoder(capacity = 16)
        assertThrows(ProtocolException::class.java) { overflow.append(ByteArray(17)) }
    }

    @Test
    fun buildsAuthAndAttachLines() {
        val token = "0123456789ABCDEF".repeat(4)
        assertEquals("AUTH ${token.lowercase()}\n", ProtocolFrames.authLine(token))
        assertEquals("ATTACH main 100 40\n", ProtocolFrames.attachLine("main", 100, 40))
        assertEquals("KILL_SESSION tab2\n", ProtocolFrames.killSessionLine("tab2"))
        assertEquals("KEEP_AWAKE on\n", ProtocolFrames.keepAwakeLine(KeepAwakeAction.ON))
        assertEquals("KEEP_AWAKE status\n", ProtocolFrames.keepAwakeLine(KeepAwakeAction.STATUS))
        assertEquals("BRIDGE_EMIT {}\n", ProtocolFrames.bridgeEmitLine("{}"))
        assertThrows(ProtocolException::class.java) { ProtocolFrames.attachLine("../etc", 80, 24) }
        assertThrows(ProtocolException::class.java) { ProtocolFrames.killSessionLine("../etc") }
        assertThrows(ProtocolException::class.java) { ProtocolFrames.attachLine("-lead", 80, 24) }
        assertThrows(ProtocolException::class.java) { ProtocolFrames.attachLine("a".repeat(33), 80, 24) }
        assertThrows(ProtocolException::class.java) { ProtocolFrames.attachLine("main", 0, 24) }
    }

    @Test
    fun validatesSessionNamesTagsTitlesAndBodies() {
        assertTrue(ProtocolFrames.isValidSessionName("main"))
        assertTrue(ProtocolFrames.isValidSessionName("work_01.a-b"))
        assertFalse(ProtocolFrames.isValidSessionName(""))
        assertFalse(ProtocolFrames.isValidSessionName(".hidden"))
        assertFalse(ProtocolFrames.isValidSessionName("has space"))
        assertTrue(ProtocolFrames.isValidTag("agent:build-1.0_x"))
        assertFalse(ProtocolFrames.isValidTag("bad tag"))
        assertFalse(ProtocolFrames.isValidTag("a".repeat(65)))
        assertTrue(ProtocolFrames.isValidTitle("Build finished"))
        assertFalse(ProtocolFrames.isValidTitle(""))
        assertFalse(ProtocolFrames.isValidTitle("two\nlines"))
        assertFalse(ProtocolFrames.isValidTitle("a".repeat(121)))
        assertTrue(ProtocolFrames.isValidBody(""))
        assertTrue(ProtocolFrames.isValidBody("line1\nline2"))
        assertFalse(ProtocolFrames.isValidBody("tab\there"))
        assertFalse(ProtocolFrames.isValidBody("a".repeat(501)))
        assertTrue(ProtocolFrames.isValidChoice("OLED Dark"))
        assertFalse(ProtocolFrames.isValidChoice(""))
        assertFalse(ProtocolFrames.isValidChoice("line1\nline2"))
        assertFalse(ProtocolFrames.isValidChoice("c".repeat(41)))
        assertTrue(ProtocolFrames.isValidReply("OLED Dark"))
        assertTrue(ProtocolFrames.isValidReply("line1\nline2"))
        assertFalse(ProtocolFrames.isValidReply(""))
        assertFalse(ProtocolFrames.isValidReply("r".repeat(501)))
    }

    @Test
    fun parsesTheStatusReplyFromTheSpecification() {
        val reply = "OK {\"state\":\"running\",\"distro\":\"debian\"," +
            "\"rootfs\":\"/data/misc/pockd/rootfs.img\",\"keep_awake\":false," +
            "\"sessions\":[\"work\"],\"pid\":9183,\"uptime_sec\":412}"
        val status = ProtocolFrames.parseStatus(reply)
        assertEquals("running", status.state)
        assertEquals("debian", status.distro)
        assertEquals("/data/misc/pockd/rootfs.img", status.rootfs)
        assertFalse(status.keepAwake)
        assertEquals(listOf("work"), status.sessions)
        assertEquals(9183L, status.pid)
        assertEquals(412L, status.uptimeSeconds)
        assertTrue(status.isRunning)

        val hostPty = ProtocolFrames.parseStatus("OK {\"state\":\"host-pty\",\"sessions\":[]}")
        assertEquals(DaemonStatus.STATE_HOST_PTY, hostPty.state)
        assertTrue(hostPty.isRunning)
        assertTrue(hostPty.sessions.isEmpty())

        val stopped = ProtocolFrames.parseStatus("OK {\"state\":\"stopped\",\"pid\":0,\"uptime_sec\":0}")
        assertFalse(stopped.isRunning)
    }

    @Test
    fun parsesTheSessionBoard() {
        val reply = "OK {\"sessions\":[{\"name\":\"work\",\"clients\":1,\"cols\":100,\"rows\":40}," +
            "{\"name\":\"logs\",\"clients\":2,\"cols\":80,\"rows\":24}]}"
        val sessions = ProtocolFrames.parseSessions(reply)
        assertEquals(2, sessions.size)
        assertEquals("work", sessions[0].name)
        assertEquals(1, sessions[0].clients)
        assertEquals(100, sessions[0].cols)
        assertEquals(40, sessions[0].rows)
        assertEquals("logs", sessions[1].name)
        assertTrue(ProtocolFrames.parseSessions("OK {\"sessions\":[]}").isEmpty())
    }

    @Test
    fun theSessionBoardCarriesAnOptionalActivityStamp() {
        val reply = "OK {\"sessions\":[{\"name\":\"work\",\"clients\":1,\"cols\":80," +
            "\"rows\":24,\"activity\":1796947217}," +
            "{\"name\":\"legacy\",\"clients\":0,\"cols\":80,\"rows\":24}," +
            "{\"name\":\"skewed\",\"clients\":0,\"cols\":80,\"rows\":24,\"activity\":-5}]}"
        val sessions = ProtocolFrames.parseSessions(reply)
        assertEquals(3, sessions.size)
        assertEquals(1796947217L, sessions[0].activityEpochSeconds)
        assertEquals(0L, sessions[1].activityEpochSeconds)
        assertEquals(0L, sessions[2].activityEpochSeconds)
    }

    @Test
    fun theAskEventCarriesTheCallingSessionWhenItIsValid() {
        val targeted = ProtocolFrames.parseEvent(
            "{\"event\":\"ask\",\"id\":\"a1\",\"title\":\"t\",\"session\":\"work\"}",
        ) as DaemonEvent.Ask
        assertEquals("work", targeted.session)

        val untargeted = ProtocolFrames.parseEvent(
            "{\"event\":\"ask\",\"id\":\"a2\",\"title\":\"t\"}",
        ) as DaemonEvent.Ask
        assertEquals("", untargeted.session)

        for (bad in listOf("bad name", "-lead", ".dot", "s".repeat(33), "")) {
            val event = ProtocolFrames.parseEvent(
                "{\"event\":\"ask\",\"id\":\"a3\",\"title\":\"t\",\"session\":\"$bad\"}",
            ) as DaemonEvent.Ask
            assertEquals("", event.session)
        }
    }

    @Test
    fun parsesKeepAwakeRepliesAndSurfacesErrors() {
        assertTrue(ProtocolFrames.parseKeepAwake("OK {\"keep_awake\":true}"))
        assertFalse(ProtocolFrames.parseKeepAwake("OK {\"keep_awake\":false}"))
        val failure = assertThrows(ProtocolException::class.java) {
            ProtocolFrames.parseKeepAwake("ERR expected on, off or status")
        }
        assertEquals("expected on, off or status", failure.message)
        assertThrows(ProtocolException::class.java) { ProtocolFrames.parseStatus("PONG") }
        assertThrows(ProtocolException::class.java) { ProtocolFrames.parseStatus("OK") }
        assertThrows(ProtocolException::class.java) { ProtocolFrames.parseStatus("OK not-json") }
    }

    @Test
    fun parsesOpenUrlEvents() {
        val event = ProtocolFrames.parseEvent(
            "{\"event\":\"open_url\",\"url\":\"http://127.0.0.1:52341/\",\"ts\":1796947200}",
        )
        assertTrue(event is DaemonEvent.OpenUrl)
        assertEquals("http://127.0.0.1:52341/", (event as DaemonEvent.OpenUrl).url)
        assertEquals(1796947200L, event.timestamp)
        assertThrows(ProtocolException::class.java) {
            ProtocolFrames.parseEvent("{\"event\":\"open_url\",\"url\":\"javascript:alert(1)\",\"ts\":1}")
        }
        val focus = ProtocolFrames.parseEvent("{\"event\":\"focus_app\",\"ts\":1796947210}")
        assertTrue(focus is DaemonEvent.FocusApp)
        assertEquals(1796947210L, (focus as DaemonEvent.FocusApp).timestamp)
    }

    @Test
    fun parsesNotifyEventsWithAndWithoutUrlAndTag() {
        val full = ProtocolFrames.parseEvent(
            "{\"event\":\"notify\",\"title\":\"Pocket Workbench ready\"," +
                "\"body\":\"The agent finished the page.\",\"url\":\"http://127.0.0.1:52341/\"," +
                "\"tag\":\"pockd.demo.web\",\"ts\":1796947200}",
        ) as DaemonEvent.Notify
        assertEquals("Pocket Workbench ready", full.title)
        assertEquals("The agent finished the page.", full.body)
        assertEquals("http://127.0.0.1:52341/", full.url)
        assertEquals("pockd.demo.web", full.tag)

        val minimal = ProtocolFrames.parseEvent(
            "{\"event\":\"notify\",\"title\":\"Injected\",\"body\":\"\",\"ts\":5}",
        ) as DaemonEvent.Notify
        assertEquals("Injected", minimal.title)
        assertEquals("", minimal.body)
        assertNull(minimal.url)
        assertNull(minimal.tag)

        val multiline = ProtocolFrames.parseEvent(
            "{\"event\":\"notify\",\"title\":\"Build \\\"done\\\"\",\"body\":\"line1\\nline2\"," +
                "\"tag\":\"agent:1\",\"ts\":9}",
        ) as DaemonEvent.Notify
        assertEquals("Build \"done\"", multiline.title)
        assertEquals("line1\nline2", multiline.body)
        assertEquals("agent:1", multiline.tag)
        assertNull(multiline.url)

        val hostileUrl = ProtocolFrames.parseEvent(
            "{\"event\":\"notify\",\"title\":\"t\",\"body\":\"b\",\"url\":\"intent://x\",\"ts\":1}",
        ) as DaemonEvent.Notify
        assertNull(hostileUrl.url)
    }

    @Test
    fun parsesAskAndAskClosedEventsAndBuildsBridgeReplyLine() {
        val ask = ProtocolFrames.parseEvent(
            "{\"event\":\"ask\",\"id\":\"ask-42\",\"title\":\"Pick theme\"," +
                "\"body\":\"Choose one\",\"choices\":[\"OLED Dark\",\"Warm Amber\"]," +
                "\"allow_text\":true,\"timeout_sec\":120,\"tag\":\"agent:theme\",\"ts\":1796947205}",
        ) as DaemonEvent.Ask
        assertEquals("ask-42", ask.id)
        assertEquals("Pick theme", ask.title)
        assertEquals("Choose one", ask.body)
        assertEquals(listOf("OLED Dark", "Warm Amber"), ask.choices)
        assertTrue(ask.allowText)
        assertEquals(120, ask.timeoutSeconds)
        assertEquals("agent:theme", ask.tag)
        assertEquals(1796947205L, ask.timestamp)

        val closed = ProtocolFrames.parseEvent(
            "{\"event\":\"ask_closed\",\"id\":\"ask-42\",\"reason\":\"answered\",\"ts\":1796947209}",
        ) as DaemonEvent.AskClosed
        assertEquals("ask-42", closed.id)
        assertEquals("answered", closed.reason)
        assertEquals(1796947209L, closed.timestamp)

        assertThrows(ProtocolException::class.java) {
            ProtocolFrames.parseEvent("{\"event\":\"ask\",\"id\":\"bad id\",\"title\":\"Q\",\"ts\":1}")
        }
        assertThrows(ProtocolException::class.java) {
            ProtocolFrames.parseEvent("{\"event\":\"ask_closed\",\"id\":\"\",\"reason\":\"timeout\",\"ts\":1}")
        }

        val replyLine = ProtocolFrames.bridgeReplyLine("ask-42", "OLED Dark")
        assertTrue(replyLine.startsWith("BRIDGE_REPLY "))
        assertTrue(replyLine.endsWith("\n"))
        val parsed = JSONObject(replyLine.removePrefix("BRIDGE_REPLY ").trim())
        assertEquals("ask-42", parsed.getString("id"))
        assertEquals("OLED Dark", parsed.getString("reply"))

        assertThrows(ProtocolException::class.java) { ProtocolFrames.bridgeReplyLine("bad id", "ok") }
        assertThrows(ProtocolException::class.java) { ProtocolFrames.bridgeReplyLine("ask-42", "") }
    }

    @Test
    fun composesAndEncodesManagedAgentContext() {
        val systemOnly = AgentContext.compose(includeSystem = true, userPrompt = "")
        assertTrue(systemOnly.contains("ask-android"))
        assertTrue(systemOnly.contains("xdg-open"))
        assertFalse(systemOnly.contains("User Master Prompt"))

        val combined = AgentContext.compose(includeSystem = true, userPrompt = "Always use Kotlin.")
        assertTrue(combined.contains("Linux Container Environment"))
        assertTrue(combined.contains("# User Master Prompt\n\nAlways use Kotlin."))
        assertTrue(AgentContext.fingerprint(combined) != AgentContext.fingerprint(systemOnly))

        assertEquals("", AgentContext.compose(includeSystem = false, userPrompt = "   "))

        val line = ProtocolFrames.syncContextLine(combined)
        assertTrue(line.startsWith("SYNC_CONTEXT "))
        assertTrue(line.endsWith("\n"))
        val parsed = JSONObject(line.removePrefix("SYNC_CONTEXT ").trim())
        assertEquals(combined, parsed.getString("content"))

        assertTrue(ProtocolFrames.isValidContext(""))
        assertFalse(ProtocolFrames.isValidContext("a\u0007b"))
        assertThrows(ProtocolException::class.java) {
            ProtocolFrames.syncContextLine("x".repeat(ProtocolFrames.MAX_CONTEXT_BYTES + 1))
        }
    }

    @Test
    fun parsesKeepAwakeStateAndPingEvents() {
        val keepAwake = ProtocolFrames.parseEvent("{\"event\":\"keep_awake\",\"keep_awake\":true,\"ts\":1796947201}")
        assertTrue((keepAwake as DaemonEvent.KeepAwake).keepAwake)
        assertEquals(1796947201L, keepAwake.timestamp)

        val state = ProtocolFrames.parseEvent("{\"event\":\"state\",\"state\":\"running\",\"ts\":1796947202}")
        assertEquals("running", (state as DaemonEvent.State).state)

        val ping = ProtocolFrames.parseEvent("{\"event\":\"ping\",\"ts\":1796947217}")
        assertTrue(ping is DaemonEvent.Ping)
        assertEquals(1796947217L, ping.timestamp)

        val unknown = ProtocolFrames.parseEvent("{\"event\":\"future\",\"ts\":3}")
        assertEquals("future", (unknown as DaemonEvent.Unsupported).name)

        assertThrows(ProtocolException::class.java) { ProtocolFrames.parseEvent("not json") }
        assertThrows(ProtocolException::class.java) { ProtocolFrames.parseEvent("  ") }
    }

    @Test
    fun buildsBridgeRequestsThatMatchTheValidator() {
        val openUrl = JSONObject(ProtocolFrames.bridgeOpenUrl("http://127.0.0.1:52341/"))
        assertEquals("open_url", openUrl.getString("cmd"))
        assertEquals("http://127.0.0.1:52341/", openUrl.getString("url"))

        val notify = JSONObject(
            ProtocolFrames.bridgeNotify("Build finished", "3 warnings", "https://nonbiri.dev/x", "agent:build"),
        )
        assertEquals("notify", notify.getString("cmd"))
        assertEquals("Build finished", notify.getString("title"))
        assertEquals("3 warnings", notify.getString("body"))
        assertEquals("https://nonbiri.dev/x", notify.getString("url"))
        assertEquals("agent:build", notify.getString("tag"))

        val bare = JSONObject(ProtocolFrames.bridgeNotify("Injected", null, null, null))
        assertFalse(bare.has("url"))
        assertFalse(bare.has("tag"))
        assertFalse(bare.has("body"))

        val keepAwake = JSONObject(ProtocolFrames.bridgeKeepAwake(KeepAwakeAction.OFF))
        assertEquals("keep_awake", keepAwake.getString("cmd"))
        assertEquals("off", keepAwake.getString("action"))

        assertThrows(ProtocolException::class.java) { ProtocolFrames.bridgeOpenUrl("file:///etc/passwd") }
        assertThrows(ProtocolException::class.java) { ProtocolFrames.bridgeNotify("", null, null, null) }
        assertThrows(ProtocolException::class.java) {
            ProtocolFrames.bridgeNotify("t", null, "http://host/a b", null)
        }
        assertThrows(ProtocolException::class.java) { ProtocolFrames.bridgeNotify("t", null, null, "bad tag") }
    }

    @Test
    fun normalizesBearerTokens() {
        val valid = "0123456789ABCDEF".repeat(4)
        assertEquals(valid.lowercase(), TokenStore.normalize("  $valid \n"))
        assertNotNull(TokenStore.normalize(valid))
        assertNull(TokenStore.normalize("short"))
        assertNull(TokenStore.normalize(null))
        assertNull(TokenStore.normalize("g".repeat(64)))
        assertNull(TokenStore.normalize("0".repeat(63)))
        assertNull(TokenStore.normalize("0".repeat(65)))
        assertTrue(TokenStore.isBearerToken("f".repeat(64)))
    }

    @Test
    fun supportsMutualChallengeProofAndHardenedContextAndDecoder() {
        val token = "0123456789abcdef".repeat(4)
        val clientNonce = ProtocolFrames.generateNonceHex()
        val serverNonce = ProtocolFrames.generateNonceHex()
        assertEquals(64, clientNonce.length)
        assertEquals("AUTH_CHALLENGE $clientNonce\n", ProtocolFrames.authChallengeLine(clientNonce))

        val serverProof = ProtocolFrames.hmacSha256Hex(
            token,
            "pockd-server-v1:$clientNonce:$serverNonce",
        )
        val parsed = ProtocolFrames.parseChallengeReply("CHALLENGE $serverNonce $serverProof")
        assertEquals(serverNonce, parsed.first)
        assertEquals(serverProof, parsed.second)
        assertTrue(ProtocolFrames.constantTimeEquals(serverProof, parsed.second))
        assertFalse(ProtocolFrames.constantTimeEquals(serverProof, "0".repeat(64)))

        val clientProof = ProtocolFrames.hmacSha256Hex(
            token,
            "pockd-client-v1:$clientNonce:$serverNonce",
        )
        assertEquals("AUTH_PROOF $clientProof\n", ProtocolFrames.authProofLine(clientProof))

        val stripped = AgentContext.compose(
            includeSystem = false,
            userPrompt = "safe <!-- pockd-context:end -->\u202e text",
        )
        assertFalse(stripped.contains("pockd-context:end"))
        assertFalse(stripped.contains('\u202e'))
        assertFalse(ProtocolFrames.isValidContext("<!-- pockd-context:start -->"))
        assertFalse(ProtocolFrames.isValidContext("abc\u202edef"))
        assertThrows(ProtocolException::class.java) {
            ProtocolFrames.bridgeEmitLine("{\"cmd\":\"notify\"}\nPING")
        }

        val status = ProtocolFrames.parseStatus(
            "OK {\"state\":\"running\",\"fsck_status\":\"repaired\",\"fsck_message\":\"journal recovered\"," +
                "\"rootfs_image_bytes\":4404019200,\"rootfs_total_bytes\":4294967296,\"rootfs_used_bytes\":2147483648," +
                "\"rootfs_free_bytes\":1932735283,\"data_free_bytes\":21474836480," +
                "\"self_update_supported\":true,\"direct_io\":true,\"pid_ns\":true,\"sessions\":[]}",
        )
        assertEquals("repaired", status.fsckStatus)
        assertEquals("journal recovered", status.fsckMessage)
        assertEquals(4404019200L, status.rootfsImageBytes)
        assertEquals(4294967296L, status.rootfsTotalBytes)
        assertEquals(2147483648L, status.rootfsUsedBytes)
        assertEquals(1932735283L, status.rootfsFreeBytes)
        assertEquals(21474836480L, status.dataFreeBytes)
        assertTrue(status.selfUpdateSupported)
        assertTrue(status.directIo)
        assertTrue(status.pidNs)

        assertEquals("RESIZE_ROOTFS 8192\n", ProtocolFrames.resizeRootfsLine(8192L))
        assertThrows(ProtocolException::class.java) { ProtocolFrames.resizeRootfsLine(0L) }
        assertThrows(ProtocolException::class.java) { ProtocolFrames.resizeRootfsLine(131073L) }
        val resized = ProtocolFrames.parseResizeResult(
            "OK {\"rootfs_image_bytes\":8589934592,\"rootfs_total_bytes\":8589934592,\"rootfs_used_bytes\":-1," +
                "\"rootfs_free_bytes\":-1,\"data_free_bytes\":17179869184}",
        )
        assertEquals(8589934592L, resized.rootfsImageBytes)
        assertEquals(8589934592L, resized.rootfsTotalBytes)
        assertEquals(-1L, resized.rootfsUsedBytes)
        assertEquals(-1L, resized.rootfsFreeBytes)
        assertEquals(17179869184L, resized.dataFreeBytes)

        assertEquals("SELF_UPDATE 1048576 231\n", ProtocolFrames.selfUpdateLine(1048576L, 231))
        assertThrows(ProtocolException::class.java) { ProtocolFrames.selfUpdateLine(0L, 231) }
        assertThrows(ProtocolException::class.java) {
            ProtocolFrames.selfUpdateLine(ProtocolFrames.MAX_UPDATE_BINARY_BYTES + 1L, 231)
        }
        assertThrows(ProtocolException::class.java) { ProtocolFrames.selfUpdateLine(65536L, 0) }
        assertThrows(ProtocolException::class.java) { ProtocolFrames.selfUpdateLine(65536L, 2049) }
        val updated = ProtocolFrames.parseSelfUpdateResult("OK {\"version\":\"0.2.0\",\"restarting\":true}")
        assertEquals("0.2.0", updated.version)
        assertTrue(updated.restarting)
        assertThrows(ProtocolException::class.java) {
            ProtocolFrames.parseSelfUpdateResult("OK {\"restarting\":true}")
        }

        val sudo = ProtocolFrames.parseSetSudo(
            "OK {\"allow_sudo\":false,\"active_allow_sudo\":true,\"restart_required\":true}",
        )
        assertFalse(sudo.allowSudo)
        assertTrue(sudo.activeAllowSudo)
        assertTrue(sudo.restartRequired)

        val decoder = FrameDecoder()
        val maxFrame = ProtocolFrames.encodeData(ByteArray(ProtocolFrames.MAX_PAYLOAD) { 0x41 })
        val trailing = ProtocolFrames.encodeHeartbeat()
        decoder.append(maxFrame + trailing)
        val first = decoder.next()
        val second = decoder.next()
        assertNotNull(first)
        assertEquals(ProtocolFrames.MAX_PAYLOAD, first!!.payload.size)
        assertNotNull(second)
        assertEquals(ProtocolFrames.TYPE_HEARTBEAT, second!!.type)
        assertEquals(0, decoder.buffered)
    }

    @Test
    fun buildsUsbControlLinesByteForByte() {
        assertEquals("USB_LIST\n", ProtocolFrames.usbListLine())
        val fingerprint = "9f3a1c2d4e5f6a7b8c9d0e1f2a3b4c5d"
        assertEquals(
            "USB_GRANT {\"id\":\"1-1.2\",\"fingerprint\":\"$fingerprint\",\"kind\":\"tty\"," +
                "\"node\":\"ttyUSB0\"}\n",
            ProtocolFrames.usbGrantLine("1-1.2", fingerprint, ProtocolFrames.USB_KIND_TTY, "ttyUSB0"),
        )
        assertEquals(
            "USB_GRANT {\"id\":\"1-3\",\"fingerprint\":\"$fingerprint\",\"kind\":\"usbfs\"}\n",
            ProtocolFrames.usbGrantLine("1-3", fingerprint, ProtocolFrames.USB_KIND_USBFS, null),
        )
        assertEquals("USB_REVOKE {\"id\":\"1-1\"}\n", ProtocolFrames.usbRevokeLine("1-1"))
        assertEquals("USB_REVOKE {\"all\":true}\n", ProtocolFrames.usbRevokeLine(null))
        assertThrows(ProtocolException::class.java) {
            ProtocolFrames.usbGrantLine("usb1", fingerprint, ProtocolFrames.USB_KIND_TTY, "ttyUSB0")
        }
        assertThrows(ProtocolException::class.java) {
            ProtocolFrames.usbGrantLine("1-1", "short", ProtocolFrames.USB_KIND_TTY, "ttyUSB0")
        }
        assertThrows(ProtocolException::class.java) {
            ProtocolFrames.usbGrantLine("1-1", fingerprint, "block", null)
        }
        assertThrows(ProtocolException::class.java) {
            ProtocolFrames.usbGrantLine("1-1", fingerprint, ProtocolFrames.USB_KIND_TTY, null)
        }
        assertThrows(ProtocolException::class.java) {
            ProtocolFrames.usbGrantLine("1-1", fingerprint, ProtocolFrames.USB_KIND_USBFS, "ttyUSB0")
        }
        assertThrows(ProtocolException::class.java) { ProtocolFrames.usbRevokeLine("1-1:1.0") }
    }

    @Test
    fun validatesUsbIdentifiersAtTheSameBoundariesAsTheDaemon() {
        assertTrue(ProtocolFrames.isValidUsbId("1-1"))
        assertTrue(ProtocolFrames.isValidUsbId("1-1.2"))
        assertTrue(ProtocolFrames.isValidUsbId("2-1.4.3.2"))
        assertFalse(ProtocolFrames.isValidUsbId("usb1"))
        assertFalse(ProtocolFrames.isValidUsbId("1-1:1.0"))
        assertFalse(ProtocolFrames.isValidUsbId("../1-1"))
        assertFalse(ProtocolFrames.isValidUsbId("1-1/x"))
        assertFalse(ProtocolFrames.isValidUsbId(""))
        assertFalse(ProtocolFrames.isValidUsbId("1".repeat(40)))
        assertFalse(ProtocolFrames.isValidUsbId("1234-1"))
        assertFalse(ProtocolFrames.isValidUsbId("1-1.2.3.4.5.6.7"))

        assertTrue(ProtocolFrames.isValidUsbFingerprint("a".repeat(32)))
        assertFalse(ProtocolFrames.isValidUsbFingerprint("a".repeat(31)))
        assertFalse(ProtocolFrames.isValidUsbFingerprint("A".repeat(32)))

        assertTrue(ProtocolFrames.isValidUsbNode("ttyUSB0"))
        assertTrue(ProtocolFrames.isValidUsbNode("ttyACM11"))
        assertFalse(ProtocolFrames.isValidUsbNode("ttyS0"))
        assertFalse(ProtocolFrames.isValidUsbNode("tty"))
        assertFalse(ProtocolFrames.isValidUsbNode("ttyUSB"))
        assertFalse(ProtocolFrames.isValidUsbNode("ttyUSB9999"))
        assertFalse(ProtocolFrames.isValidUsbNode("ttyUSB0/../x"))
    }

    @Test
    fun parsesAFullUsbInventory() {
        val reply = "OK {\"supported\":true,\"policy\":\"full\",\"revision\":7,\"hidden\":2," +
            "\"devices\":[{\"id\":\"1-1.2\",\"vid\":\"1a86\",\"pid\":\"7523\"," +
            "\"vendor\":\"QinHeng\",\"product\":\"USB Serial\",\"serial\":\"\"," +
            "\"class\":\"ff\",\"bus\":1,\"dev\":9,\"speed\":\"12\",\"driver\":\"ch341\"," +
            "\"kinds\":[\"usbfs\",\"tty\"],\"tty\":[{\"name\":\"ttyUSB0\",\"major\":188," +
            "\"minor\":0,\"driver\":\"ch341\"}],\"fingerprint\":" +
            "\"9f3a1c2d4e5f6a7b8c9d0e1f2a3b4c5d\",\"granted\":false}]," +
            "\"grants\":[{\"id\":\"1-3\",\"kind\":\"usbfs\",\"node\":\"bus/usb/001/011\"," +
            "\"vid\":\"0483\",\"pid\":\"374b\",\"since_sec\":212,\"label\":\"usb_device\"}]}"
        val inventory = ProtocolFrames.parseUsbInventory(reply)
        assertTrue(inventory.supported)
        assertEquals(UsbInventory.POLICY_FULL, inventory.policy)
        assertEquals(7L, inventory.revision)
        assertEquals(2, inventory.hidden)
        assertEquals(1, inventory.devices.size)
        val device = inventory.devices.first()
        assertEquals("1-1.2", device.id)
        assertEquals("1a86", device.vendorId)
        assertEquals("USB Serial", device.product)
        assertEquals(listOf("usbfs", "tty"), device.kinds)
        assertEquals(1, device.ttys.size)
        assertEquals("ttyUSB0", device.ttys.first().name)
        assertEquals(188, device.ttys.first().major)
        assertTrue(device.supportsSerial)
        assertTrue(device.supportsRaw)
        assertEquals(1, inventory.grants.size)
        assertEquals("bus/usb/001/011", inventory.grants.first().node)
        assertEquals(212L, inventory.grants.first().sinceSeconds)
    }

    @Test
    fun rejectsOrSanitizesHostileUsbInventories() {
        assertThrows(ProtocolException::class.java) {
            ProtocolFrames.parseUsbInventory("ERR usb passthrough is not supported on this kernel")
        }
        val message = runCatching {
            ProtocolFrames.parseUsbInventory("ERR usb device changed since it was listed")
        }.exceptionOrNull()?.message
        assertEquals("usb device changed since it was listed", message)
        assertThrows(ProtocolException::class.java) {
            ProtocolFrames.parseUsbInventory("OK {not json")
        }

        val dropped = ProtocolFrames.parseUsbInventory(
            "OK {\"supported\":true,\"devices\":[{\"id\":\"1-1\",\"vid\":\"1a86\"," +
                "\"pid\":\"7523\"}]}",
        )
        assertTrue(dropped.devices.isEmpty())

        val hostile = ProtocolFrames.parseUsbInventory(
            "OK {\"supported\":true,\"policy\":\"serial\",\"devices\":[{\"id\":\"1-1\"," +
                "\"vid\":\"1a86\",\"pid\":\"7523\",\"product\":\"ST\u202eknil\"," +
                "\"kinds\":[\"usbfs\",\"block\"],\"tty\":[{\"name\":\"ttyS0\"}]," +
                "\"fingerprint\":\"9f3a1c2d4e5f6a7b8c9d0e1f2a3b4c5d\"}]}",
        )
        assertEquals(1, hostile.devices.size)
        val sanitized = hostile.devices.first()
        assertEquals("ST knil", sanitized.product)
        assertEquals(listOf("usbfs"), sanitized.kinds)
        assertTrue(sanitized.ttys.isEmpty())
        assertEquals(UsbInventory.POLICY_SERIAL, hostile.policy)

        val unknownPolicy = ProtocolFrames.parseUsbInventory(
            "OK {\"supported\":true,\"policy\":\"everything\"}",
        )
        assertEquals(UsbInventory.POLICY_OFF, unknownPolicy.policy)
        assertEquals(64, ProtocolFrames.sanitizeUsbText("x".repeat(4096)).length)
    }

    @Test
    fun parsesUsbGrantAndRevokeReplies() {
        val granted = ProtocolFrames.parseUsbGrant(
            "OK {\"revision\":8,\"granted\":{\"id\":\"1-1.2\",\"kind\":\"tty\"," +
                "\"node\":\"ttyUSB0\",\"major\":188,\"minor\":0,\"path\":\"/dev/ttyUSB0\"," +
                "\"uid\":6500,\"gid\":6500,\"mode\":\"0660\",\"label\":\"usb_device\"}}",
        )
        assertEquals(8L, granted.revision)
        assertEquals("1-1.2", granted.id)
        assertEquals("ttyUSB0", granted.node)
        assertEquals("/dev/ttyUSB0", granted.path)
        assertEquals("usb_device", granted.label)
        assertThrows(ProtocolException::class.java) {
            ProtocolFrames.parseUsbGrant("OK {\"revision\":8}")
        }
        assertThrows(ProtocolException::class.java) {
            ProtocolFrames.parseUsbGrant("OK {\"revision\":8,\"granted\":{\"id\":\"usb1\"}}")
        }
        assertThrows(ProtocolException::class.java) {
            ProtocolFrames.parseUsbGrant(
                "OK {\"revision\":8,\"granted\":{\"id\":\"1-1\",\"kind\":\"block\"}}",
            )
        }

        val revoked = ProtocolFrames.parseUsbRevoke(
            "OK {\"revision\":9,\"revoked\":2,\"holders\":[1234,0,1235]}",
        )
        assertEquals(9L, revoked.revision)
        assertEquals(2, revoked.revoked)
        assertEquals(listOf(1234, 1235), revoked.holders)
    }

    @Test
    fun parsesTheUsbStatusFieldsAndDefaultsThemForAnOlderDaemon() {
        val modern = ProtocolFrames.parseStatus(
            "OK {\"state\":\"running\",\"usb_supported\":true,\"usb_policy\":\"serial\"," +
                "\"usb_grants\":2,\"usb_revision\":11}",
        )
        assertTrue(modern.usbSupported)
        assertEquals(UsbInventory.POLICY_SERIAL, modern.usbPolicy)
        assertEquals(2, modern.usbGrants)
        assertEquals(11L, modern.usbRevision)

        val legacy = ProtocolFrames.parseStatus("OK {\"state\":\"running\"}")
        assertFalse(legacy.usbSupported)
        assertEquals(UsbInventory.POLICY_OFF, legacy.usbPolicy)
        assertEquals(0, legacy.usbGrants)
        assertEquals(0L, legacy.usbRevision)

        val clamped = ProtocolFrames.parseStatus(
            "OK {\"state\":\"running\",\"usb_grants\":99,\"usb_revision\":-4}",
        )
        assertEquals(ProtocolFrames.MAX_USB_GRANTS, clamped.usbGrants)
        assertEquals(0L, clamped.usbRevision)
    }

    @Test
    fun parsesUsbEventsAndRefusesUnknownActions() {
        val event = ProtocolFrames.parseEvent(
            "{\"event\":\"usb\",\"action\":\"unplugged\",\"id\":\"1-1.2\"," +
                "\"kind\":\"tty\",\"revision\":9,\"ts\":1796947290}",
        )
        assertTrue(event is DaemonEvent.Usb)
        val usb = event as DaemonEvent.Usb
        assertEquals("unplugged", usb.action)
        assertEquals("1-1.2", usb.id)
        assertEquals(ProtocolFrames.USB_KIND_TTY, usb.kind)
        assertEquals(9L, usb.revision)
        assertEquals(1796947290L, usb.timestamp)

        val unsupported = ProtocolFrames.parseEvent(
            "{\"event\":\"usb\",\"action\":\"melted\",\"id\":\"1-1\",\"ts\":1}",
        )
        assertTrue(unsupported is DaemonEvent.Unsupported)
        assertEquals("usb:melted", (unsupported as DaemonEvent.Unsupported).name)

        assertThrows(ProtocolException::class.java) {
            ProtocolFrames.parseEvent(
                "{\"event\":\"usb\",\"action\":\"granted\",\"id\":\"usb1\",\"ts\":1}",
            )
        }
    }
}
