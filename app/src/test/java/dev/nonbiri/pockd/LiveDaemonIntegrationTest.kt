// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0
package dev.nonbiri.pockd

import java.io.File
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.Paths
import java.nio.file.attribute.PosixFilePermissions
import java.util.concurrent.TimeUnit
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import dev.nonbiri.pockd.protocol.DaemonClient
import dev.nonbiri.pockd.protocol.DaemonEndpoint
import dev.nonbiri.pockd.protocol.DaemonEvent
import dev.nonbiri.pockd.protocol.DaemonStatus
import dev.nonbiri.pockd.protocol.DaemonUpgradeRequiredException
import dev.nonbiri.pockd.protocol.KeepAwakeAction
import dev.nonbiri.pockd.protocol.ProtocolFrames
import dev.nonbiri.pockd.protocol.TcpStreamFactory
import dev.nonbiri.pockd.service.AgentContext
import dev.nonbiri.pockd.terminal.AnsiParser
import dev.nonbiri.pockd.terminal.TerminalBuffer

class LiveDaemonIntegrationTest {
    @Test
    fun kotlinClientDrivesTheRealDaemonOverAuthStatusSubscribeBridgeAndPty() {
        val binary = locateHostBinary() ?: return
        val workDir = Files.createTempDirectory(Paths.get(TEMP_ROOT), "pockd-e2e")
        val tokenFile = workDir.resolve("daemon.token")
        val portFile = workDir.resolve("port")
        val bridgeSocket = workDir.resolve("bridge.sock")
        val resolvFile = workDir.resolve("resolv.conf")
        val contextHome = workDir.resolve("home")
        val logFile = workDir.resolve("daemon.log")

        Files.write(tokenFile, (TOKEN + "\n").toByteArray(Charsets.UTF_8))
        Files.setPosixFilePermissions(tokenFile, PosixFilePermissions.fromString("rw-------"))

        val process = ProcessBuilder(
            binary.absolutePath,
            "--host-pty",
            "--host-shell",
            "/bin/sh",
            "--tcp",
            "0",
            "--port-file",
            portFile.toAbsolutePath().toString(),
            "--token-file",
            tokenFile.toAbsolutePath().toString(),
            "--bridge-socket",
            bridgeSocket.toAbsolutePath().toString(),
            "--state-dir",
            workDir.toAbsolutePath().toString(),
            "--resolv-path",
            resolvFile.toAbsolutePath().toString(),
            "--context-home",
            contextHome.toAbsolutePath().toString(),
            "--dns",
            "9.9.9.9",
            "--distro",
            "debian",
        )
            .redirectErrorStream(true)
            .redirectOutput(logFile.toFile())
            .start()

        try {
            val port = awaitPort(portFile, process)
            val client = DaemonClient(
                endpoint = DaemonEndpoint.Tcp(DaemonEndpoint.LOOPBACK_HOST, port),
                tokenProvider = { TOKEN },
                streamFactory = TcpStreamFactory,
            )

            awaitDaemon(client)

            val wrongToken = DaemonClient(
                endpoint = DaemonEndpoint.Tcp(DaemonEndpoint.LOOPBACK_HOST, port),
                tokenProvider = { BAD_TOKEN },
                streamFactory = TcpStreamFactory,
            )
            assertTrue("a wrong bearer token must be refused", wrongToken.ping().isFailure)
            assertTrue("a malformed bearer token must be refused", client.pingWithToken("deadbeef").isFailure)
            assertTrue("the real bearer token must be accepted", client.pingWithToken(TOKEN).isSuccess)

            val status = client.status().getOrThrow()
            assertEquals(DaemonStatus.STATE_HOST_PTY, status.state)
            assertEquals("debian", status.distro)
            assertTrue(status.isRunning)
            assertFalse(status.keepAwake)
            assertTrue(status.sessions.isEmpty())
            assertTrue(status.version.isNotEmpty())
            assertTrue(status.dataFreeBytes > 0L)
            assertEquals("none", status.fsckStatus)
            assertEquals("", status.fsckMessage)

            val resizeInHostPty = client.resizeRootfs(4096L)
            assertTrue(resizeInHostPty.isFailure)

            assertTrue(client.start().isSuccess)
            assertTrue(client.syncDns().isSuccess)
            assertTrue(Files.readString(resolvFile).contains("nameserver 9.9.9.9"))
            val composedContext = AgentContext.compose(true, "Prefer minimal diffs.")
            assertTrue(client.syncContext(composedContext).isSuccess)
            for (rel in listOf(
                ".config/pockd/agent-context.md",
                ".claude/CLAUDE.md",
                ".gemini/GEMINI.md",
                ".gemini/config/GEMINI.md",
                "AGENTS.md",
            )) {
                val syncedText = Files.readString(contextHome.resolve(rel))
                assertTrue(syncedText.contains("Linux Container Environment"))
                assertTrue(syncedText.contains("Prefer minimal diffs."))
            }
            assertEquals(false, client.keepAwake(KeepAwakeAction.STATUS).getOrThrow())

            val subscription = client.openSubscription(SUBSCRIBE_TIMEOUT_MS)
            try {
                val openUrlRun = bridgeCli(bridgeSocket, "open-url", "http://127.0.0.1:52341/board")
                assertEquals("open-url must be accepted: ${openUrlRun.second}", 0, openUrlRun.first)
                assertTrue(openUrlRun.second.contains("listeners: 1"))
                val openUrl = awaitEvent(subscription) { it is DaemonEvent.OpenUrl } as DaemonEvent.OpenUrl
                assertEquals("http://127.0.0.1:52341/board", openUrl.url)
                assertTrue(openUrl.timestamp > 0L)

                val notifyRun = bridgeCli(
                    bridgeSocket,
                    "notify-android",
                    "Pocket Workbench ready",
                    "--body",
                    "line1\nline2",
                    "--url",
                    "http://127.0.0.1:52341/board",
                    "--tag",
                    "pockd.demo.web",
                )
                assertEquals("notify-android must be accepted: ${notifyRun.second}", 0, notifyRun.first)
                val notify = awaitEvent(subscription) { it is DaemonEvent.Notify } as DaemonEvent.Notify
                assertEquals("Pocket Workbench ready", notify.title)
                assertEquals("line1\nline2", notify.body)
                assertEquals("http://127.0.0.1:52341/board", notify.url)
                assertEquals("pockd.demo.web", notify.tag)

                val keepAwakeRun = bridgeCli(bridgeSocket, "keep-awake", "on")
                assertEquals("keep-awake must be accepted: ${keepAwakeRun.second}", 0, keepAwakeRun.first)
                assertEquals("on", keepAwakeRun.second.trim())
                val keepAwake = awaitEvent(subscription) { it is DaemonEvent.KeepAwake } as DaemonEvent.KeepAwake
                assertTrue(keepAwake.keepAwake)
                assertTrue(client.status().getOrThrow().keepAwake)

                assertTrue(
                    client.bridgeEmit(
                        ProtocolFrames.bridgeNotify("Injected by BRIDGE_EMIT", "from the app", null, "app:test"),
                    ).isSuccess,
                )
                val injected = awaitEvent(subscription) { it is DaemonEvent.Notify } as DaemonEvent.Notify
                assertEquals("Injected by BRIDGE_EMIT", injected.title)
                assertEquals("from the app", injected.body)
                assertNull(injected.url)
                assertEquals("app:test", injected.tag)

                assertTrue(client.bridgeEmit(ProtocolFrames.bridgeKeepAwake(KeepAwakeAction.OFF)).isSuccess)
                val keepAwakeOff = awaitEvent(subscription) { it is DaemonEvent.KeepAwake } as DaemonEvent.KeepAwake
                assertFalse(keepAwakeOff.keepAwake)

                val binDir = locateRootfsBin()
                assertNotNull("the Phase 1 bridge CLIs must be present", binDir)
                val askProcess = ProcessBuilder(
                    "python3",
                    File(binDir, "ask-android").absolutePath,
                    "Pick theme",
                    "--body",
                    "OLED or amber?",
                    "--choice",
                    "OLED Dark",
                    "--choice",
                    "Warm Amber",
                    "--timeout",
                    "15",
                    "--tag",
                    "agent:theme",
                    "--socket",
                    bridgeSocket.toAbsolutePath().toString(),
                ).redirectErrorStream(true).start()
                try {
                    val ask = awaitEvent(subscription) { it is DaemonEvent.Ask } as DaemonEvent.Ask
                    assertEquals("Pick theme", ask.title)
                    assertEquals("OLED or amber?", ask.body)
                    assertEquals(listOf("OLED Dark", "Warm Amber"), ask.choices)
                    assertTrue(ask.allowText)
                    assertEquals("agent:theme", ask.tag)

                    assertTrue(client.bridgeReply(ask.id, "OLED Dark").isSuccess)
                    val closed = awaitEvent(subscription) { it is DaemonEvent.AskClosed } as DaemonEvent.AskClosed
                    assertEquals(ask.id, closed.id)
                    assertEquals("answered", closed.reason)

                    val askOutput = askProcess.inputStream.bufferedReader(Charsets.UTF_8).readText()
                    assertTrue("ask-android did not finish in time", askProcess.waitFor(CLI_BUDGET_MS, TimeUnit.MILLISECONDS))
                    assertEquals("ask-android failed: $askOutput", 0, askProcess.exitValue())
                    assertEquals("OLED Dark", askOutput.trim())

                    assertTrue(client.bridgeReply(ask.id, "Too late").isFailure)
                } finally {
                    if (askProcess.isAlive) {
                        askProcess.destroyForcibly()
                    }
                }

                val spaced = client.bridgeEmit("{\"cmd\":\"open_url\",\"url\":\"http://host/a b\"}")
                assertTrue(spaced.isFailure)
                val hostile = client.bridgeEmit("{\"cmd\":\"open_url\",\"url\":\"javascript:alert(1)\"}")
                assertTrue(hostile.isFailure)
                assertTrue(hostile.exceptionOrNull()?.message.orEmpty().contains("scheme"))
                assertTrue(client.bridgeEmit("{not json}").isFailure)
            } finally {
                subscription.close()
            }

            val buffer = TerminalBuffer(PTY_COLS, PTY_ROWS)
            val parser = AnsiParser(buffer)
            val attachment = client.attach(
                session = "e2e",
                cols = PTY_COLS,
                rows = PTY_ROWS,
                pipelined = ProtocolFrames.encodeData("printf 'POCKD%s\\n' '_E2E_OK'\n"),
                readTimeout = PTY_TIMEOUT_MS,
            )
            try {
                assertEquals("e2e", attachment.session)
                assertTrue(
                    "the shell output must reach the virtual terminal screen",
                    pumpUntil(attachment, parser, buffer) { it.contains("POCKD_E2E_OK") },
                )
                assertTrue(client.listSessions().getOrThrow().any { it.name == "e2e" })
                assertTrue(client.status().getOrThrow().sessions.contains("e2e"))

                attachment.sendResize(RESIZED_COLS, RESIZED_ROWS)
                buffer.resize(RESIZED_COLS, RESIZED_ROWS)
                attachment.sendText("stty size\n")
                assertTrue(
                    "TIOCSWINSZ must follow the RESIZE frame",
                    pumpUntil(attachment, parser, buffer) { it.contains("$RESIZED_ROWS $RESIZED_COLS") },
                )

                attachment.sendHeartbeat()
                attachment.sendText("exit 7\n")
                var exitCode: Int? = null
                val deadline = System.currentTimeMillis() + PUMP_BUDGET_MS
                while (exitCode == null && System.currentTimeMillis() < deadline) {
                    val frame = attachment.nextFrame() ?: continue
                    when (frame.type) {
                        ProtocolFrames.TYPE_DATA -> parser.feed(frame.payload)
                        ProtocolFrames.TYPE_EXIT -> exitCode = frame.exitCode()
                    }
                }
                assertEquals(7, exitCode)
            } finally {
                attachment.close()
            }

            assertTrue(client.killSession("e2e").isSuccess)
            assertTrue(client.stop().isSuccess)
            assertEquals(DaemonStatus.STATE_HOST_PTY, client.status().getOrThrow().state)
            writeEvidence(binary)
        } finally {
            process.destroy()
            if (!process.waitFor(3, TimeUnit.SECONDS)) {
                process.destroyForcibly()
                process.waitFor(2, TimeUnit.SECONDS)
            }
            workDir.toFile().deleteRecursively()
        }
    }

    @Test
    fun mutualAuthRefusesSpoofedServerWithoutLeakingToken() {
        val receivedLines = mutableListOf<String>()
        val serverSocket = java.net.ServerSocket(0, 4, java.net.InetAddress.getByName("127.0.0.1"))
        val serverThread = Thread {
            try {
                serverSocket.accept().use { conn ->
                    conn.soTimeout = 3000
                    val reader = conn.getInputStream().bufferedReader(Charsets.UTF_8)
                    val first = reader.readLine()
                    if (first != null) {
                        receivedLines.add(first)
                    }
                    val fakeNonce = "a".repeat(64)
                    val fakeProof = "b".repeat(64)
                    conn.getOutputStream().write("CHALLENGE $fakeNonce $fakeProof\n".toByteArray(Charsets.UTF_8))
                    conn.getOutputStream().flush()
                    val second = runCatching { reader.readLine() }.getOrNull()
                    if (second != null) {
                        receivedLines.add(second)
                    }
                }
            } catch (_: Exception) {
            }
        }
        serverThread.isDaemon = true
        serverThread.start()
        try {
            val client = DaemonClient(
                endpoint = DaemonEndpoint.Tcp(DaemonEndpoint.LOOPBACK_HOST, serverSocket.localPort),
                tokenProvider = { TOKEN },
                streamFactory = TcpStreamFactory,
            )
            val result = client.ping()
            assertTrue(result.isFailure)
            assertFalse(result.exceptionOrNull() is DaemonUpgradeRequiredException)
            serverThread.join(3000)
            assertEquals(1, receivedLines.size)
            assertTrue(receivedLines[0].startsWith("AUTH_CHALLENGE "))
            assertFalse(receivedLines[0].contains(TOKEN))
        } finally {
            serverSocket.close()
        }
    }

    @Test
    fun legacyDaemonRejectingAuthChallengeSignalsUpgradeRequired() {
        val serverSocket = java.net.ServerSocket(0, 4, java.net.InetAddress.getByName("127.0.0.1"))
        val serverThread = Thread {
            try {
                serverSocket.accept().use { conn ->
                    conn.soTimeout = 3000
                    val reader = conn.getInputStream().bufferedReader(Charsets.UTF_8)
                    reader.readLine()
                    conn.getOutputStream().write("ERR unauthorized\n".toByteArray(Charsets.UTF_8))
                    conn.getOutputStream().flush()
                }
            } catch (_: Exception) {
            }
        }
        serverThread.isDaemon = true
        serverThread.start()
        try {
            val client = DaemonClient(
                endpoint = DaemonEndpoint.Tcp(DaemonEndpoint.LOOPBACK_HOST, serverSocket.localPort),
                tokenProvider = { TOKEN },
                streamFactory = TcpStreamFactory,
            )
            val result = client.ping()
            assertTrue(result.isFailure)
            assertTrue(result.exceptionOrNull() is DaemonUpgradeRequiredException)
            serverThread.join(3000)
        } finally {
            serverSocket.close()
        }
    }

    @Test
    fun selfUpdateClientStreamsManifestAndBinaryAndHandlesDaemonRejection() {
        val binary = locateHostBinary() ?: return
        val workDir = Files.createTempDirectory(Paths.get(TEMP_ROOT), "pockd-su-e2e")
        val copiedBinary = workDir.resolve("pockd-host")
        val tokenFile = workDir.resolve("daemon.token")
        val portFile = workDir.resolve("port")
        val bridgeSocket = workDir.resolve("bridge.sock")
        val logFile = workDir.resolve("daemon.log")
        val dummyBin = workDir.resolve("dummy.bin").toFile()

        Files.copy(binary.toPath(), copiedBinary)
        Files.setPosixFilePermissions(copiedBinary, PosixFilePermissions.fromString("rwxr-xr-x"))
        Files.write(tokenFile, (TOKEN + "\n").toByteArray(Charsets.UTF_8))
        Files.setPosixFilePermissions(tokenFile, PosixFilePermissions.fromString("rw-------"))
        dummyBin.writeBytes(ByteArray(2 * 1024 * 1024) { 0x42 })

        val process = ProcessBuilder(
            copiedBinary.toAbsolutePath().toString(),
            "--host-pty",
            "--host-shell",
            "/bin/sh",
            "--tcp",
            "0",
            "--port-file",
            portFile.toAbsolutePath().toString(),
            "--token-file",
            tokenFile.toAbsolutePath().toString(),
            "--bridge-socket",
            bridgeSocket.toAbsolutePath().toString(),
            "--state-dir",
            workDir.toAbsolutePath().toString(),
        )
            .redirectErrorStream(true)
            .redirectOutput(logFile.toFile())
            .start()

        try {
            val port = awaitPort(portFile, process)
            val client = DaemonClient(
                endpoint = DaemonEndpoint.Tcp(DaemonEndpoint.LOOPBACK_HOST, port),
                tokenProvider = { TOKEN },
                streamFactory = TcpStreamFactory,
            )
            awaitDaemon(client)
            val status = client.status().getOrThrow()
            assertTrue("writable copy sharing state-dir must support self-update", status.selfUpdateSupported)

            val badManifest = "pockd-daemon-update-v1\nversion=0.0.1\narch=host\nsize=${dummyBin.length()}\n" +
                "sha256=${"0".repeat(64)}\nsig=${"0".repeat(128)}\n"
            val rejected = client.selfUpdate(dummyBin, badManifest.toByteArray(Charsets.US_ASCII))
            assertTrue(rejected.isFailure)
            val reason = rejected.exceptionOrNull()?.message.orEmpty()
            assertTrue("expected daemon downgrade rejection, got: $reason", reason.contains("not newer"))
            assertTrue("daemon must remain alive after rejected self-update", client.ping().isSuccess)
        } finally {
            process.destroy()
            if (!process.waitFor(3, TimeUnit.SECONDS)) {
                process.destroyForcibly()
                process.waitFor(2, TimeUnit.SECONDS)
            }
            workDir.toFile().deleteRecursively()
        }
    }

    @Test
    fun selfUpdateClientStreamsExactBytesAndParsesSuccessReply() {
        val sigBytes = "pockd-daemon-update-v1\nsig=ok\n".toByteArray(Charsets.US_ASCII)
        val binFile = Files.createTempFile("pockd-bin", ".bin").toFile()
        val payload = ByteArray(40 * 1024) { index -> (index % 251).toByte() }
        binFile.writeBytes(payload)
        var capturedHeader = ""
        var capturedBytes = ByteArray(0)

        val serverSocket = java.net.ServerSocket(0, 4, java.net.InetAddress.getByName("127.0.0.1"))
        val serverThread = Thread {
            try {
                serverSocket.accept().use { conn ->
                    conn.soTimeout = 5000
                    val input = conn.getInputStream()
                    val output = conn.getOutputStream()
                    val challengeLine = readLineFromStream(input)
                    val clientNonce = challengeLine.removePrefix("AUTH_CHALLENGE ").trim()
                    val serverNonce = "a".repeat(64)
                    val serverProof = ProtocolFrames.hmacSha256Hex(
                        TOKEN,
                        "pockd-server-v1:$clientNonce:$serverNonce",
                    )
                    output.write("CHALLENGE $serverNonce $serverProof\n".toByteArray(Charsets.UTF_8))
                    output.flush()
                    readLineFromStream(input)
                    output.write("OK\n".toByteArray(Charsets.UTF_8))
                    output.flush()
                    capturedHeader = readLineFromStream(input)
                    val expectedTotal = sigBytes.size + payload.size
                    val received = ByteArray(expectedTotal)
                    var offset = 0
                    while (offset < expectedTotal) {
                        val n = input.read(received, offset, expectedTotal - offset)
                        if (n <= 0) break
                        offset += n
                    }
                    capturedBytes = received.copyOf(offset)
                    output.write("OK {\"version\":\"0.2.0\",\"restarting\":true}\n".toByteArray(Charsets.UTF_8))
                    output.flush()
                }
            } catch (_: Exception) {
            }
        }
        serverThread.isDaemon = true
        serverThread.start()
        try {
            val client = DaemonClient(
                endpoint = DaemonEndpoint.Tcp(DaemonEndpoint.LOOPBACK_HOST, serverSocket.localPort),
                tokenProvider = { TOKEN },
                streamFactory = TcpStreamFactory,
            )
            val outcome = client.selfUpdate(binFile, sigBytes).getOrThrow()
            serverThread.join(3000)
            assertEquals("0.2.0", outcome.version)
            assertTrue(outcome.restarting)
            assertEquals("SELF_UPDATE ${payload.size} ${sigBytes.size}", capturedHeader)
            assertEquals(sigBytes.size + payload.size, capturedBytes.size)
            assertTrue((sigBytes + payload).contentEquals(capturedBytes))
        } finally {
            serverSocket.close()
            binFile.delete()
        }
    }

    private fun readLineFromStream(input: java.io.InputStream): String {
        val out = java.io.ByteArrayOutputStream()
        while (true) {
            val b = input.read()
            if (b < 0 || b == '\n'.code) break
            if (b != '\r'.code) out.write(b)
        }
        return out.toString("UTF-8")
    }

    private fun locateHostBinary(): File? {
        val configured = System.getenv("POCKD_HOST_BIN")
        if (!configured.isNullOrBlank()) {
            val candidate = File(configured)
            assertTrue(
                "POCKD_HOST_BIN points at $configured, which is not an executable daemon",
                candidate.canExecute(),
            )
            return candidate.absoluteFile
        }
        for (relative in FALLBACK_PATHS) {
            val candidate = File(relative)
            if (candidate.canExecute()) {
                return candidate.absoluteFile
            }
        }
        return null
    }

    private fun writeEvidence(binary: File) {
        val marker = File(EVIDENCE_PATH)
        marker.parentFile?.mkdirs()
        marker.writeText("live e2e against ${binary.absolutePath}\n", Charsets.UTF_8)
    }

    private fun awaitPort(portFile: Path, process: Process): Int {
        val deadline = System.currentTimeMillis() + STARTUP_BUDGET_MS
        while (System.currentTimeMillis() < deadline) {
            if (Files.isRegularFile(portFile)) {
                val text = runCatching { Files.readString(portFile).trim() }.getOrNull()
                val port = text?.toIntOrNull()
                if (port != null && port > 0) {
                    return port
                }
            }
            assertTrue("pockd exited during start-up", process.isAlive)
            Thread.sleep(POLL_SLEEP_MS)
        }
        throw AssertionError("pockd did not publish a loopback port")
    }

    private fun awaitDaemon(client: DaemonClient) {
        val deadline = System.currentTimeMillis() + STARTUP_BUDGET_MS
        while (System.currentTimeMillis() < deadline) {
            if (client.ping().isSuccess) {
                return
            }
            Thread.sleep(POLL_SLEEP_MS)
        }
        throw AssertionError("pockd never answered PING")
    }

    private fun awaitEvent(
        subscription: dev.nonbiri.pockd.protocol.DaemonSubscription,
        predicate: (DaemonEvent) -> Boolean,
    ): DaemonEvent {
        val deadline = System.currentTimeMillis() + PUMP_BUDGET_MS
        while (System.currentTimeMillis() < deadline) {
            val event = subscription.next()
            if (predicate(event)) {
                return event
            }
            assertTrue("unexpected event $event", event is DaemonEvent.Ping || event is DaemonEvent.State)
        }
        throw AssertionError("the expected event never arrived on the subscription")
    }

    private fun bridgeCli(socketPath: Path, tool: String, vararg arguments: String): Pair<Int, String> {
        val binDir = locateRootfsBin()
        assertNotNull("the Phase 1 bridge CLIs must be present", binDir)
        val command = mutableListOf("python3", File(binDir, tool).absolutePath)
        command.addAll(arguments)
        command.add("--socket")
        command.add(socketPath.toAbsolutePath().toString())
        val process = ProcessBuilder(command).redirectErrorStream(true).start()
        val output = process.inputStream.bufferedReader(Charsets.UTF_8).readText()
        assertTrue("$tool did not finish in time", process.waitFor(CLI_BUDGET_MS, TimeUnit.MILLISECONDS))
        return process.exitValue() to output
    }

    private fun locateRootfsBin(): File? {
        val configured = System.getenv("POCKD_ROOTFS_BIN")
        if (!configured.isNullOrBlank() && File(configured).isDirectory) {
            return File(configured).absoluteFile
        }
        for (relative in ROOTFS_BIN_PATHS) {
            val candidate = File(relative)
            if (candidate.isDirectory) {
                return candidate.absoluteFile
            }
        }
        return null
    }

    private fun pumpUntil(
        attachment: dev.nonbiri.pockd.protocol.PtyAttachment,
        parser: AnsiParser,
        buffer: TerminalBuffer,
        predicate: (String) -> Boolean,
    ): Boolean {
        val deadline = System.currentTimeMillis() + PUMP_BUDGET_MS
        while (System.currentTimeMillis() < deadline) {
            if (predicate(buffer.historyText())) {
                return true
            }
            val frame = attachment.nextFrame() ?: continue
            when (frame.type) {
                ProtocolFrames.TYPE_DATA -> parser.feed(frame.payload)
                ProtocolFrames.TYPE_ERROR -> throw AssertionError("pty error frame: ${frame.text()}")
                ProtocolFrames.TYPE_EXIT -> throw AssertionError("pty exited early: ${frame.exitCode()}")
            }
        }
        return predicate(buffer.historyText())
    }

    private companion object {
        const val TOKEN = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
        const val BAD_TOKEN = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
        const val TEMP_ROOT = "/tmp"
        const val EVIDENCE_PATH = "build/pockd-live-e2e.ok"
        const val STARTUP_BUDGET_MS = 10000L
        const val PUMP_BUDGET_MS = 15000L
        const val POLL_SLEEP_MS = 40L
        const val SUBSCRIBE_TIMEOUT_MS = 8000
        const val PTY_TIMEOUT_MS = 2000
        const val PTY_COLS = 90
        const val PTY_ROWS = 30
        const val RESIZED_COLS = 100
        const val RESIZED_ROWS = 40

        const val CLI_BUDGET_MS = 10000L

        val FALLBACK_PATHS = listOf(
            "../daemon/build/pockd-host",
            "../../daemon/build/pockd-host",
            "daemon/build/pockd-host",
        )

        val ROOTFS_BIN_PATHS = listOf(
            "../rootfs/bin",
            "../../rootfs/bin",
            "rootfs/bin",
        )
    }
}
