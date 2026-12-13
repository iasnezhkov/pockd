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
import dev.nonbiri.pockd.protocol.HandoffCodec
import dev.nonbiri.pockd.protocol.HandoffCrypto
import dev.nonbiri.pockd.protocol.HandoffKind
import dev.nonbiri.pockd.protocol.HandoffLaunch
import dev.nonbiri.pockd.protocol.HandoffSchema
import dev.nonbiri.pockd.protocol.KeepAwakeAction
import dev.nonbiri.pockd.protocol.ProtocolFrames
import dev.nonbiri.pockd.protocol.TcpStreamFactory
import dev.nonbiri.pockd.protocol.UsbInventory
import dev.nonbiri.pockd.service.AgentContext
import dev.nonbiri.pockd.service.KitCatalog
import dev.nonbiri.pockd.service.KitInstallPhase
import dev.nonbiri.pockd.service.KitInstallReducer
import dev.nonbiri.pockd.service.KitProgressParser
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
                ".codex/AGENTS.md",
                "AGENTS.md",
            )) {
                val syncedText = Files.readString(contextHome.resolve(rel))
                assertTrue(syncedText.contains("Linux Container Environment"))
                assertTrue(syncedText.contains("Prefer minimal diffs."))
            }

            val kitsInHostPty = client.probeKits()
            assertTrue("PROBE_KITS must fail in host-pty mode", kitsInHostPty.isFailure)
            assertEquals(
                "kits are not available in host-pty mode",
                kitsInHostPty.exceptionOrNull()?.message,
            )
            assertTrue(
                "the control loop must survive PROBE_KITS",
                client.status().isSuccess,
            )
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

                val progressJson = """{"v":1,"s":2,"n":4,"p":"download","l":"Downloading Claude Code","d":160000000,"t":320000000,"r":2500000,"pct":50,"st":"running","m":"v2.1.345"}"""
                val progressRun = bridgeCli(
                    bridgeSocket,
                    "notify-android",
                    "Claude Code",
                    "--body=$progressJson",
                    "--tag",
                    "pockd-kit:progress:claude-code",
                    "--quiet",
                )
                assertEquals("kit progress notify must be accepted: ${progressRun.second}", 0, progressRun.first)
                val progressNotify = awaitEvent(subscription) {
                    it is DaemonEvent.Notify && it.tag == "pockd-kit:progress:claude-code"
                } as DaemonEvent.Notify
                val parsedProgress = KitProgressParser.parse(progressNotify.tag, progressNotify.body)
                assertNotNull(parsedProgress)
                val kitState = KitInstallReducer.applyProgress(
                    KitInstallReducer.initial(KitCatalog.byId("claude-code")!!, needsNode22 = false),
                    parsedProgress!!,
                )
                assertEquals(KitInstallPhase.RUNNING, kitState.phase)
                assertEquals(2, kitState.activeStep)
                assertEquals(50, kitState.percent)
                assertEquals("2.1.345", kitState.version)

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

            assertEquals(0, client.status().getOrThrow().workspaceTabs)
            val savedWorkspace = client.workspaceSnapshotSave(
                "work",
                listOf("main", "work"),
                mapOf("work" to "blue"),
            ).getOrThrow()
            assertEquals("work", savedWorkspace.activeTab)
            assertEquals(listOf("main", "work"), savedWorkspace.tabs.map { it.session })
            assertEquals("blue", savedWorkspace.tabs.first { it.session == "work" }.color)
            val renamed = client.renameSession("work", "api").getOrThrow()
            assertEquals("work", renamed.oldName)
            assertEquals("api", renamed.newName)
            assertEquals("work", client.renameSession("api", "work").getOrThrow().newName)
            assertEquals(2, client.status().getOrThrow().workspaceTabs)
            val fetchedWorkspace = client.workspaceSnapshot().getOrThrow()
            assertEquals(listOf("main", "work"), fetchedWorkspace.tabs.map { it.session })
            val restoredWorkspace = client.workspaceRestore(scrollback = true).getOrThrow()
            assertEquals("work", restoredWorkspace.activeTab)
            assertEquals(listOf("main", "work"), restoredWorkspace.restored.map { it.session })
            val restoredNoScroll = client.workspaceRestore(scrollback = false).getOrThrow()
            assertEquals(2, restoredNoScroll.restored.size)
            assertTrue(client.workspaceSnapshotClear().isSuccess)
            assertEquals(0, client.status().getOrThrow().workspaceTabs)

            val liveStats = client.containerStats().getOrThrow()
            assertTrue(liveStats.processCount >= 1)
            assertTrue(liveStats.cpuCores >= 1)
            assertTrue(liveStats.top.isNotEmpty())
            assertTrue(client.listPorts().getOrThrow().isEmpty())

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
    fun kotlinClientDrivesRealUsbListingAndFailClosedGrantsOverTheWire() {
        val binary = locateHostBinary() ?: return
        val workDir = Files.createTempDirectory(Paths.get(TEMP_ROOT), "pockd-usb-e2e")
        val tokenFile = workDir.resolve("daemon.token")
        val portFile = workDir.resolve("port")
        val bridgeSocket = workDir.resolve("bridge.sock")
        val logFile = workDir.resolve("daemon.log")
        val sysRoot = workDir.resolve("fake-sys")
        val devRoot = workDir.resolve("fake-dev")

        Files.write(tokenFile, (TOKEN + "\n").toByteArray(Charsets.UTF_8))
        Files.setPosixFilePermissions(tokenFile, PosixFilePermissions.fromString("rw-------"))
        buildFakeUsbTree(sysRoot)
        Files.createDirectories(devRoot.resolve("bus/usb/001"))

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
            "--usb-sysfs-root",
            sysRoot.toAbsolutePath().toString(),
            "--usb-dev-root",
            devRoot.toAbsolutePath().toString(),
            "--usb-max-grants",
            "4",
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

            val inventory = client.usbList().getOrThrow()
            assertTrue(inventory.supported)
            assertEquals(UsbInventory.POLICY_FULL, inventory.policy)
            assertEquals(3, inventory.hidden)
            assertEquals(listOf("1-1", "1-3"), inventory.devices.map { it.id })
            assertTrue(inventory.grants.isEmpty())
            val serial = inventory.devices.first()
            assertEquals("1a86", serial.vendorId)
            assertEquals("7523", serial.productId)
            assertEquals("USB Serial", serial.product)
            assertTrue(serial.supportsSerial)
            assertEquals("ttyUSB0", serial.ttys.first().name)
            assertEquals(188, serial.ttys.first().major)
            assertTrue(ProtocolFrames.isValidUsbFingerprint(serial.fingerprint))
            val probe = inventory.devices.last()
            assertFalse(probe.supportsSerial)
            assertTrue(probe.supportsRaw)

            val status = client.status().getOrThrow()
            assertTrue(status.usbSupported)
            assertEquals(UsbInventory.POLICY_FULL, status.usbPolicy)
            assertEquals(0, status.usbGrants)
            assertEquals(inventory.revision, status.usbRevision)

            val stale = client.usbGrant(
                serial.id,
                "0".repeat(32),
                ProtocolFrames.USB_KIND_TTY,
                "ttyUSB0",
            )
            assertTrue(stale.isFailure)
            assertEquals(
                "usb device changed since it was listed",
                stale.exceptionOrNull()?.message,
            )

            val hidden = client.usbGrant(
                "1-2",
                serial.fingerprint,
                ProtocolFrames.USB_KIND_USBFS,
                null,
            )
            assertTrue(hidden.isFailure)
            assertEquals("unknown usb device", hidden.exceptionOrNull()?.message)

            val plantedFile = client.usbGrant(
                serial.id,
                serial.fingerprint,
                ProtocolFrames.USB_KIND_TTY,
                "ttyUSB0",
            )
            assertTrue("a missing host node must fail closed", plantedFile.isFailure)
            assertEquals(
                "usb node does not belong to this device",
                plantedFile.exceptionOrNull()?.message,
            )

            Files.write(devRoot.resolve("ttyUSB0"), ByteArray(0))
            val regularFile = client.usbGrant(
                serial.id,
                serial.fingerprint,
                ProtocolFrames.USB_KIND_TTY,
                "ttyUSB0",
            )
            assertTrue("a planted regular file must fail closed", regularFile.isFailure)
            assertEquals(
                "usb node is not a character device",
                regularFile.exceptionOrNull()?.message,
            )

            val revoked = client.usbRevoke(null).getOrThrow()
            assertEquals(0, revoked.revoked)
            assertTrue(revoked.holders.isEmpty())
            assertEquals(0, client.usbRevoke(serial.id).getOrThrow().revoked)

            assertFalse(client.setSudo(KeepAwakeAction.OFF).getOrThrow().allowSudo)
            assertEquals(
                UsbInventory.POLICY_SERIAL,
                client.usbList().getOrThrow().policy,
            )
            val lockdown = client.usbGrant(
                probe.id,
                probe.fingerprint,
                ProtocolFrames.USB_KIND_USBFS,
                null,
            )
            assertTrue(lockdown.isFailure)
            assertEquals(
                "raw usb access is refused in lockdown mode, grant the serial port instead",
                lockdown.exceptionOrNull()?.message,
            )
            assertTrue(client.setSudo(KeepAwakeAction.ON).getOrThrow().allowSudo)
            assertTrue(client.status().isSuccess)
        } finally {
            process.destroy()
            if (!process.waitFor(3, TimeUnit.SECONDS)) {
                process.destroyForcibly()
                process.waitFor(2, TimeUnit.SECONDS)
            }
            workDir.toFile().deleteRecursively()
        }
    }

    private fun writeUsbAttribute(directory: Path, name: String, value: String) {
        Files.write(directory.resolve(name), (value + "\n").toByteArray(Charsets.UTF_8))
    }

    private fun createFakeUsbDevice(
        sysRoot: Path,
        sysname: String,
        vendorId: String,
        productId: String,
        devnum: Int,
        deviceClass: String,
        interfaceClass: String?,
        product: String?,
        interfaceDriver: String?,
        ttyName: String?,
        interfaceSubClass: String = "00",
        interfaceProtocol: String = "00",
    ) {
        val deviceDirectory = sysRoot.resolve("devices/fake/$sysname")
        Files.createDirectories(deviceDirectory)
        writeUsbAttribute(deviceDirectory, "idVendor", vendorId)
        writeUsbAttribute(deviceDirectory, "idProduct", productId)
        writeUsbAttribute(deviceDirectory, "busnum", "1")
        writeUsbAttribute(deviceDirectory, "devnum", devnum.toString())
        writeUsbAttribute(deviceDirectory, "bDeviceClass", deviceClass)
        writeUsbAttribute(deviceDirectory, "bDeviceSubClass", "00")
        writeUsbAttribute(deviceDirectory, "bDeviceProtocol", "00")
        writeUsbAttribute(deviceDirectory, "speed", "12")
        val paddedDevnum = devnum.toString().padStart(3, '0')
        writeUsbAttribute(
            deviceDirectory,
            "uevent",
            "MAJOR=189\nMINOR=$devnum\nDEVNAME=bus/usb/001/$paddedDevnum" +
                "\nDEVPATH=/devices/fake/$sysname",
        )
        if (product != null) {
            writeUsbAttribute(deviceDirectory, "product", product)
        }
        if (interfaceClass != null) {
            val interfaceDirectory = deviceDirectory.resolve("$sysname:1.0")
            Files.createDirectories(interfaceDirectory)
            writeUsbAttribute(interfaceDirectory, "bInterfaceClass", interfaceClass)
            writeUsbAttribute(interfaceDirectory, "bInterfaceSubClass", interfaceSubClass)
            writeUsbAttribute(interfaceDirectory, "bInterfaceProtocol", interfaceProtocol)
            if (interfaceDriver != null) {
                Files.createSymbolicLink(
                    interfaceDirectory.resolve("driver"),
                    Paths.get("../../../../bus/usb/drivers/$interfaceDriver"),
                )
            }
            if (ttyName != null) {
                val ttyDirectory = interfaceDirectory.resolve(ttyName)
                Files.createDirectories(ttyDirectory)
                writeUsbAttribute(ttyDirectory, "dev", "188:0")
                writeUsbAttribute(
                    ttyDirectory,
                    "uevent",
                    "MAJOR=188\nMINOR=0\nDEVNAME=$ttyName\nDEVPATH=/class/tty/$ttyName",
                )
            }
        }
        Files.createSymbolicLink(
            sysRoot.resolve("bus/usb/devices/$sysname"),
            Paths.get("../../../devices/fake/$sysname"),
        )
    }

    private fun buildFakeUsbTree(sysRoot: Path) {
        Files.createDirectories(sysRoot.resolve("bus/usb/devices"))
        Files.createDirectories(sysRoot.resolve("devices/fake"))
        createFakeUsbDevice(sysRoot, "usb1", "1d6b", "0002", 1, "09", null, null, null, null)
        createFakeUsbDevice(
            sysRoot, "1-1", "1a86", "7523", 9, "ff", "ff", "USB Serial", "ch341", "ttyUSB0",
        )
        createFakeUsbDevice(
            sysRoot, "1-2", "0781", "5583", 10, "00", "08", null, "usb-storage", null,
            interfaceSubClass = "06", interfaceProtocol = "50",
        )
        createFakeUsbDevice(sysRoot, "1-3", "0483", "374b", 11, "ff", "ff", "ST-Link", null, null)
        createFakeUsbDevice(
            sysRoot, "1-4", "046d", "c31c", 12, "00", "03", null, "usbhid", null,
            interfaceSubClass = "01", interfaceProtocol = "01",
        )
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

    @Test
    fun kotlinClientWritesAHandoffBriefAppliesABundleAndReceivesShowQr() {
        val binary = locateHostBinary() ?: return
        val binDir = locateRootfsBin() ?: return
        val workDir = Files.createTempDirectory(Paths.get(TEMP_ROOT), "pockd-handoff-e2e")
        val tokenFile = workDir.resolve("daemon.token")
        val portFile = workDir.resolve("port")
        val bridgeSocket = workDir.resolve("bridge.sock")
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
            "--context-home",
            contextHome.toAbsolutePath().toString(),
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

            val briefJson = HandoffSchema.reserialize(
                HandoffSchema.parse(HandoffVectors.BRIEF_JSON),
            )
            val briefId = HandoffLaunch.newId()
            val written = client.handoffWrite(
                briefId,
                HandoffKind.BRIEF,
                briefJson.toByteArray(Charsets.UTF_8),
            ).getOrThrow()
            assertEquals(briefJson.toByteArray(Charsets.UTF_8).size.toLong(), written.bytes)
            assertTrue(written.path.endsWith("/.cache/pockd/handoff/$briefId.json"))

            val briefPath = contextHome.resolve(".cache/pockd/handoff/$briefId.json")
            assertTrue("the daemon must land the brief on disk", Files.isRegularFile(briefPath))
            assertEquals(briefJson, Files.readString(briefPath))
            assertEquals(
                "rw-------",
                PosixFilePermissions.toString(Files.getPosixFilePermissions(briefPath)),
            )
            assertEquals(
                "rwx------",
                PosixFilePermissions.toString(
                    Files.getPosixFilePermissions(contextHome.resolve(".cache/pockd/handoff")),
                ),
            )

            assertTrue(
                "an oversize body must be refused",
                client.handoffWrite(
                    briefId,
                    HandoffKind.BRIEF,
                    ByteArray(HandoffKind.BRIEF.maxBytes + 1),
                ).isFailure,
            )

            val repo = workDir.resolve("repo")
            Files.createDirectories(repo)
            runGit(repo, "init", "--quiet", ".")
            runGit(repo, "config", "user.email", "tests@pockd.invalid")
            runGit(repo, "config", "user.name", "pockd tests")
            Files.writeString(repo.resolve("tracked.txt"), "first\n")
            runGit(repo, "add", "tracked.txt")
            runGit(repo, "commit", "--quiet", "-m", "seed")
            val headCommit = runGit(repo, "rev-parse", "HEAD").trim()
            Files.writeString(repo.resolve("tracked.txt"), "first\nsecond\n")
            val patch = runGit(repo, "diff", "--binary", "--full-index", "--no-color", "HEAD")
            runGit(repo, "checkout", "--quiet", "--", "tracked.txt")

            val manifest = org.json.JSONObject()
                .put("v", 1)
                .put("t", "bundle")
                .put("repo", "repo")
                .put("branch", "main")
                .put("commit", headCommit)
                .put("dirty", false)
                .put("agent", "shell")
                .put("created", HandoffVectors.CREATED)
                .toString()
            val tar = buildTar(
                listOf(
                    "manifest.json" to manifest.toByteArray(Charsets.UTF_8),
                    "brief.md" to "# pockd handoff\n".toByteArray(Charsets.UTF_8),
                    "diff/work.patch" to patch.toByteArray(Charsets.UTF_8),
                ),
            )
            val bundleId = HandoffLaunch.newId()
            val bundleWritten = client.handoffWrite(
                bundleId,
                HandoffKind.BUNDLE,
                HandoffCodec.deflateRaw(tar),
            ).getOrThrow()
            assertTrue(bundleWritten.path.endsWith("/.cache/pockd/handoff/$bundleId.pkdz"))

            val applyOutput = runHandoffCli(
                binDir,
                contextHome,
                repo,
                listOf("apply", bundleId, "--repo-dir", repo.toAbsolutePath().toString()),
            )
            assertEquals("pockd-handoff apply failed: $applyOutput", 0, applyOutput.first)
            assertTrue(applyOutput.second.contains("applied"))
            assertEquals("first\nsecond\n", Files.readString(repo.resolve("tracked.txt")))
            assertTrue(
                Files.isRegularFile(contextHome.resolve(".cache/pockd/handoff/$bundleId.md")),
            )

            val resumeOutput = runHandoffCli(
                binDir,
                contextHome,
                repo,
                listOf("resume", briefId, "--agent", "shell"),
            )
            assertEquals("pockd-handoff resume failed: $resumeOutput", 0, resumeOutput.first)
            assertTrue(resumeOutput.second.contains("$briefId.md"))

            val subscription = client.openSubscription(SUBSCRIBE_TIMEOUT_MS)
            try {
                val payload = HandoffVectors.BRIEF_QR
                assertTrue(
                    client.bridgeEmit(
                        org.json.JSONObject()
                            .put("cmd", "show_qr")
                            .put("mode", "brief")
                            .put("payload", payload)
                            .put("title", "pockd to mac")
                            .put("expires_sec", 45)
                            .toString(),
                    ).isSuccess,
                )
                val shown = awaitEvent(subscription) { it is DaemonEvent.ShowQr }
                    as DaemonEvent.ShowQr
                assertEquals("brief", shown.mode)
                assertEquals(payload, shown.payload)
                assertEquals("pockd to mac", shown.title)
                assertEquals(45, shown.expiresSeconds)
                val pairKeys = mapOf(
                    HandoffVectors.KID_HEX to HandoffCrypto.fromHex(HandoffVectors.PAIR_KEY_HEX),
                )
                val envelope = HandoffCodec.decodeBriefText(shown.payload, pairKeys)
                assertTrue(envelope.verified)

                assertTrue(
                    "a lowercase base45 payload must be refused",
                    client.bridgeEmit(
                        "{\"cmd\":\"show_qr\",\"mode\":\"brief\"," +
                            "\"payload\":\"PKD1:abcdefghijklmnop\"}",
                    ).isFailure,
                )
                assertTrue(
                    "a pairing payload must never be beamed from the container",
                    client.bridgeEmit(
                        "{\"cmd\":\"show_qr\",\"mode\":\"brief\"," +
                            "\"payload\":\"PKDK1:ABCDEFGHIJKLMNOP\"}",
                    ).isFailure,
                )
            } finally {
                subscription.close()
            }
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

    private fun runGit(repo: Path, vararg arguments: String): String {
        val command = mutableListOf("git", "-C", repo.toAbsolutePath().toString())
        command.addAll(arguments)
        val process = ProcessBuilder(command).redirectErrorStream(true).start()
        val output = process.inputStream.bufferedReader(Charsets.UTF_8).readText()
        assertTrue("git ${arguments.firstOrNull()} did not finish",
            process.waitFor(CLI_BUDGET_MS, TimeUnit.MILLISECONDS))
        assertEquals("git ${arguments.joinToString(" ")} failed: $output", 0, process.exitValue())
        return output
    }

    private fun runHandoffCli(
        binDir: File,
        home: Path,
        repo: Path,
        arguments: List<String>,
    ): Pair<Int, String> {
        val command = mutableListOf("python3", File(binDir, "pockd-handoff").absolutePath)
        command.addAll(arguments)
        val builder = ProcessBuilder(command)
            .directory(repo.toFile())
            .redirectErrorStream(true)
        builder.environment()["HOME"] = home.toAbsolutePath().toString()
        builder.environment()["PATH"] = "/usr/bin:/bin:/usr/local/bin"
        val process = builder.start()
        val output = process.inputStream.bufferedReader(Charsets.UTF_8).readText()
        assertTrue("pockd-handoff did not finish in time",
            process.waitFor(CLI_BUDGET_MS, TimeUnit.MILLISECONDS))
        return process.exitValue() to output
    }

    private fun buildTar(entries: List<Pair<String, ByteArray>>): ByteArray {
        val out = java.io.ByteArrayOutputStream()
        for ((name, body) in entries) {
            val header = ByteArray(512)
            val nameBytes = name.toByteArray(Charsets.UTF_8)
            System.arraycopy(nameBytes, 0, header, 0, nameBytes.size)
            writeTarOctal(header, 100, 8, 0x180L)
            writeTarOctal(header, 108, 8, 0L)
            writeTarOctal(header, 116, 8, 0L)
            writeTarOctal(header, 124, 12, body.size.toLong())
            writeTarOctal(header, 136, 12, 0L)
            header[156] = '0'.code.toByte()
            val magic = "ustar\u000000".toByteArray(Charsets.US_ASCII)
            System.arraycopy(magic, 0, header, 257, minOf(magic.size, 8))
            for (index in 148 until 156) {
                header[index] = ' '.code.toByte()
            }
            var checksum = 0
            for (byte in header) {
                checksum += byte.toInt() and 0xFF
            }
            writeTarOctal(header, 148, 7, checksum.toLong())
            header[155] = ' '.code.toByte()
            out.write(header)
            out.write(body)
            out.write(ByteArray((512 - body.size % 512) % 512))
        }
        out.write(ByteArray(1024))
        return out.toByteArray()
    }

    private fun writeTarOctal(target: ByteArray, offset: Int, width: Int, value: Long) {
        val text = java.lang.Long.toOctalString(value).padStart(width - 1, '0')
        val bytes = text.toByteArray(Charsets.US_ASCII)
        System.arraycopy(bytes, maxOf(0, bytes.size - (width - 1)), target, offset,
            minOf(bytes.size, width - 1))
        target[offset + width - 1] = 0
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
        const val TOKEN = "0123456789abcdef" + "0123456789abcdef" +
            "0123456789abcdef" + "0123456789abcdef"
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
