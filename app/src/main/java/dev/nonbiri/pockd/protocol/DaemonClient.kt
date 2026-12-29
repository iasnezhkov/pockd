// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0
package dev.nonbiri.pockd.protocol

import java.io.Closeable
import java.io.File
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.net.InetSocketAddress
import java.net.Socket
import java.net.SocketTimeoutException
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.flow.flowOn
import org.json.JSONObject

sealed class DaemonEndpoint {
    abstract val label: String

    data class Tcp(val host: String = LOOPBACK_HOST, val port: Int = DEFAULT_PORT) : DaemonEndpoint() {
        override val label: String get() = "$host:$port"
    }

    data class UnixSocket(val path: String = DEFAULT_UNIX_PATH) : DaemonEndpoint() {
        override val label: String get() = path
    }

    companion object {
        const val LOOPBACK_HOST: String = "127.0.0.1"
        const val DEFAULT_PORT: Int = 47351
        const val DEFAULT_UNIX_PATH: String = "/dev/socket/pockd"
    }
}

interface DaemonStream : Closeable {
    val input: InputStream
    val output: OutputStream
    fun setReadTimeout(timeoutMs: Int)
}

fun interface StreamFactory {
    fun open(endpoint: DaemonEndpoint, connectTimeoutMs: Int): DaemonStream
}

class TcpStream(private val socket: Socket) : DaemonStream {
    override val input: InputStream = socket.getInputStream()
    override val output: OutputStream = socket.getOutputStream()

    override fun setReadTimeout(timeoutMs: Int) {
        socket.soTimeout = timeoutMs
    }

    override fun close() {
        runCatching { socket.close() }
    }
}

object TcpStreamFactory : StreamFactory {
    override fun open(endpoint: DaemonEndpoint, connectTimeoutMs: Int): DaemonStream {
        val tcp = endpoint as? DaemonEndpoint.Tcp
            ?: throw ProtocolException("tcp factory cannot open ${endpoint.label}")
        val socket = Socket()
        try {
            socket.tcpNoDelay = true
            socket.connect(InetSocketAddress(tcp.host, tcp.port), connectTimeoutMs)
            return TcpStream(socket)
        } catch (error: Throwable) {
            runCatching { socket.close() }
            throw error
        }
    }
}

object LocalSocketStreamFactory : StreamFactory {
    override fun open(endpoint: DaemonEndpoint, connectTimeoutMs: Int): DaemonStream {
        val unix = endpoint as? DaemonEndpoint.UnixSocket
            ?: throw ProtocolException("unix factory cannot open ${endpoint.label}")
        val socket = android.net.LocalSocket()
        try {
            socket.connect(
                android.net.LocalSocketAddress(unix.path, android.net.LocalSocketAddress.Namespace.FILESYSTEM),
            )
            socket.soTimeout = connectTimeoutMs
            return LocalStream(socket)
        } catch (error: Throwable) {
            runCatching { socket.close() }
            throw error
        }
    }

    private class LocalStream(private val socket: android.net.LocalSocket) : DaemonStream {
        override val input: InputStream = socket.inputStream
        override val output: OutputStream = socket.outputStream

        override fun setReadTimeout(timeoutMs: Int) {
            socket.soTimeout = timeoutMs
        }

        override fun close() {
            runCatching { socket.close() }
        }
    }
}

object DefaultStreamFactory : StreamFactory {
    override fun open(endpoint: DaemonEndpoint, connectTimeoutMs: Int): DaemonStream = when (endpoint) {
        is DaemonEndpoint.Tcp -> TcpStreamFactory.open(endpoint, connectTimeoutMs)
        is DaemonEndpoint.UnixSocket -> LocalSocketStreamFactory.open(endpoint, connectTimeoutMs)
    }
}

class ControlConnection(private val stream: DaemonStream) : Closeable {
    private val chunk = ByteArray(8192)
    private var pending = ByteArray(0)

    fun setReadTimeout(timeoutMs: Int) {
        stream.setReadTimeout(timeoutMs)
    }

    fun send(payload: String) {
        writeRaw(payload.toByteArray(Charsets.UTF_8))
    }

    fun writeRaw(bytes: ByteArray) {
        stream.output.write(bytes)
        stream.output.flush()
    }

    fun writeStream(input: InputStream, expectedBytes: Long) {
        val buf = ByteArray(16 * 1024)
        var remaining = expectedBytes
        while (remaining > 0L) {
            val toRead = minOf(buf.size.toLong(), remaining).toInt()
            val n = input.read(buf, 0, toRead)
            if (n <= 0) {
                throw ProtocolException("unexpected end of update binary stream")
            }
            stream.output.write(buf, 0, n)
            remaining -= n.toLong()
        }
        stream.output.flush()
    }

    fun readLine(): String {
        while (true) {
            val newline = pending.indexOf('\n'.code.toByte())
            if (newline >= 0) {
                val line = String(pending, 0, newline, Charsets.UTF_8)
                pending = pending.copyOfRange(newline + 1, pending.size)
                return line.removeSuffix("\r")
            }
            if (pending.size > ProtocolFrames.MAX_CONTROL_LINE) {
                throw ProtocolException("control line exceeds ${ProtocolFrames.MAX_CONTROL_LINE} bytes")
            }
            val received = stream.input.read(chunk)
            if (received <= 0) {
                throw ProtocolException("daemon closed the connection")
            }
            pending += chunk.copyOf(received)
        }
    }

    fun takeRemainder(): ByteArray {
        val out = pending
        pending = ByteArray(0)
        return out
    }

    fun readBytes(target: ByteArray): Int = stream.input.read(target)

    override fun close() {
        runCatching { stream.close() }
    }
}

class DaemonSubscription(private val connection: ControlConnection) : Closeable {
    fun next(): DaemonEvent = ProtocolFrames.parseEvent(connection.readLine())

    override fun close() {
        connection.close()
    }
}

class PtyAttachment(
    private val connection: ControlConnection,
    val session: String,
    pipelined: ByteArray,
) : Closeable {
    private val decoder = FrameDecoder()
    private val chunk = ByteArray(65536)

    init {
        decoder.append(pipelined)
    }

    fun writeFrame(frame: ByteArray) {
        connection.writeRaw(frame)
    }

    fun sendData(bytes: ByteArray) {
        connection.writeRaw(ProtocolFrames.encodeData(bytes))
    }

    fun sendText(text: String) {
        connection.writeRaw(ProtocolFrames.encodeData(text))
    }

    fun sendResize(cols: Int, rows: Int) {
        connection.writeRaw(ProtocolFrames.encodeResize(cols, rows))
    }

    fun sendHeartbeat() {
        connection.writeRaw(ProtocolFrames.encodeHeartbeat())
    }

    fun nextFrame(): PtyFrame? {
        decoder.next()?.let { return it }
        return try {
            val received = connection.readBytes(chunk)
            if (received <= 0) {
                throw ProtocolException("pty stream closed")
            }
            decoder.append(chunk, 0, received)
            decoder.next()
        } catch (timeout: SocketTimeoutException) {
            null
        }
    }

    override fun close() {
        connection.close()
    }
}

sealed class EventStreamItem {
    data class Connected(val endpoint: String) : EventStreamItem()
    data class Received(val event: DaemonEvent) : EventStreamItem()
    data class Disconnected(
        val reason: String,
        val upgradeRequired: Boolean = false,
    ) : EventStreamItem()
}

class DaemonClient(
    val endpoint: DaemonEndpoint,
    private val tokenProvider: () -> String?,
    private val streamFactory: StreamFactory = DefaultStreamFactory,
    private val connectTimeoutMs: Int = CONNECT_TIMEOUT_MS,
    private val readTimeoutMs: Int = READ_TIMEOUT_MS,
) {
    fun ping(): Result<Unit> = runCatching { exchange(null, "PING\n") { expectPong(it) } }

    fun pingWithToken(token: String): Result<Unit> =
        runCatching { exchange(token, "PING\n") { expectPong(it) } }

    fun status(): Result<DaemonStatus> =
        runCatching { exchange(null, "STATUS\n") { ProtocolFrames.parseStatus(it) } }

    fun start(timeoutMs: Int = START_TIMEOUT_MS): Result<DaemonStatus> =
        runCatching { exchange(null, "START\n", timeoutMs) { ProtocolFrames.parseStatus(it) } }

    fun stop(): Result<Unit> =
        runCatching { exchange(null, "STOP\n", STOP_TIMEOUT_MS) { expectOk(it) } }

    fun syncDns(servers: List<String> = emptyList()): Result<Unit> {
        val clean = servers.map { it.trim() }.filter { it.isNotEmpty() }
        if (clean.any { it.contains('\n') || it.contains('\r') || it.any(Char::isWhitespace) }) {
            return Result.failure(ProtocolException("invalid dns server"))
        }
        val line = if (clean.isEmpty()) {
            "SYNC_DNS\n"
        } else {
            "SYNC_DNS ${clean.joinToString(" ")}\n"
        }
        return runCatching { exchange(null, line) { expectOk(it) } }
    }

    fun syncContext(content: String): Result<Unit> = runCatching {
        exchange(null, ProtocolFrames.syncContextLine(content)) { expectOk(it) }
    }

    fun probeKits(): Result<JSONObject> = runCatching {
        exchange(null, ProtocolFrames.probeKitsLine()) { ProtocolFrames.jsonFromOkReply(it) }
    }

    fun containerStats(): Result<ContainerStats> = runCatching {
        exchange(null, ProtocolFrames.containerStatsLine()) { ProtocolFrames.parseContainerStats(it) }
    }

    fun listPorts(): Result<List<ListeningPort>> = runCatching {
        exchange(null, ProtocolFrames.listPortsLine()) { ProtocolFrames.parseListeningPorts(it) }
    }

    fun keepAwake(action: KeepAwakeAction): Result<Boolean> = runCatching {
        exchange(null, ProtocolFrames.keepAwakeLine(action)) { ProtocolFrames.parseKeepAwake(it) }
    }

    fun setSudo(action: KeepAwakeAction): Result<SudoStatus> = runCatching {
        exchange(null, ProtocolFrames.setSudoLine(action)) { ProtocolFrames.parseSetSudo(it) }
    }

    fun usbList(): Result<UsbInventory> = runCatching {
        exchange(null, ProtocolFrames.usbListLine()) { ProtocolFrames.parseUsbInventory(it) }
    }

    fun usbGrant(id: String, fingerprint: String, kind: String, node: String?): Result<UsbGrantResult> =
        runCatching {
            exchange(null, ProtocolFrames.usbGrantLine(id, fingerprint, kind, node)) {
                ProtocolFrames.parseUsbGrant(it)
            }
        }

    fun usbRevoke(id: String?): Result<UsbRevokeResult> = runCatching {
        exchange(null, ProtocolFrames.usbRevokeLine(id)) { ProtocolFrames.parseUsbRevoke(it) }
    }

    fun resizeRootfs(targetMb: Long): Result<ResizeResult> = runCatching {
        exchange(null, ProtocolFrames.resizeRootfsLine(targetMb), RESIZE_TIMEOUT_MS) {
            ProtocolFrames.parseResizeResult(it)
        }
    }

    fun selfUpdate(binaryFile: File, sigBytes: ByteArray): Result<SelfUpdateResult> = runCatching {
        if (!binaryFile.isFile) {
            throw ProtocolException("update binary is missing")
        }
        val binarySize = binaryFile.length()
        val header = ProtocolFrames.selfUpdateLine(binarySize, sigBytes.size)
        connectAuthenticated(null, SELF_UPDATE_TIMEOUT_MS).use { connection ->
            val writeError = try {
                connection.send(header)
                connection.writeRaw(sigBytes)
                binaryFile.inputStream().use { input ->
                    connection.writeStream(input, binarySize)
                }
                null
            } catch (error: IOException) {
                error
            }
            if (writeError != null) {
                val reply = runCatching { connection.readLine() }.getOrNull()
                if (reply != null) {
                    return@use ProtocolFrames.parseSelfUpdateResult(reply)
                }
                throw writeError
            }
            ProtocolFrames.parseSelfUpdateResult(connection.readLine())
        }
    }

    fun handoffWrite(id: String, kind: HandoffKind, body: ByteArray): Result<HandoffWriteResult> =
        runCatching {
            val header = ProtocolFrames.handoffWriteLine(id, kind, body.size)
            connectAuthenticated(null, HANDOFF_TIMEOUT_MS).use { connection ->
                connection.send(header)
                connection.writeRaw(body)
                ProtocolFrames.parseHandoffWriteResult(connection.readLine())
            }
        }

    fun listSessions(): Result<List<SessionInfo>> =
        runCatching { exchange(null, "LIST_SESSIONS\n") { ProtocolFrames.parseSessions(it) } }

    fun killSession(session: String): Result<Unit> = runCatching {
        exchange(null, ProtocolFrames.killSessionLine(session)) { expectOk(it) }
    }

    fun renameSession(oldName: String, newName: String): Result<RenameSessionResult> = runCatching {
        exchange(null, ProtocolFrames.renameSessionLine(oldName, newName)) {
            ProtocolFrames.parseRenameSession(it)
        }
    }

    fun workspaceSnapshot(): Result<WorkspaceSnapshot> = runCatching {
        exchange(null, ProtocolFrames.workspaceSnapshotGetLine(), WORKSPACE_TIMEOUT_MS) {
            ProtocolFrames.parseWorkspaceSnapshot(it)
        }
    }

    fun workspaceSnapshotSave(
        activeTab: String = "",
        tabOrder: List<String> = emptyList(),
        tabColors: Map<String, String>? = null,
    ): Result<WorkspaceSnapshot> = runCatching {
        exchange(
            null,
            ProtocolFrames.workspaceSnapshotSaveLine(activeTab, tabOrder, tabColors),
            WORKSPACE_TIMEOUT_MS,
        ) { ProtocolFrames.parseWorkspaceSnapshot(it) }
    }

    fun workspaceSnapshotClear(): Result<Unit> = runCatching {
        exchange(null, ProtocolFrames.workspaceSnapshotClearLine()) { expectOk(it) }
    }

    fun workspaceRestore(
        scrollback: Boolean = true,
        timeoutMs: Int = WORKSPACE_TIMEOUT_MS,
    ): Result<WorkspaceRestoreResult> = runCatching {
        exchange(
            null,
            ProtocolFrames.workspaceRestoreLine(scrollback),
            timeoutMs,
        ) { ProtocolFrames.parseWorkspaceRestore(it) }
    }

    fun bridgeEmit(request: String): Result<Unit> = runCatching {
        exchange(null, ProtocolFrames.bridgeEmitLine(request)) { expectOk(it) }
    }

    fun bridgeReply(id: String, reply: String): Result<Unit> = runCatching {
        exchange(null, ProtocolFrames.bridgeReplyLine(id, reply)) { expectOk(it) }
    }

    fun bridgeRpcReply(
        id: String,
        status: String,
        code: String = "",
        error: String = "",
        data: JSONObject? = null,
        attestation: JSONObject? = null,
    ): Result<Unit> = runCatching {
        exchange(
            null,
            PhoneControlProtocol.bridgeRpcReplyLine(id, status, code, error, data, attestation),
        ) { expectOk(it) }
    }

    fun pendingRequests(): Result<List<PhoneRpcRequestEvent>> = runCatching {
        exchange(null, PhoneControlProtocol.pendingRequestsLine()) {
            PhoneControlProtocol.parsePendingRequests(it)
        }
    }

    fun phoneStageWrite(
        id: String,
        kind: PhoneStageKind,
        body: ByteArray,
    ): Result<PhoneStageWriteResult> = runCatching {
        val header = PhoneControlProtocol.phoneStageWriteLine(id, kind, body.size)
        connectAuthenticated(null, HANDOFF_TIMEOUT_MS).use { connection ->
            connection.send(header)
            connection.writeRaw(body)
            PhoneControlProtocol.parsePhoneStageWriteResult(connection.readLine())
        }
    }

    fun phoneControlStatus(): Result<PhoneControlStatus> = runCatching {
        exchange(null, PhoneControlProtocol.phoneControlStatusLine()) {
            PhoneControlProtocol.parsePhoneControlStatus(it)
        }
    }

    fun phoneControlEnable(
        enabled: Boolean,
        categories: Set<String>? = null,
    ): Result<PhoneControlStatus> = runCatching {
        exchange(null, PhoneControlProtocol.phoneControlEnableLine(enabled, categories)) {
            PhoneControlProtocol.parsePhoneControlStatus(it)
        }
    }

    fun phoneControlGrantLease(
        categories: Set<String>,
        packages: Set<String>,
        ttlSec: Int = 900,
        maxCalls: Int = 60,
        revokeOnScreenLock: Boolean = true,
        chatScope: JSONObject? = null,
        locationPrecision: String? = null,
    ): Result<PhoneLeaseSummary> = runCatching {
        exchange(
            null,
            PhoneControlProtocol.phoneControlGrantLeaseLine(
                categories = categories,
                packages = packages,
                ttlSec = ttlSec,
                maxCalls = maxCalls,
                revokeOnScreenLock = revokeOnScreenLock,
                chatScope = chatScope,
                locationPrecision = locationPrecision,
            ),
        ) { PhoneControlProtocol.parseLease(ProtocolFrames.jsonFromOkReply(it)) }
    }

    fun phoneControlRevokeLease(id: String?): Result<Unit> = runCatching {
        exchange(null, PhoneControlProtocol.phoneControlRevokeLeaseLine(id)) { expectOk(it) }
    }

    fun phoneControlKill(): Result<PhoneKillResult> = runCatching {
        exchange(null, PhoneControlProtocol.phoneControlKillLine()) {
            PhoneControlProtocol.parseKillResult(it)
        }
    }

    fun phoneControlScreenLock(): Result<Unit> = runCatching {
        exchange(null, PhoneControlProtocol.phoneControlScreenLockLine()) { expectOk(it) }
    }

    fun phoneControlApprovalState(active: Boolean): Result<Unit> = runCatching {
        exchange(null, PhoneControlProtocol.phoneControlApprovalStateLine(active)) { expectOk(it) }
    }

    fun phoneControlAuditTail(limit: Int = 50): Result<PhoneAuditTail> = runCatching {
        exchange(null, PhoneControlProtocol.phoneControlAuditTailLine(limit)) {
            PhoneControlProtocol.parseAuditTail(it)
        }
    }

    fun openSubscription(readTimeout: Int = POLL_TIMEOUT_MS): DaemonSubscription {
        val connection = connectAuthenticated(null, readTimeout)
        try {
            connection.send("SUBSCRIBE\n")
            expectOk(connection.readLine())
            return DaemonSubscription(connection)
        } catch (error: Throwable) {
            connection.close()
            throw error
        }
    }

    fun attach(
        session: String,
        cols: Int,
        rows: Int,
        pipelined: ByteArray = ByteArray(0),
        readTimeout: Int = POLL_TIMEOUT_MS,
    ): PtyAttachment {
        val connection = connectAuthenticated(null, readTimeout)
        try {
            val head = ProtocolFrames.attachLine(session, cols, rows).toByteArray(Charsets.UTF_8)
            connection.writeRaw(head + pipelined)
            expectOk(connection.readLine())
            return PtyAttachment(connection, session, connection.takeRemainder())
        } catch (error: Throwable) {
            connection.close()
            throw error
        }
    }

    fun eventStream(
        idleTimeoutMs: Long = IDLE_TIMEOUT_MS,
        reconnectDelayMs: Long = RECONNECT_DELAY_MS,
    ): Flow<EventStreamItem> = eventStream(
        clientProvider = { this },
        idleTimeoutMs = idleTimeoutMs,
        reconnectDelayMs = reconnectDelayMs,
    )

    fun connectAuthenticated(token: String?, readTimeout: Int = readTimeoutMs): ControlConnection {
        val bearer = TokenStore.normalize(token ?: tokenProvider())
            ?: throw ProtocolException("daemon token is not paired")
        val connection = ControlConnection(streamFactory.open(endpoint, connectTimeoutMs))
        try {
            connection.setReadTimeout(minOf(AUTH_TIMEOUT_MS, readTimeout.coerceAtLeast(500)))
            val clientNonce = ProtocolFrames.generateNonceHex()
            connection.send(ProtocolFrames.authChallengeLine(clientNonce))
            val challengeReply = connection.readLine().trim()
            if (challengeReply.startsWith("ERR")) {
                val reason = challengeReply.removePrefix("ERR").trim()
                if (reason.equals("unauthorized", ignoreCase = true) ||
                    reason.equals("unknown command", ignoreCase = true)
                ) {
                    throw DaemonUpgradeRequiredException(
                        "daemon is older than this app; update pockd via WebUSB or install.sh",
                    )
                }
                throw ProtocolException(reason.ifEmpty { "unauthorized" })
            }
            val (serverNonce, serverProof) = ProtocolFrames.parseChallengeReply(challengeReply)
            val expectedServerProof = ProtocolFrames.hmacSha256Hex(
                bearer,
                "pockd-server-v1:$clientNonce:$serverNonce",
            )
            if (!ProtocolFrames.constantTimeEquals(serverProof, expectedServerProof)) {
                throw ProtocolException("daemon identity verification failed")
            }
            val clientProof = ProtocolFrames.hmacSha256Hex(
                bearer,
                "pockd-client-v1:$clientNonce:$serverNonce",
            )
            connection.send(ProtocolFrames.authProofLine(clientProof))
            val reply = connection.readLine().trim()
            if (reply != "OK") {
                throw ProtocolException(if (reply.startsWith("ERR")) reply.removePrefix("ERR").trim() else reply)
            }
            connection.setReadTimeout(readTimeout)
            return connection
        } catch (error: Throwable) {
            connection.close()
            throw error
        }
    }

    private fun <T> exchange(
        token: String?,
        command: String,
        timeoutMs: Int = readTimeoutMs,
        parse: (String) -> T,
    ): T =
        connectAuthenticated(token, timeoutMs).use { connection ->
            connection.send(command)
            parse(connection.readLine())
        }

    private fun expectOk(reply: String) {
        val trimmed = reply.trim()
        if (trimmed == "OK" || trimmed.startsWith("OK ")) {
            return
        }
        throw ProtocolException(
            if (trimmed.startsWith("ERR")) trimmed.removePrefix("ERR").trim() else "unexpected reply $trimmed",
        )
    }

    private fun expectPong(reply: String) {
        if (reply.trim() != "PONG") {
            throw ProtocolException("daemon did not answer PING")
        }
    }

    companion object {
        const val CONNECT_TIMEOUT_MS: Int = 4000
        const val AUTH_TIMEOUT_MS: Int = 5000
        const val READ_TIMEOUT_MS: Int = 8000
        const val START_TIMEOUT_MS: Int = 90000
        const val STOP_TIMEOUT_MS: Int = 25000
        const val RESIZE_TIMEOUT_MS: Int = 390000
        const val SELF_UPDATE_TIMEOUT_MS: Int = 90000
        const val HANDOFF_TIMEOUT_MS: Int = 30000
        const val WORKSPACE_TIMEOUT_MS: Int = 20000
        const val POLL_TIMEOUT_MS: Int = 5000
        const val IDLE_TIMEOUT_MS: Long = 45000L
        const val RECONNECT_DELAY_MS: Long = 2000L
        const val HEARTBEAT_INTERVAL_MS: Long = 15000L

        fun eventStream(
            clientProvider: () -> DaemonClient,
            idleTimeoutMs: Long = IDLE_TIMEOUT_MS,
            reconnectDelayMs: Long = RECONNECT_DELAY_MS,
        ): Flow<EventStreamItem> = flow {
            while (true) {
                var subscription: DaemonSubscription? = null
                try {
                    val client = clientProvider()
                    val active = client.openSubscription(POLL_TIMEOUT_MS)
                    subscription = active
                    emit(EventStreamItem.Connected(client.endpoint.label))
                    var idleMs = 0L
                    while (true) {
                        val event = try {
                            active.next()
                        } catch (timeout: SocketTimeoutException) {
                            idleMs += POLL_TIMEOUT_MS
                            if (idleMs >= idleTimeoutMs) {
                                throw ProtocolException("no heartbeat for ${idleMs / 1000} seconds")
                            }
                            currentCoroutineContext().ensureActive()
                            continue
                        }
                        idleMs = 0L
                        emit(EventStreamItem.Received(event))
                    }
                } catch (cancelled: CancellationException) {
                    throw cancelled
                } catch (error: Throwable) {
                    emit(
                        EventStreamItem.Disconnected(
                            reason = error.message ?: "event stream failed",
                            upgradeRequired = error is DaemonUpgradeRequiredException,
                        ),
                    )
                } finally {
                    subscription?.close()
                }
                delay(reconnectDelayMs)
            }
        }.flowOn(Dispatchers.IO)
    }
}
