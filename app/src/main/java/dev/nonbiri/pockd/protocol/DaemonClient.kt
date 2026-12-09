// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0
package dev.nonbiri.pockd.protocol

import java.io.Closeable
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
        socket.tcpNoDelay = true
        socket.connect(InetSocketAddress(tcp.host, tcp.port), connectTimeoutMs)
        return TcpStream(socket)
    }
}

object LocalSocketStreamFactory : StreamFactory {
    override fun open(endpoint: DaemonEndpoint, connectTimeoutMs: Int): DaemonStream {
        val unix = endpoint as? DaemonEndpoint.UnixSocket
            ?: throw ProtocolException("unix factory cannot open ${endpoint.label}")
        val socket = android.net.LocalSocket()
        socket.connect(
            android.net.LocalSocketAddress(unix.path, android.net.LocalSocketAddress.Namespace.FILESYSTEM),
        )
        socket.soTimeout = connectTimeoutMs
        return LocalStream(socket)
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
        runCatching { connection.writeRaw(ProtocolFrames.encodeExit(0)) }
        connection.close()
    }
}

sealed class EventStreamItem {
    data class Connected(val endpoint: String) : EventStreamItem()
    data class Received(val event: DaemonEvent) : EventStreamItem()
    data class Disconnected(val reason: String) : EventStreamItem()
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

    fun start(): Result<DaemonStatus> =
        runCatching { exchange(null, "START\n") { ProtocolFrames.parseStatus(it) } }

    fun stop(): Result<Unit> = runCatching { exchange(null, "STOP\n") { expectOk(it) } }

    fun syncDns(servers: List<String> = emptyList()): Result<Unit> {
        val line = if (servers.isEmpty()) {
            "SYNC_DNS\n"
        } else {
            "SYNC_DNS ${servers.joinToString(" ")}\n"
        }
        return runCatching { exchange(null, line) { expectOk(it) } }
    }

    fun syncContext(content: String): Result<Unit> = runCatching {
        exchange(null, ProtocolFrames.syncContextLine(content)) { expectOk(it) }
    }

    fun keepAwake(action: KeepAwakeAction): Result<Boolean> = runCatching {
        exchange(null, ProtocolFrames.keepAwakeLine(action)) { ProtocolFrames.parseKeepAwake(it) }
    }

    fun setSudo(action: KeepAwakeAction): Result<SudoStatus> = runCatching {
        exchange(null, ProtocolFrames.setSudoLine(action)) { ProtocolFrames.parseSetSudo(it) }
    }

    fun listSessions(): Result<List<SessionInfo>> =
        runCatching { exchange(null, "LIST_SESSIONS\n") { ProtocolFrames.parseSessions(it) } }

    fun killSession(session: String): Result<Unit> = runCatching {
        exchange(null, ProtocolFrames.killSessionLine(session)) { expectOk(it) }
    }

    fun bridgeEmit(request: String): Result<Unit> = runCatching {
        exchange(null, ProtocolFrames.bridgeEmitLine(request)) { expectOk(it) }
    }

    fun bridgeReply(id: String, reply: String): Result<Unit> = runCatching {
        exchange(null, ProtocolFrames.bridgeReplyLine(id, reply)) { expectOk(it) }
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
    ): Flow<EventStreamItem> = flow {
        while (true) {
            var subscription: DaemonSubscription? = null
            try {
                val active = openSubscription(POLL_TIMEOUT_MS)
                subscription = active
                emit(EventStreamItem.Connected(endpoint.label))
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
                emit(EventStreamItem.Disconnected(error.message ?: "event stream failed"))
            } finally {
                subscription?.close()
            }
            delay(reconnectDelayMs)
        }
    }.flowOn(Dispatchers.IO)

    fun connectAuthenticated(token: String?, readTimeout: Int = readTimeoutMs): ControlConnection {
        val bearer = TokenStore.normalize(token ?: tokenProvider())
            ?: throw ProtocolException("daemon token is not paired")
        val connection = ControlConnection(streamFactory.open(endpoint, connectTimeoutMs))
        try {
            connection.setReadTimeout(readTimeout)
            connection.send(ProtocolFrames.authLine(bearer))
            val reply = connection.readLine().trim()
            if (reply != "OK") {
                throw ProtocolException(if (reply.startsWith("ERR")) reply.removePrefix("ERR").trim() else reply)
            }
            return connection
        } catch (error: Throwable) {
            connection.close()
            throw error
        }
    }

    private fun <T> exchange(token: String?, command: String, parse: (String) -> T): T =
        connectAuthenticated(token).use { connection ->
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
        const val READ_TIMEOUT_MS: Int = 8000
        const val POLL_TIMEOUT_MS: Int = 5000
        const val IDLE_TIMEOUT_MS: Long = 45000L
        const val RECONNECT_DELAY_MS: Long = 2000L
        const val HEARTBEAT_INTERVAL_MS: Long = 15000L
    }
}
