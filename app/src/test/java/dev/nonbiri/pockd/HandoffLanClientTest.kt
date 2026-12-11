// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0
package dev.nonbiri.pockd

import dev.nonbiri.pockd.protocol.HandoffCrypto
import dev.nonbiri.pockd.protocol.HandoffLanClient
import dev.nonbiri.pockd.protocol.HandoffLanException
import dev.nonbiri.pockd.protocol.HandoffPointerCodec
import java.io.ByteArrayInputStream
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class HandoffLanClientTest {
    private val pairKeys = mapOf(
        HandoffVectors.KID_HEX to HandoffCrypto.fromHex(HandoffVectors.PAIR_KEY_HEX),
    )

    @Test
    fun fetchesAServedBundleFromALocalServerSocket() {
        val frame = HandoffCrypto.fromHex(HandoffVectors.BUNDLE_FRAME_HEX)
        val request = AtomicReference<String>()
        withServer({ socket ->
            val line = readRequestLine(socket)
            request.set(line)
            respond(socket, 200, frame)
        }) { port ->
            val pointer = pointerAt(port)
            val blob = HandoffLanClient.fetch(pointer)
            assertArrayEquals(frame, blob)
            assertEquals(
                "GET /h/${HandoffVectors.PATH_TOKEN} HTTP/1.1",
                request.get(),
            )
            val tar = HandoffPointerCodec.openServedBundle(blob, pointer)
            assertEquals(HandoffVectors.BUNDLE_TAR_LENGTH, tar.size)
        }
    }

    @Test
    fun aBurnedUrlIsReportedClearly() {
        withServer({ socket ->
            readRequestLine(socket)
            respond(socket, 410, ByteArray(0))
        }) { port ->
            val error = assertThrows(HandoffLanException::class.java) {
                HandoffLanClient.fetch(pointerAt(port))
            }
            assertTrue(error.message!!.contains("already served"))
        }
    }

    @Test
    fun aWrongContentLengthIsRefused() {
        val frame = HandoffCrypto.fromHex(HandoffVectors.BUNDLE_FRAME_HEX)
        withServer({ socket ->
            readRequestLine(socket)
            socket.getOutputStream().write(
                ("HTTP/1.1 200 OK\r\nContent-Length: ${frame.size - 1}\r\n" +
                    "Connection: close\r\n\r\n").toByteArray(Charsets.US_ASCII),
            )
            socket.getOutputStream().write(frame.copyOf(frame.size - 1))
            socket.getOutputStream().flush()
        }) { port ->
            assertThrows(HandoffLanException::class.java) {
                HandoffLanClient.fetch(pointerAt(port))
            }
        }
    }

    @Test
    fun uploadsToAPutPointer() {
        val received = AtomicReference<String>()
        withServer({ socket ->
            received.set(readRequestLine(socket))
            socket.getOutputStream().write(
                "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    .toByteArray(Charsets.US_ASCII),
            )
            socket.getOutputStream().flush()
        }) { port ->
            val pointer = pointerAt(port, role = HandoffPointerCodec.ROLE_PUT)
            HandoffLanClient.upload(pointer, byteArrayOf(1, 2, 3))
            assertEquals("POST /h/${HandoffVectors.PATH_TOKEN} HTTP/1.1", received.get())
        }
    }

    @Test
    fun aGetPointerIsNeverUploadedToAndViceVersa() {
        val get = HandoffPointerCodec.parse(HandoffVectors.POINTER, pairKeys)
        assertThrows(HandoffLanException::class.java) {
            HandoffLanClient.upload(get, byteArrayOf(1))
        }
        val put = HandoffPointerCodec.parse(
            HandoffVectors.POINTER.replace("r=get", "r=put").substringBefore("&kid="),
            emptyMap(),
        )
        assertThrows(HandoffLanException::class.java) { HandoffLanClient.fetch(put) }
    }

    @Test
    fun statusLineVariantsAreParsed() {
        assertEquals(200, parseHead("HTTP/1.1 200 OK\r\n\r\n").first)
        assertEquals(200, parseHead("HTTP/1.0 200 OK\r\n\r\n").first)
        assertEquals(404, parseHead("HTTP/1.1 404 Not Found\r\n\r\n").first)
        assertEquals("close", parseHead("HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n")
            .second["connection"])
        assertThrows(HandoffLanException::class.java) { parseHead("ICY 200 OK\r\n\r\n") }
        assertThrows(HandoffLanException::class.java) { parseHead("HTTP/1.1 OK\r\n\r\n") }
        assertThrows(HandoffLanException::class.java) { parseHead("") }
        assertThrows(HandoffLanException::class.java) { parseHead("HTTP/1.1 200 OK\r\nbad\r\n\r\n") }
    }

    @Test
    fun chunkedEncodingAndRedirectsAreRefused() {
        assertThrows(HandoffLanException::class.java) {
            readBody("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n", 4)
        }
        assertThrows(HandoffLanException::class.java) {
            readBody("HTTP/1.1 302 Found\r\nLocation: http://evil.invalid\r\n" +
                "Content-Length: 4\r\n\r\nabcd", 4)
        }
        assertThrows(HandoffLanException::class.java) {
            readBody("HTTP/1.1 200 OK\r\n\r\nabcd", 4)
        }
    }

    @Test
    fun aHeaderFloodIsRefusedAtTheCap() {
        val flood = StringBuilder("HTTP/1.1 200 OK\r\n")
        for (index in 0 until HandoffLanClient.MAX_HEADER_LINES + 2) {
            flood.append("X-Pad-$index: 1\r\n")
        }
        flood.append("Content-Length: 1\r\n\r\nz")
        assertThrows(HandoffLanException::class.java) { readBody(flood.toString(), 1) }
        val long = "HTTP/1.1 200 OK\r\nX-Pad: " + "a".repeat(HandoffLanClient.HEADER_CAP_BYTES + 8) +
            "\r\nContent-Length: 1\r\n\r\nz"
        assertThrows(HandoffLanException::class.java) { readBody(long, 1) }
    }

    @Test
    fun aShortOrLongBodyIsRefused() {
        assertThrows(HandoffLanException::class.java) {
            readBody("HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nab", 4)
        }
        assertThrows(HandoffLanException::class.java) {
            readBody("HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nabcdef", 4)
        }
        assertArrayEquals(
            "abcd".toByteArray(Charsets.US_ASCII),
            readBody("HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nabcd", 4),
        )
    }

    private fun parseHead(text: String): Pair<Int, Map<String, String>> =
        HandoffLanClient.readStatusAndHeaders(
            ByteArrayInputStream(text.toByteArray(Charsets.US_ASCII)),
        )

    private fun readBody(text: String, expected: Int): ByteArray =
        HandoffLanClient.readResponse(
            ByteArrayInputStream(text.toByteArray(Charsets.US_ASCII)),
            expected,
        )

    private fun pointerAt(port: Int, role: String = HandoffPointerCodec.ROLE_GET) =
        HandoffPointerCodec.parse(
            HandoffVectors.POINTER
                .replace("r=get", "r=$role")
                .replace("ip=192.168.1.42", "ip=127.0.0.1")
                .replace("port=49173", "port=$port"),
            emptyMap(),
            allowLoopbackForTest = true,
        )

    private fun readRequestLine(socket: Socket): String {
        val input = socket.getInputStream()
        val builder = StringBuilder()
        while (true) {
            val value = input.read()
            if (value < 0 || value == '\n'.code) {
                break
            }
            if (value != '\r'.code) {
                builder.append(value.toChar())
            }
        }
        while (true) {
            val line = StringBuilder()
            while (true) {
                val value = input.read()
                if (value < 0 || value == '\n'.code) {
                    break
                }
                if (value != '\r'.code) {
                    line.append(value.toChar())
                }
            }
            if (line.isEmpty()) {
                break
            }
        }
        return builder.toString()
    }

    private fun respond(socket: Socket, status: Int, body: ByteArray) {
        val reason = if (status == 200) "OK" else "Gone"
        socket.getOutputStream().write(
            ("HTTP/1.1 $status $reason\r\nContent-Length: ${body.size}\r\n" +
                "Connection: close\r\n\r\n").toByteArray(Charsets.US_ASCII),
        )
        socket.getOutputStream().write(body)
        socket.getOutputStream().flush()
    }

    private fun withServer(handler: (Socket) -> Unit, body: (Int) -> Unit) {
        val server = ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))
        val worker = Thread {
            runCatching {
                server.accept().use { socket ->
                    socket.soTimeout = 5000
                    handler(socket)
                }
            }
        }
        worker.isDaemon = true
        worker.start()
        try {
            body(server.localPort)
        } finally {
            runCatching { server.close() }
            worker.join(TimeUnit.SECONDS.toMillis(5))
        }
    }
}
