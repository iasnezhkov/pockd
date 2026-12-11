// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0
package dev.nonbiri.pockd.protocol

import java.io.InputStream
import java.io.OutputStream
import java.net.InetSocketAddress
import java.net.Socket

class HandoffLanException(message: String) : Exception(message)

object HandoffLanClient {
    const val CONNECT_TIMEOUT_MS: Int = 4000
    const val READ_TIMEOUT_MS: Int = 10000
    const val HEADER_CAP_BYTES: Int = 8192
    const val MAX_HEADER_LINES: Int = 48

    fun fetch(pointer: HandoffPointer, connect: (String, Int, Int) -> Socket = ::openSocket):
        ByteArray {
        if (pointer.role != HandoffPointerCodec.ROLE_GET) {
            throw HandoffLanException("this pointer asks the phone to upload, not to download")
        }
        val socket = connect(pointer.ip, pointer.port, CONNECT_TIMEOUT_MS)
        try {
            socket.soTimeout = READ_TIMEOUT_MS
            val request = "GET /h/${pointer.pathToken} HTTP/1.1\r\n" +
                "Host: ${pointer.ip}\r\nAccept: */*\r\nConnection: close\r\n\r\n"
            socket.getOutputStream().write(request.toByteArray(Charsets.US_ASCII))
            socket.getOutputStream().flush()
            return readResponse(socket.getInputStream(), pointer.size)
        } finally {
            runCatching { socket.close() }
        }
    }

    fun upload(
        pointer: HandoffPointer,
        blob: ByteArray,
        connect: (String, Int, Int) -> Socket = ::openSocket,
    ) {
        if (pointer.role != HandoffPointerCodec.ROLE_PUT) {
            throw HandoffLanException("this pointer serves a download, not an upload")
        }
        val socket = connect(pointer.ip, pointer.port, CONNECT_TIMEOUT_MS)
        try {
            socket.soTimeout = READ_TIMEOUT_MS
            val head = "POST /h/${pointer.pathToken} HTTP/1.1\r\nHost: ${pointer.ip}\r\n" +
                "Content-Length: ${blob.size}\r\n" +
                "Content-Type: application/octet-stream\r\nConnection: close\r\n\r\n"
            val output: OutputStream = socket.getOutputStream()
            output.write(head.toByteArray(Charsets.US_ASCII))
            output.write(blob)
            output.flush()
            val status = readStatusAndHeaders(socket.getInputStream()).first
            if (status != 204 && status != 200) {
                throw HandoffLanException("the receiver answered HTTP $status")
            }
        } finally {
            runCatching { socket.close() }
        }
    }

    private fun openSocket(host: String, port: Int, timeoutMs: Int): Socket {
        val socket = Socket()
        try {
            socket.tcpNoDelay = true
            socket.connect(InetSocketAddress(host, port), timeoutMs)
            return socket
        } catch (error: Throwable) {
            runCatching { socket.close() }
            throw error
        }
    }

    internal fun readResponse(input: InputStream, expectedSize: Int): ByteArray {
        val (status, headers) = readStatusAndHeaders(input)
        if (status == 410) {
            throw HandoffLanException("the sender already served this bundle once")
        }
        if (status != 200) {
            throw HandoffLanException("the sender answered HTTP $status")
        }
        if (headers.containsKey("transfer-encoding")) {
            throw HandoffLanException("the sender used a chunked transfer encoding")
        }
        if (headers.containsKey("location")) {
            throw HandoffLanException("the sender tried to redirect the transfer")
        }
        val declared = headers["content-length"]
            ?: throw HandoffLanException("the sender sent no content-length")
        val length = declared.toIntOrNull()
            ?: throw HandoffLanException("the sender sent a malformed content-length")
        if (length != expectedSize) {
            throw HandoffLanException(
                "the sender declared $length bytes instead of $expectedSize",
            )
        }
        val body = ByteArray(length)
        var filled = 0
        while (filled < length) {
            val received = input.read(body, filled, length - filled)
            if (received <= 0) {
                throw HandoffLanException("the transfer ended after $filled of $length bytes")
            }
            filled += received
        }
        if (input.read() >= 0) {
            throw HandoffLanException("the sender sent more bytes than it declared")
        }
        return body
    }

    internal fun readStatusAndHeaders(input: InputStream): Pair<Int, Map<String, String>> {
        var consumed = 0
        val statusLine = readLine(input) { consumed += it }
            ?: throw HandoffLanException("the sender closed the connection without a status line")
        if (!statusLine.startsWith("HTTP/1.1 ") && !statusLine.startsWith("HTTP/1.0 ")) {
            throw HandoffLanException("the sender did not answer with HTTP/1.x")
        }
        val code = statusLine.substring(9).trim().split(' ').firstOrNull()?.toIntOrNull()
            ?: throw HandoffLanException("the sender sent a malformed status line")
        val headers = LinkedHashMap<String, String>()
        var lines = 0
        while (true) {
            if (consumed > HEADER_CAP_BYTES) {
                throw HandoffLanException("the response head exceeds $HEADER_CAP_BYTES bytes")
            }
            val line = readLine(input) { consumed += it }
                ?: throw HandoffLanException("the response head is truncated")
            if (line.isEmpty()) {
                break
            }
            lines += 1
            if (lines > MAX_HEADER_LINES) {
                throw HandoffLanException("the response carries more than $MAX_HEADER_LINES headers")
            }
            val separator = line.indexOf(':')
            if (separator <= 0) {
                throw HandoffLanException("the response has a malformed header line")
            }
            headers[line.substring(0, separator).trim().lowercase()] =
                line.substring(separator + 1).trim()
        }
        return code to headers
    }

    private fun readLine(input: InputStream, counted: (Int) -> Unit): String? {
        val builder = StringBuilder()
        while (true) {
            val value = input.read()
            if (value < 0) {
                return if (builder.isEmpty()) null else builder.toString()
            }
            counted(1)
            if (value == '\n'.code) {
                if (builder.isNotEmpty() && builder.last() == '\r') {
                    builder.setLength(builder.length - 1)
                }
                return builder.toString()
            }
            if (builder.length > HEADER_CAP_BYTES) {
                throw HandoffLanException("a response header line exceeds $HEADER_CAP_BYTES bytes")
            }
            builder.append(value.toChar())
        }
    }
}
