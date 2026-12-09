// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0
package dev.nonbiri.pockd.protocol

import org.json.JSONObject

class ProtocolException(message: String) : Exception(message)

class PtyFrame(val type: Int, val payload: ByteArray) {
    fun text(): String = String(payload, Charsets.UTF_8)

    fun resizeCols(): Int {
        require(payload.size == 4) { "resize payload must be 4 bytes" }
        return ((payload[0].toInt() and 0xFF) shl 8) or (payload[1].toInt() and 0xFF)
    }

    fun resizeRows(): Int {
        require(payload.size == 4) { "resize payload must be 4 bytes" }
        return ((payload[2].toInt() and 0xFF) shl 8) or (payload[3].toInt() and 0xFF)
    }

    fun exitCode(): Int {
        require(payload.size == 4) { "exit payload must be 4 bytes" }
        return ((payload[0].toInt() and 0xFF) shl 24) or
            ((payload[1].toInt() and 0xFF) shl 16) or
            ((payload[2].toInt() and 0xFF) shl 8) or
            (payload[3].toInt() and 0xFF)
    }
}

data class DaemonStatus(
    val state: String,
    val distro: String,
    val rootfs: String,
    val keepAwake: Boolean,
    val sessions: List<String>,
    val pid: Long,
    val uptimeSeconds: Long,
    val version: String = "",
    val allowSudo: Boolean = true,
    val activeAllowSudo: Boolean = true,
    val pivotRoot: Boolean = false,
    val uid: Long = 6500L,
) {
    val isRunning: Boolean get() = state == STATE_RUNNING || state == STATE_HOST_PTY

    companion object {
        const val STATE_STOPPED: String = "stopped"
        const val STATE_STARTING: String = "starting"
        const val STATE_RUNNING: String = "running"
        const val STATE_STOPPING: String = "stopping"
        const val STATE_HOST_PTY: String = "host-pty"

        val UNKNOWN: DaemonStatus = DaemonStatus(
            state = STATE_STOPPED,
            distro = "",
            rootfs = "",
            keepAwake = false,
            sessions = emptyList(),
            pid = 0L,
            uptimeSeconds = 0L,
        )
    }
}

data class SudoStatus(val allowSudo: Boolean, val restartRequired: Boolean)

data class SessionInfo(val name: String, val clients: Int, val cols: Int, val rows: Int)

sealed class DaemonEvent {
    abstract val timestamp: Long

    data class OpenUrl(val url: String, override val timestamp: Long) : DaemonEvent()

    data class Notify(
        val title: String,
        val body: String,
        val url: String?,
        val tag: String?,
        override val timestamp: Long,
    ) : DaemonEvent()

    data class Ask(
        val id: String,
        val title: String,
        val body: String,
        val choices: List<String>,
        val allowText: Boolean,
        val timeoutSeconds: Int,
        val tag: String?,
        override val timestamp: Long,
    ) : DaemonEvent()

    data class AskClosed(
        val id: String,
        val reason: String,
        override val timestamp: Long,
    ) : DaemonEvent()

    data class KeepAwake(val keepAwake: Boolean, override val timestamp: Long) : DaemonEvent()

    data class State(val state: String, override val timestamp: Long) : DaemonEvent()

    data class Ping(override val timestamp: Long) : DaemonEvent()

    data class FocusApp(override val timestamp: Long) : DaemonEvent()

    data class Unsupported(val name: String, override val timestamp: Long) : DaemonEvent()
}

enum class KeepAwakeAction(val wire: String) {
    ON("on"),
    OFF("off"),
    STATUS("status"),
}

object ProtocolFrames {
    const val TYPE_DATA: Int = 0x01
    const val TYPE_RESIZE: Int = 0x02
    const val TYPE_HEARTBEAT: Int = 0x03
    const val TYPE_EXIT: Int = 0x04
    const val TYPE_ERROR: Int = 0x05

    const val HEADER_SIZE: Int = 5
    const val MAX_PAYLOAD: Int = 1048576
    const val MAX_CONTROL_LINE: Int = 65536
    const val MAX_TERMINAL_COLS: Int = 1000
    const val MAX_TERMINAL_ROWS: Int = 1000
    const val MAX_SESSION_NAME: Int = 32

    const val EVENT_OPEN_URL: String = "open_url"
    const val EVENT_NOTIFY: String = "notify"
    const val EVENT_ASK: String = "ask"
    const val EVENT_ASK_CLOSED: String = "ask_closed"
    const val EVENT_KEEP_AWAKE: String = "keep_awake"
    const val EVENT_STATE: String = "state"
    const val EVENT_PING: String = "ping"
    const val EVENT_FOCUS_APP: String = "focus_app"

    const val MAX_TITLE_BYTES: Int = 120
    const val MAX_BODY_BYTES: Int = 500
    const val MAX_TAG_BYTES: Int = 64
    const val MAX_CHOICES: Int = 3
    const val MAX_CHOICE_BYTES: Int = 40
    const val MAX_REPLY_BYTES: Int = 500
    const val MAX_CONTEXT_BYTES: Int = 20000

    private val SESSION_EXTRA = charArrayOf('.', '_', '-')
    private val TAG_EXTRA = charArrayOf('.', '_', '-', ':')

    fun encode(type: Int, payload: ByteArray): ByteArray {
        if (payload.size > MAX_PAYLOAD) {
            throw ProtocolException("frame payload exceeds $MAX_PAYLOAD bytes")
        }
        if (type < TYPE_DATA || type > TYPE_ERROR) {
            throw ProtocolException("unknown frame type $type")
        }
        val out = ByteArray(HEADER_SIZE + payload.size)
        out[0] = type.toByte()
        writeBigEndian32(out, 1, payload.size)
        payload.copyInto(out, HEADER_SIZE)
        return out
    }

    fun encodeData(payload: ByteArray): ByteArray = encode(TYPE_DATA, payload)

    fun encodeData(text: String): ByteArray = encode(TYPE_DATA, text.toByteArray(Charsets.UTF_8))

    fun encodeHeartbeat(): ByteArray = encode(TYPE_HEARTBEAT, ByteArray(0))

    fun encodeResize(cols: Int, rows: Int): ByteArray {
        if (cols < 1 || cols > MAX_TERMINAL_COLS) {
            throw ProtocolException("invalid cols $cols")
        }
        if (rows < 1 || rows > MAX_TERMINAL_ROWS) {
            throw ProtocolException("invalid rows $rows")
        }
        val payload = ByteArray(4)
        payload[0] = ((cols shr 8) and 0xFF).toByte()
        payload[1] = (cols and 0xFF).toByte()
        payload[2] = ((rows shr 8) and 0xFF).toByte()
        payload[3] = (rows and 0xFF).toByte()
        return encode(TYPE_RESIZE, payload)
    }

    fun encodeExit(code: Int): ByteArray {
        val payload = ByteArray(4)
        writeBigEndian32(payload, 0, code)
        return encode(TYPE_EXIT, payload)
    }

    fun encodeError(message: String): ByteArray =
        encode(TYPE_ERROR, message.toByteArray(Charsets.UTF_8))

    fun isValidType(type: Int): Boolean = type in TYPE_DATA..TYPE_ERROR

    fun isValidSessionName(name: String): Boolean {
        if (name.isEmpty() || name.length > MAX_SESSION_NAME) {
            return false
        }
        if (name[0] == '-' || name[0] == '.') {
            return false
        }
        return name.all { symbol ->
            symbol in 'A'..'Z' || symbol in 'a'..'z' || symbol in '0'..'9' ||
                SESSION_EXTRA.contains(symbol)
        }
    }

    fun isValidTag(tag: String): Boolean {
        val bytes = tag.toByteArray(Charsets.UTF_8).size
        if (bytes < 1 || bytes > MAX_TAG_BYTES) {
            return false
        }
        return tag.all { symbol ->
            symbol in 'A'..'Z' || symbol in 'a'..'z' || symbol in '0'..'9' ||
                TAG_EXTRA.contains(symbol)
        }
    }

    fun isValidTitle(title: String): Boolean {
        val bytes = title.toByteArray(Charsets.UTF_8).size
        if (bytes < 1 || bytes > MAX_TITLE_BYTES) {
            return false
        }
        return title.none { it.code < 0x20 || it.code == 0x7F }
    }

    fun isValidBody(body: String): Boolean {
        if (body.toByteArray(Charsets.UTF_8).size > MAX_BODY_BYTES) {
            return false
        }
        return body.none { (it.code < 0x20 && it != '\n') || it.code == 0x7F }
    }

    fun isValidChoice(choice: String): Boolean {
        val bytes = choice.toByteArray(Charsets.UTF_8).size
        if (bytes < 1 || bytes > MAX_CHOICE_BYTES) {
            return false
        }
        return choice.none { it.code < 0x20 || it.code == 0x7F }
    }

    fun isValidReply(reply: String): Boolean {
        val bytes = reply.toByteArray(Charsets.UTF_8).size
        if (bytes < 1 || bytes > MAX_REPLY_BYTES) {
            return false
        }
        return reply.none { (it.code < 0x20 && it != '\n') || it.code == 0x7F }
    }

    fun isValidContext(content: String): Boolean {
        if (content.toByteArray(Charsets.UTF_8).size > MAX_CONTEXT_BYTES) {
            return false
        }
        return content.none {
            (it.code < 0x20 && it != '\n' && it != '\r' && it != '\t') || it.code == 0x7F
        }
    }

    fun authLine(token: String): String = "AUTH ${token.trim().lowercase()}\n"

    fun attachLine(session: String, cols: Int, rows: Int): String {
        if (!isValidSessionName(session)) {
            throw ProtocolException("invalid session name")
        }
        if (cols < 1 || cols > MAX_TERMINAL_COLS) {
            throw ProtocolException("invalid cols $cols")
        }
        if (rows < 1 || rows > MAX_TERMINAL_ROWS) {
            throw ProtocolException("invalid rows $rows")
        }
        return "ATTACH $session $cols $rows\n"
    }

    fun killSessionLine(session: String): String {
        if (!isValidSessionName(session)) {
            throw ProtocolException("invalid session name")
        }
        return "KILL_SESSION $session\n"
    }

    fun keepAwakeLine(action: KeepAwakeAction): String = "KEEP_AWAKE ${action.wire}\n"

    fun bridgeEmitLine(request: String): String = "BRIDGE_EMIT $request\n"

    fun bridgeReplyLine(id: String, reply: String): String {
        if (!isValidTag(id)) {
            throw ProtocolException("invalid ask id")
        }
        if (!isValidReply(reply)) {
            throw ProtocolException("invalid reply")
        }
        val payload = JSONObject().put("id", id).put("reply", reply).toString()
        return "BRIDGE_REPLY $payload\n"
    }

    fun syncContextLine(content: String): String {
        if (!isValidContext(content)) {
            throw ProtocolException("invalid agent context")
        }
        val payload = JSONObject().put("content", content).toString()
        return "SYNC_CONTEXT $payload\n"
    }

    fun bridgeOpenUrl(url: String): String {
        if (!UrlPolicy.isAllowed(url)) {
            throw ProtocolException("url scheme must be http or https")
        }
        return JSONObject().put("cmd", EVENT_OPEN_URL).put("url", url).toString()
    }

    fun bridgeNotify(title: String, body: String?, url: String?, tag: String?): String {
        if (!isValidTitle(title)) {
            throw ProtocolException("invalid title")
        }
        val payload = JSONObject().put("cmd", EVENT_NOTIFY).put("title", title)
        if (body != null) {
            if (!isValidBody(body)) {
                throw ProtocolException("invalid body")
            }
            payload.put("body", body)
        }
        if (url != null) {
            if (!UrlPolicy.isAllowed(url)) {
                throw ProtocolException("url scheme must be http or https")
            }
            payload.put("url", url)
        }
        if (tag != null) {
            if (!isValidTag(tag)) {
                throw ProtocolException("invalid tag")
            }
            payload.put("tag", tag)
        }
        return payload.toString()
    }

    fun bridgeKeepAwake(action: KeepAwakeAction): String =
        JSONObject().put("cmd", EVENT_KEEP_AWAKE).put("action", action.wire).toString()

    fun parseStatus(reply: String): DaemonStatus {
        val json = jsonFromOkReply(reply)
        val names = mutableListOf<String>()
        val array = json.optJSONArray("sessions")
        if (array != null) {
            for (index in 0 until array.length()) {
                names.add(array.optString(index, ""))
            }
        }
        return DaemonStatus(
            state = json.optString("state", DaemonStatus.STATE_STOPPED),
            distro = json.optString("distro", ""),
            rootfs = json.optString("rootfs", ""),
            keepAwake = json.optBoolean("keep_awake", false),
            sessions = names.filter { it.isNotEmpty() },
            pid = json.optLong("pid", 0L),
            uptimeSeconds = json.optLong("uptime_sec", 0L),
            version = json.optString("version", ""),
            allowSudo = json.optBoolean("allow_sudo", true),
            activeAllowSudo = json.optBoolean("active_allow_sudo", json.optBoolean("allow_sudo", true)),
            pivotRoot = json.optBoolean("pivot_root", false),
            uid = json.optLong("uid", 6500L),
        )
    }

    fun setSudoLine(action: KeepAwakeAction): String = "SET_SUDO ${action.wire}\n"

    fun parseSetSudo(reply: String): SudoStatus {
        val json = jsonFromOkReply(reply)
        return SudoStatus(
            allowSudo = json.optBoolean("allow_sudo", true),
            restartRequired = json.optBoolean("restart_required", false),
        )
    }

    fun parseSessions(reply: String): List<SessionInfo> {
        val json = jsonFromOkReply(reply)
        val array = json.optJSONArray("sessions") ?: return emptyList()
        val out = mutableListOf<SessionInfo>()
        for (index in 0 until array.length()) {
            val entry = array.optJSONObject(index) ?: continue
            val name = entry.optString("name", "")
            if (name.isEmpty()) {
                continue
            }
            out.add(
                SessionInfo(
                    name = name,
                    clients = entry.optInt("clients", 0),
                    cols = entry.optInt("cols", 0),
                    rows = entry.optInt("rows", 0),
                ),
            )
        }
        return out
    }

    fun parseKeepAwake(reply: String): Boolean = jsonFromOkReply(reply).optBoolean("keep_awake", false)

    fun parseEvent(line: String): DaemonEvent {
        val trimmed = line.trim()
        if (trimmed.isEmpty()) {
            throw ProtocolException("empty event line")
        }
        val json = runCatching { JSONObject(trimmed) }.getOrElse {
            throw ProtocolException("event is not a json object")
        }
        val timestamp = json.optLong("ts", 0L)
        return when (val name = json.optString("event", "")) {
            EVENT_OPEN_URL -> {
                val url = json.optString("url", "")
                if (!UrlPolicy.isAllowed(url)) {
                    throw ProtocolException("open_url carries a rejected url")
                }
                DaemonEvent.OpenUrl(url, timestamp)
            }

            EVENT_NOTIFY -> DaemonEvent.Notify(
                title = json.optString("title", ""),
                body = json.optString("body", ""),
                url = UrlPolicy.sanitize(json.optString("url", "").takeIf { it.isNotEmpty() }),
                tag = json.optString("tag", "").takeIf { it.isNotEmpty() && isValidTag(it) },
                timestamp = timestamp,
            )

            EVENT_ASK -> {
                val id = json.optString("id", "")
                if (!isValidTag(id)) {
                    throw ProtocolException("ask carries an invalid id")
                }
                val parsedChoices = mutableListOf<String>()
                val array = json.optJSONArray("choices")
                if (array != null) {
                    for (index in 0 until array.length()) {
                        if (parsedChoices.size >= MAX_CHOICES) {
                            break
                        }
                        val item = array.optString(index, "")
                        if (isValidChoice(item)) {
                            parsedChoices.add(item)
                        }
                    }
                }
                DaemonEvent.Ask(
                    id = id,
                    title = json.optString("title", ""),
                    body = json.optString("body", ""),
                    choices = parsedChoices,
                    allowText = json.optBoolean("allow_text", true),
                    timeoutSeconds = json.optInt("timeout_sec", 300).coerceIn(1, 3600),
                    tag = json.optString("tag", "").takeIf { it.isNotEmpty() && isValidTag(it) },
                    timestamp = timestamp,
                )
            }

            EVENT_ASK_CLOSED -> {
                val id = json.optString("id", "")
                if (!isValidTag(id)) {
                    throw ProtocolException("ask_closed carries an invalid id")
                }
                DaemonEvent.AskClosed(
                    id = id,
                    reason = json.optString("reason", ""),
                    timestamp = timestamp,
                )
            }

            EVENT_KEEP_AWAKE -> DaemonEvent.KeepAwake(json.optBoolean("keep_awake", false), timestamp)

            EVENT_STATE -> DaemonEvent.State(
                json.optString("state", DaemonStatus.STATE_STOPPED),
                timestamp,
            )

            EVENT_PING -> DaemonEvent.Ping(timestamp)

            EVENT_FOCUS_APP -> DaemonEvent.FocusApp(timestamp)

            else -> DaemonEvent.Unsupported(name, timestamp)
        }
    }

    fun jsonFromOkReply(reply: String): JSONObject {
        val trimmed = reply.trim()
        if (trimmed.startsWith("ERR")) {
            throw ProtocolException(trimmed.removePrefix("ERR").trim().ifEmpty { "daemon error" })
        }
        if (!trimmed.startsWith("OK")) {
            throw ProtocolException("unexpected daemon reply")
        }
        val body = trimmed.removePrefix("OK").trim()
        if (body.isEmpty()) {
            throw ProtocolException("daemon reply carries no json")
        }
        return runCatching { JSONObject(body) }.getOrElse {
            throw ProtocolException("daemon reply is not a json object")
        }
    }

    private fun writeBigEndian32(target: ByteArray, offset: Int, value: Int) {
        target[offset] = ((value shr 24) and 0xFF).toByte()
        target[offset + 1] = ((value shr 16) and 0xFF).toByte()
        target[offset + 2] = ((value shr 8) and 0xFF).toByte()
        target[offset + 3] = (value and 0xFF).toByte()
    }
}

class FrameDecoder(private val capacity: Int = ProtocolFrames.HEADER_SIZE + ProtocolFrames.MAX_PAYLOAD) {
    private var buffer = ByteArray(8192)
    private var size = 0

    val buffered: Int get() = size

    fun append(chunk: ByteArray, offset: Int = 0, length: Int = chunk.size) {
        if (length <= 0) {
            return
        }
        if (size + length > capacity) {
            throw ProtocolException("frame buffer overflow")
        }
        if (size + length > buffer.size) {
            var grown = buffer.size
            while (grown < size + length) {
                grown *= 2
            }
            buffer = buffer.copyOf(grown)
        }
        chunk.copyInto(buffer, size, offset, offset + length)
        size += length
    }

    fun next(): PtyFrame? {
        if (size < ProtocolFrames.HEADER_SIZE) {
            return null
        }
        val type = buffer[0].toInt() and 0xFF
        if (!ProtocolFrames.isValidType(type)) {
            throw ProtocolException("malformed frame")
        }
        val length = ((buffer[1].toInt() and 0xFF) shl 24) or
            ((buffer[2].toInt() and 0xFF) shl 16) or
            ((buffer[3].toInt() and 0xFF) shl 8) or
            (buffer[4].toInt() and 0xFF)
        if (length < 0 || length > ProtocolFrames.MAX_PAYLOAD) {
            throw ProtocolException("malformed frame")
        }
        val total = ProtocolFrames.HEADER_SIZE + length
        if (size < total) {
            return null
        }
        val payload = buffer.copyOfRange(ProtocolFrames.HEADER_SIZE, total)
        buffer.copyInto(buffer, 0, total, size)
        size -= total
        return PtyFrame(type, payload)
    }

    fun reset() {
        size = 0
    }
}
