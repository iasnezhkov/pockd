// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0
package dev.nonbiri.pockd.protocol

import java.security.SecureRandom
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec
import org.json.JSONObject

open class ProtocolException(message: String) : Exception(message)

class DaemonUpgradeRequiredException(message: String) : ProtocolException(message)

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
    val fsckStatus: String = "none",
    val fsckMessage: String = "",
    val rootfsImageBytes: Long = 0L,
    val rootfsTotalBytes: Long = 0L,
    val rootfsUsedBytes: Long = -1L,
    val rootfsFreeBytes: Long = -1L,
    val dataFreeBytes: Long = -1L,
    val selfUpdateSupported: Boolean = false,
    val directIo: Boolean = false,
    val pidNs: Boolean = false,
    val usbSupported: Boolean = false,
    val usbPolicy: String = UsbInventory.POLICY_OFF,
    val usbGrants: Int = 0,
    val usbRevision: Long = 0L,
    val usbUevents: Boolean = false,
    val workspaceTabs: Int = 0,
    val phoneControlEnabled: Boolean = false,
    val phoneLeases: Int = 0,
    val phonePendingRpcs: Int = 0,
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

data class SudoStatus(
    val allowSudo: Boolean,
    val restartRequired: Boolean,
    val activeAllowSudo: Boolean = allowSudo,
)

data class ResizeResult(
    val rootfsImageBytes: Long = 0L,
    val rootfsTotalBytes: Long,
    val rootfsUsedBytes: Long,
    val rootfsFreeBytes: Long,
    val dataFreeBytes: Long,
)

data class SelfUpdateResult(
    val version: String,
    val restarting: Boolean,
)

data class SessionInfo(
    val name: String,
    val clients: Int,
    val cols: Int,
    val rows: Int,
    val activityEpochSeconds: Long = 0L,
)

data class UsbTtySummary(
    val name: String,
    val major: Int,
    val minor: Int,
    val driver: String,
)

data class UsbDeviceSummary(
    val id: String,
    val vendorId: String,
    val productId: String,
    val vendor: String,
    val product: String,
    val serial: String,
    val deviceClass: String,
    val bus: Int,
    val device: Int,
    val speed: String,
    val driver: String,
    val kinds: List<String>,
    val ttys: List<UsbTtySummary>,
    val fingerprint: String,
    val granted: Boolean,
) {
    val supportsSerial: Boolean get() = ttys.isNotEmpty()
    val supportsRaw: Boolean get() = kinds.contains(ProtocolFrames.USB_KIND_USBFS)
}

data class UsbGrantSummary(
    val id: String,
    val kind: String,
    val node: String,
    val vendorId: String,
    val productId: String,
    val sinceSeconds: Long,
    val label: String,
)

data class UsbInventory(
    val supported: Boolean = false,
    val policy: String = POLICY_OFF,
    val revision: Long = 0L,
    val hidden: Int = 0,
    val devices: List<UsbDeviceSummary> = emptyList(),
    val grants: List<UsbGrantSummary> = emptyList(),
) {
    companion object {
        const val POLICY_OFF: String = "off"
        const val POLICY_SERIAL: String = "serial"
        const val POLICY_FULL: String = "full"

        val EMPTY: UsbInventory = UsbInventory()
    }
}

data class UsbGrantResult(
    val revision: Long,
    val id: String,
    val kind: String,
    val node: String,
    val path: String,
    val label: String,
)

data class UsbRevokeResult(
    val revision: Long,
    val revoked: Int,
    val holders: List<Int>,
)

data class HandoffWriteResult(val path: String, val bytes: Long)

data class WorkspaceTab(
    val session: String,
    val cwd: String,
    val agent: String = "",
    val agentSessionId: String = "",
    val scrollback: List<String> = emptyList(),
    val color: String = "",
)

data class RenameSessionResult(
    val oldName: String,
    val newName: String,
)

data class WorkspaceSnapshot(
    val schema: Int = ProtocolFrames.WORKSPACE_SNAPSHOT_SCHEMA,
    val savedAtEpochSeconds: Long = 0L,
    val activeTab: String = "",
    val tabs: List<WorkspaceTab> = emptyList(),
)

data class WorkspaceRestoreResult(
    val activeTab: String = "",
    val restored: List<WorkspaceTab> = emptyList(),
)

data class ContainerProcessStat(
    val pid: Int,
    val comm: String,
    val rssBytes: Long,
    val cpuTenths: Int,
)

data class ContainerStats(
    val processCount: Int,
    val cpuCores: Int,
    val cpuTenths: Int,
    val totalRssBytes: Long,
    val totalPssBytes: Long,
    val memTotalBytes: Long,
    val memAvailableBytes: Long,
    val top: List<ContainerProcessStat>,
)

data class ListeningPort(
    val port: Int,
    val proto: String,
    val bind: String,
    val loopback: Boolean,
    val pid: Int,
    val comm: String,
)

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
        val session: String = "",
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

    data class Usb(
        val action: String,
        val id: String,
        val kind: String,
        val revision: Long,
        override val timestamp: Long,
    ) : DaemonEvent()

    data class ShowQr(
        val mode: String,
        val payload: String,
        val title: String,
        val expiresSeconds: Int,
        override val timestamp: Long,
    ) : DaemonEvent()

    data class PhoneRpc(
        val request: PhoneRpcRequestEvent,
        override val timestamp: Long,
    ) : DaemonEvent()

    data class PhoneRpcClosed(
        val id: String,
        val status: String,
        override val timestamp: Long,
    ) : DaemonEvent()

    data class PhoneKill(
        val revokedLeases: Int,
        val cancelledRpcs: Int,
        override val timestamp: Long,
    ) : DaemonEvent()

    data class PhoneCircuitBreaker(
        val targetPackage: String,
        val callerComm: String,
        override val timestamp: Long,
    ) : DaemonEvent()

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
    const val EVENT_USB: String = "usb"
    const val EVENT_SHOW_QR: String = "show_qr"
    const val EVENT_PHONE_RPC: String = "phone_rpc"
    const val EVENT_PHONE_RPC_CLOSED: String = "phone_rpc_closed"
    const val EVENT_PHONE_KILL: String = "phone_kill"
    const val EVENT_PHONE_CIRCUIT_BREAKER: String = "phone_circuit_breaker"

    const val MAX_USB_GRANTS: Int = 8
    const val USB_KIND_USBFS: String = "usbfs"
    const val USB_KIND_TTY: String = "tty"
    const val USB_ACTION_GRANTED: String = "granted"
    const val USB_ACTION_REVOKED: String = "revoked"
    const val USB_ACTION_UNPLUGGED: String = "unplugged"
    const val USB_ACTION_ADDED: String = "added"
    const val MAX_USB_ID_LENGTH: Int = 32
    const val USB_FINGERPRINT_LENGTH: Int = 32
    const val MAX_USB_DEVICES: Int = 128
    const val MAX_USB_TTY_PER_DEVICE: Int = 8
    const val MAX_USB_TEXT_LENGTH: Int = 64

    const val MAX_TITLE_BYTES: Int = 120
    const val MAX_BODY_BYTES: Int = 500
    const val MAX_TAG_BYTES: Int = 64
    const val MAX_CHOICES: Int = 3
    const val MAX_CHOICE_BYTES: Int = 40
    const val MAX_REPLY_BYTES: Int = 500
    const val MAX_CONTEXT_BYTES: Int = 20000
    const val MIN_RESIZE_MB: Long = 1L
    const val MAX_RESIZE_MB: Long = 131072L
    const val MAX_UPDATE_BINARY_BYTES: Long = 16L * 1024L * 1024L
    const val MAX_UPDATE_SIG_BYTES: Int = 2048
    const val MIN_SHOW_QR_PAYLOAD: Int = 16
    const val MAX_SHOW_QR_PAYLOAD: Int = 2800
    const val MAX_SHOW_QR_POINTER: Int = 512
    const val MIN_SHOW_QR_EXPIRES: Int = 1
    const val MAX_SHOW_QR_EXPIRES: Int = 300
    const val MAX_SHOW_QR_EXPIRES_DEFAULT: Int = 60

    const val WORKSPACE_SNAPSHOT_SCHEMA: Int = 1
    const val MAX_WORKSPACE_TABS: Int = 16
    const val MAX_WORKSPACE_CWD_BYTES: Int = 512
    const val MAX_WORKSPACE_SCROLLBACK_LINES: Int = 200
    const val MAX_WORKSPACE_SCROLLBACK_LINE_BYTES: Int = 1024
    private const val MAX_WORKSPACE_SGR_PARAM_BYTES: Int = 60
    val ALLOWED_WORKSPACE_AGENTS: Set<String> = setOf("claude", "codex", "agy", "gemini", "opencode")
    val ALLOWED_TAB_COLORS: Set<String> = setOf("blue", "emerald", "amber", "rose", "violet", "cyan")

    private const val CONTEXT_MARKER_BEGIN = "<!-- pockd-context:start -->"
    private const val CONTEXT_MARKER_END = "<!-- pockd-context:end -->"
    private const val CONTEXT_MARKER_OPT_OUT = "<!-- pockd-context:off -->"
    private const val BASE45_ALPHABET = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ \u0024%*+-./:"
    private const val POINTER_UNSAFE = "\"<>\\^`{|}"
    private val NONCE_RANDOM = SecureRandom()
    private val SESSION_EXTRA = charArrayOf('.', '_', '-')
    private val TAG_EXTRA = charArrayOf('.', '_', '-', ':')
    private val WORKSPACE_TAB_KEYS = setOf("session", "cwd", "agent", "agent_session_id", "color", "scrollback")
    private val WORKSPACE_SNAPSHOT_KEYS = setOf("schema", "saved_at", "active_tab", "tabs")
    private val WORKSPACE_RESTORE_KEYS = setOf("active_tab", "restored")
    private val RENAME_SESSION_KEYS = setOf("old", "name")
    private val CONTAINER_STATS_KEYS = setOf(
        "process_count",
        "cpu_cores",
        "cpu_tenths",
        "total_rss_bytes",
        "total_pss_bytes",
        "mem_total_bytes",
        "mem_available_bytes",
        "top",
    )
    private val CONTAINER_PROC_STAT_KEYS = setOf("pid", "comm", "rss_bytes", "cpu_tenths")
    private val LISTENING_PORTS_KEYS = setOf("ports")
    private val LISTENING_PORT_ENTRY_KEYS = setOf("port", "proto", "bind", "loopback", "pid", "comm")
    const val MAX_TOP_PROCESSES: Int = 3
    const val MAX_LISTENING_PORTS: Int = 32

    private fun isForbiddenControlOrBidi(ch: Char, allowNewline: Boolean, allowTabCr: Boolean = false): Boolean {
        val code = ch.code
        if (allowNewline && code == 0x0A) {
            return false
        }
        if (allowTabCr && (code == 0x0D || code == 0x09)) {
            return false
        }
        if (code < 0x20 || code == 0x7F || code in 0x80..0x9F) {
            return true
        }
        return code == 0x061C ||
            code in 0x200B..0x200F ||
            code in 0x2028..0x202E ||
            code in 0x2066..0x2069 ||
            code == 0xFEFF
    }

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
        return title.none { isForbiddenControlOrBidi(it, allowNewline = false) }
    }

    fun isValidBody(body: String): Boolean {
        if (body.toByteArray(Charsets.UTF_8).size > MAX_BODY_BYTES) {
            return false
        }
        return body.none { isForbiddenControlOrBidi(it, allowNewline = true) }
    }

    fun isValidChoice(choice: String): Boolean {
        val bytes = choice.toByteArray(Charsets.UTF_8).size
        if (bytes < 1 || bytes > MAX_CHOICE_BYTES) {
            return false
        }
        return choice.none { isForbiddenControlOrBidi(it, allowNewline = false) }
    }

    fun isValidReply(reply: String): Boolean {
        val bytes = reply.toByteArray(Charsets.UTF_8).size
        if (bytes < 1 || bytes > MAX_REPLY_BYTES) {
            return false
        }
        return reply.none { isForbiddenControlOrBidi(it, allowNewline = true) }
    }

    fun isValidContext(content: String): Boolean {
        if (content.toByteArray(Charsets.UTF_8).size > MAX_CONTEXT_BYTES) {
            return false
        }
        if (content.contains(CONTEXT_MARKER_BEGIN) || content.contains(CONTEXT_MARKER_END) ||
            content.contains(CONTEXT_MARKER_OPT_OUT)
        ) {
            return false
        }
        return content.none { isForbiddenControlOrBidi(it, allowNewline = true, allowTabCr = true) }
    }

    fun authLine(token: String): String = "AUTH ${token.trim().lowercase()}\n"

    fun generateNonceHex(): String {
        val bytes = ByteArray(32)
        NONCE_RANDOM.nextBytes(bytes)
        return bytes.joinToString("") { "%02x".format(it) }
    }

    fun authChallengeLine(clientNonceHex: String): String {
        val clean = TokenStore.normalize(clientNonceHex)
            ?: throw ProtocolException("invalid client nonce")
        return "AUTH_CHALLENGE $clean\n"
    }

    fun authProofLine(clientProofHex: String): String {
        val clean = TokenStore.normalize(clientProofHex)
            ?: throw ProtocolException("invalid client proof")
        return "AUTH_PROOF $clean\n"
    }

    fun parseChallengeReply(reply: String): Pair<String, String> {
        val parts = reply.trim().split(Regex("\\s+"))
        if (parts.size != 3 || parts[0] != "CHALLENGE") {
            throw ProtocolException("unexpected challenge reply")
        }
        val serverNonce = TokenStore.normalize(parts[1])
            ?: throw ProtocolException("invalid server nonce")
        val serverProof = TokenStore.normalize(parts[2])
            ?: throw ProtocolException("invalid server proof")
        return serverNonce to serverProof
    }

    fun hmacSha256Hex(tokenHex: String, message: String): String {
        val clean = TokenStore.normalize(tokenHex)
            ?: throw ProtocolException("invalid token")
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(clean.toByteArray(Charsets.UTF_8), "HmacSHA256"))
        return mac.doFinal(message.toByteArray(Charsets.UTF_8)).joinToString("") { "%02x".format(it) }
    }

    fun constantTimeEquals(left: String, right: String): Boolean {
        val maxLen = maxOf(left.length, right.length)
        var diff = left.length xor right.length
        for (index in 0 until maxLen) {
            val l = if (index < left.length) left[index].code else 0
            val r = if (index < right.length) right[index].code else 0
            diff = diff or (l xor r)
        }
        return diff == 0
    }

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

    fun renameSessionLine(oldName: String, newName: String): String {
        if (!isValidSessionName(oldName) || !isValidSessionName(newName)) {
            throw ProtocolException("invalid session name")
        }
        if (oldName == newName) {
            throw ProtocolException("session names are identical")
        }
        return "RENAME_SESSION $oldName $newName\n"
    }

    fun parseRenameSession(reply: String): RenameSessionResult {
        val json = jsonFromOkReply(reply)
        requireAllowedKeys(json, RENAME_SESSION_KEYS, "rename session")
        val oldName = requireStringField(json, "old", "rename session")
        val newName = requireStringField(json, "name", "rename session")
        if (!isValidSessionName(oldName) || !isValidSessionName(newName)) {
            throw ProtocolException("rename session carries an invalid session name")
        }
        return RenameSessionResult(oldName = oldName, newName = newName)
    }

    fun isValidTabColor(color: String): Boolean = ALLOWED_TAB_COLORS.contains(color)

    fun keepAwakeLine(action: KeepAwakeAction): String = "KEEP_AWAKE ${action.wire}\n"

    fun bridgeEmitLine(request: String): String {
        if (request.contains('\n') || request.contains('\r')) {
            throw ProtocolException("bridge request must be single line")
        }
        return "BRIDGE_EMIT $request\n"
    }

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

    fun probeKitsLine(): String = "PROBE_KITS\n"

    fun isValidQrPayload(payload: String): Boolean {
        if (payload.length < MIN_SHOW_QR_PAYLOAD || payload.length > MAX_SHOW_QR_PAYLOAD) {
            return false
        }
        if (payload.startsWith(HandoffCodec.QR_PREFIX)) {
            return payload.drop(HandoffCodec.QR_PREFIX.length).all { it in BASE45_ALPHABET }
        }
        if (payload.startsWith(HandoffCodec.TEXT_PREFIX)) {
            return payload.drop(HandoffCodec.TEXT_PREFIX.length).all { symbol ->
                symbol in '0'..'9' || symbol in 'a'..'z' || symbol in 'A'..'Z' ||
                    symbol == '-' || symbol == '_'
            }
        }
        if (payload.startsWith(HandoffPointerCodec.PREFIX)) {
            return payload.length <= MAX_SHOW_QR_POINTER &&
                payload.all { it.code in 0x21..0x7E && it !in POINTER_UNSAFE }
        }
        return false
    }

    fun handoffWriteLine(id: String, kind: HandoffKind, bytes: Int): String =
        HandoffLaunch.writeLine(id, kind, bytes)

    fun parseHandoffWriteResult(reply: String): HandoffWriteResult {
        val json = jsonFromOkReply(reply)
        val path = json.optString("path", "")
        if (path.isEmpty()) {
            throw ProtocolException("the daemon reported no handoff path")
        }
        return HandoffWriteResult(path = path, bytes = json.optLong("bytes", 0L))
    }

    fun isAllowedWorkspaceAgent(agent: String): Boolean = ALLOWED_WORKSPACE_AGENTS.contains(agent)

    fun isValidClaudeUuid(raw: String): Boolean {
        if (raw.length != 36) {
            return false
        }
        for (index in raw.indices) {
            val ch = raw[index]
            if (index == 8 || index == 13 || index == 18 || index == 23) {
                if (ch != '-') {
                    return false
                }
            } else if (!(ch in '0'..'9' || ch in 'a'..'f' || ch in 'A'..'F')) {
                return false
            }
        }
        return true
    }

    fun isValidAgentSessionId(agent: String, id: String): Boolean {
        if (id.isEmpty()) {
            return true
        }
        if (agent == "claude") {
            return isValidClaudeUuid(id)
        }
        if (!isAllowedWorkspaceAgent(agent)) {
            return false
        }
        if (id.length > 128) {
            return false
        }
        val first = id[0]
        if (!(first in 'A'..'Z' || first in 'a'..'z' || first in '0'..'9')) {
            return false
        }
        return id.all { ch ->
            ch in 'A'..'Z' || ch in 'a'..'z' || ch in '0'..'9' || ch == '.' || ch == '_' || ch == '-'
        }
    }

    fun isSafeWorkspaceCwd(cwd: String): Boolean {
        if (cwd.isEmpty() || !cwd.startsWith("/") || cwd.toByteArray(Charsets.UTF_8).size > MAX_WORKSPACE_CWD_BYTES) {
            return false
        }
        if (cwd.any { isForbiddenControlOrBidi(it, allowNewline = false) }) {
            return false
        }
        return cwd.split('/').none { it == ".." }
    }

    fun sanitizeWorkspaceLine(raw: String): String {
        val stripped = StringBuilder(raw.length.coerceAtMost(MAX_WORKSPACE_SCROLLBACK_LINE_BYTES))
        var index = 0
        while (index < raw.length) {
            val ch = raw[index]
            if (ch.code == 0x1B) {
                index += 1
                if (index >= raw.length) {
                    break
                }
                when (raw[index]) {
                    '[' -> {
                        index += 1
                        while (index < raw.length && raw[index].code !in 0x40..0x7E) {
                            index += 1
                        }
                        if (index < raw.length) {
                            index += 1
                        }
                    }

                    ']' -> {
                        index += 1
                        while (index < raw.length) {
                            if (raw[index].code == 0x07) {
                                index += 1
                                break
                            }
                            if (raw[index].code == 0x1B && index + 1 < raw.length && raw[index + 1] == '\\') {
                                index += 2
                                break
                            }
                            index += 1
                        }
                    }

                    else -> index += 1
                }
                continue
            }
            stripped.append(ch)
            index += 1
        }
        val out = StringBuilder(stripped.length.coerceAtMost(MAX_WORKSPACE_SCROLLBACK_LINE_BYTES))
        var utf8Bytes = 0
        var offset = 0
        while (offset < stripped.length) {
            val cp = stripped.codePointAt(offset)
            val step = Character.charCount(cp)
            offset += step
            val cleanCp = if (cp == '\t'.code) {
                ' '.code
            } else if (cp <= 0xFFFF && isForbiddenControlOrBidi(cp.toChar(), allowNewline = false)) {
                continue
            } else {
                cp
            }
            val width = when {
                cleanCp <= 0x7F -> 1
                cleanCp <= 0x7FF -> 2
                cleanCp <= 0xFFFF -> 3
                else -> 4
            }
            if (utf8Bytes + width > MAX_WORKSPACE_SCROLLBACK_LINE_BYTES) {
                break
            }
            out.appendCodePoint(cleanCp)
            utf8Bytes += width
        }
        return out.toString().trimEnd(' ')
    }

    private fun isSafeSgrParams(raw: String, start: Int, end: Int): Boolean {
        if (end - start > MAX_WORKSPACE_SGR_PARAM_BYTES) {
            return false
        }
        for (idx in start until end) {
            val c = raw[idx]
            if (c !in '0'..'9' && c != ';' && c != ':') {
                return false
            }
        }
        return true
    }

    fun sanitizeWorkspaceScrollbackLine(raw: String): String {
        val out = StringBuilder(raw.length.coerceAtMost(MAX_WORKSPACE_SCROLLBACK_LINE_BYTES))
        var utf8Bytes = 0
        var hasVisibleNonSpace = false
        var index = 0
        while (index < raw.length) {
            val ch = raw[index]
            if (ch.code == 0x1B) {
                val escStart = index
                index += 1
                if (index >= raw.length) {
                    break
                }
                when (raw[index]) {
                    '[' -> {
                        index += 1
                        val paramStart = index
                        while (index < raw.length && raw[index].code !in 0x40..0x7E) {
                            index += 1
                        }
                        if (index < raw.length) {
                            val finalChar = raw[index]
                            val paramEnd = index
                            index += 1
                            if (finalChar == 'm' && isSafeSgrParams(raw, paramStart, paramEnd)) {
                                val seqLen = index - escStart
                                if (utf8Bytes + seqLen > MAX_WORKSPACE_SCROLLBACK_LINE_BYTES) {
                                    break
                                }
                                out.append(raw, escStart, index)
                                utf8Bytes += seqLen
                            }
                        }
                    }

                    ']', 'P', 'X', '^', '_' -> {
                        index += 1
                        while (index < raw.length) {
                            if (raw[index].code == 0x07) {
                                index += 1
                                break
                            }
                            if (raw[index].code == 0x1B && index + 1 < raw.length && raw[index + 1] == '\\') {
                                index += 2
                                break
                            }
                            index += 1
                        }
                    }

                    else -> index += 1
                }
                continue
            }
            val cp = raw.codePointAt(index)
            index += Character.charCount(cp)
            val cleanCp = if (cp == '\t'.code) {
                ' '.code
            } else if (cp <= 0xFFFF && isForbiddenControlOrBidi(cp.toChar(), allowNewline = false)) {
                continue
            } else {
                cp
            }
            val width = when {
                cleanCp <= 0x7F -> 1
                cleanCp <= 0x7FF -> 2
                cleanCp <= 0xFFFF -> 3
                else -> 4
            }
            if (utf8Bytes + width > MAX_WORKSPACE_SCROLLBACK_LINE_BYTES) {
                break
            }
            if (cleanCp != ' '.code) {
                hasVisibleNonSpace = true
            }
            out.appendCodePoint(cleanCp)
            utf8Bytes += width
        }
        if (!hasVisibleNonSpace) {
            return ""
        }
        return out.toString().trimEnd(' ')
    }

    fun workspaceSnapshotGetLine(): String = "WORKSPACE_SNAPSHOT\n"

    fun workspaceSnapshotSaveLine(
        activeTab: String = "",
        tabOrder: List<String> = emptyList(),
        tabColors: Map<String, String>? = null,
    ): String {
        if (activeTab.isNotEmpty() && !isValidSessionName(activeTab)) {
            throw ProtocolException("invalid active tab name")
        }
        if (tabOrder.size > MAX_WORKSPACE_TABS) {
            throw ProtocolException("tab order exceeds $MAX_WORKSPACE_TABS entries")
        }
        if (tabColors != null && tabColors.size > MAX_WORKSPACE_TABS) {
            throw ProtocolException("tab colors exceed $MAX_WORKSPACE_TABS entries")
        }
        if (activeTab.isEmpty() && tabOrder.isEmpty() && tabColors == null) {
            return "WORKSPACE_SNAPSHOT save\n"
        }
        val payload = JSONObject()
        if (activeTab.isNotEmpty()) {
            payload.put("active_tab", activeTab)
        }
        if (tabOrder.isNotEmpty()) {
            val arr = org.json.JSONArray()
            for (name in tabOrder) {
                if (!isValidSessionName(name)) {
                    throw ProtocolException("invalid session name in tab order")
                }
                arr.put(name)
            }
            payload.put("tab_order", arr)
        }
        if (tabColors != null) {
            val colorObj = JSONObject()
            for ((name, color) in tabColors) {
                if (!isValidSessionName(name)) {
                    throw ProtocolException("invalid session name in tab colors")
                }
                if (color.isNotEmpty() && !isValidTabColor(color)) {
                    throw ProtocolException("invalid color in tab colors")
                }
                if (color.isNotEmpty()) {
                    colorObj.put(name, color)
                }
            }
            payload.put("tab_colors", colorObj)
        }
        return "WORKSPACE_SNAPSHOT save $payload\n"
    }

    fun workspaceSnapshotClearLine(): String = "WORKSPACE_SNAPSHOT clear\n"

    fun workspaceRestoreLine(scrollback: Boolean = true): String =
        if (scrollback) "WORKSPACE_RESTORE\n" else "WORKSPACE_RESTORE {\"scrollback\":false}\n"

    private fun requireAllowedKeys(json: JSONObject, allowed: Set<String>, label: String) {
        val keys = json.keys()
        while (keys.hasNext()) {
            val key = keys.next()
            if (!allowed.contains(key)) {
                throw ProtocolException("$label carries unexpected field $key")
            }
        }
    }

    private fun requireStringField(json: JSONObject, key: String, label: String): String {
        val raw = json.opt(key)
        if (raw == null || raw === JSONObject.NULL || raw !is String) {
            throw ProtocolException("$label carries invalid $key")
        }
        return raw
    }

    private fun optionalStringField(json: JSONObject, key: String, label: String): String {
        if (!json.has(key)) {
            return ""
        }
        val raw = json.opt(key)
        if (raw == null || raw === JSONObject.NULL || raw !is String) {
            throw ProtocolException("$label carries invalid $key")
        }
        return raw
    }

    private fun requireStrictIntField(json: JSONObject, key: String, label: String): Int {
        val raw = json.opt(key)
        if (raw !is Number || raw is Double || raw is Float) {
            throw ProtocolException("$label carries invalid $key")
        }
        val value = raw.toLong()
        if (value < Int.MIN_VALUE || value > Int.MAX_VALUE) {
            throw ProtocolException("$label carries invalid $key")
        }
        return value.toInt()
    }

    private fun optionalNonNegativeLongField(json: JSONObject, key: String, label: String): Long {
        if (!json.has(key)) {
            return 0L
        }
        val raw = json.opt(key)
        if (raw !is Number || raw is Double || raw is Float) {
            throw ProtocolException("$label carries invalid $key")
        }
        val value = raw.toLong()
        if (value < 0L) {
            throw ProtocolException("$label carries invalid $key")
        }
        return value
    }

    private fun parseWorkspaceTab(entry: JSONObject): WorkspaceTab {
        requireAllowedKeys(entry, WORKSPACE_TAB_KEYS, "workspace tab")
        val session = requireStringField(entry, "session", "workspace tab")
        if (!isValidSessionName(session)) {
            throw ProtocolException("workspace tab carries an invalid session")
        }
        val cwd = requireStringField(entry, "cwd", "workspace tab")
        if (!isSafeWorkspaceCwd(cwd)) {
            throw ProtocolException("workspace tab carries an invalid cwd")
        }
        val agent = optionalStringField(entry, "agent", "workspace tab")
        if (agent.isNotEmpty() && !isAllowedWorkspaceAgent(agent)) {
            throw ProtocolException("workspace tab carries a disallowed agent")
        }
        val agentSessionId = optionalStringField(entry, "agent_session_id", "workspace tab")
        if (agentSessionId.isNotEmpty() &&
            (agent.isEmpty() || !isValidAgentSessionId(agent, agentSessionId))
        ) {
            throw ProtocolException("workspace tab carries an invalid agent session id")
        }
        val color = optionalStringField(entry, "color", "workspace tab")
        if (color.isNotEmpty() && !isValidTabColor(color)) {
            throw ProtocolException("workspace tab carries an invalid color")
        }
        val scrollback = mutableListOf<String>()
        if (entry.has("scrollback")) {
            val rawScroll = entry.opt("scrollback")
            if (rawScroll !is org.json.JSONArray) {
                throw ProtocolException("workspace tab scrollback must be an array")
            }
            if (rawScroll.length() > MAX_WORKSPACE_SCROLLBACK_LINES) {
                throw ProtocolException("workspace tab scrollback exceeds $MAX_WORKSPACE_SCROLLBACK_LINES lines")
            }
            for (index in 0 until rawScroll.length()) {
                val item = rawScroll.opt(index)
                if (item !is String) {
                    throw ProtocolException("workspace tab scrollback carries non-string entry")
                }
                scrollback.add(sanitizeWorkspaceScrollbackLine(item))
            }
        }
        return WorkspaceTab(
            session = session,
            cwd = cwd,
            agent = agent,
            agentSessionId = agentSessionId,
            color = color,
            scrollback = scrollback,
        )
    }

    fun parseWorkspaceSnapshot(reply: String): WorkspaceSnapshot {
        val json = jsonFromOkReply(reply)
        requireAllowedKeys(json, WORKSPACE_SNAPSHOT_KEYS, "workspace snapshot")
        val schema = requireStrictIntField(json, "schema", "workspace snapshot")
        if (schema != WORKSPACE_SNAPSHOT_SCHEMA) {
            throw ProtocolException("unsupported workspace snapshot schema $schema")
        }
        val savedAt = optionalNonNegativeLongField(json, "saved_at", "workspace snapshot")
        val tabs = mutableListOf<WorkspaceTab>()
        val seen = HashSet<String>()
        if (json.has("tabs")) {
            val rawTabs = json.opt("tabs")
            if (rawTabs !is org.json.JSONArray) {
                throw ProtocolException("workspace snapshot tabs must be an array")
            }
            if (rawTabs.length() > MAX_WORKSPACE_TABS) {
                throw ProtocolException("workspace snapshot exceeds $MAX_WORKSPACE_TABS tabs")
            }
            for (index in 0 until rawTabs.length()) {
                val entry = rawTabs.opt(index) as? JSONObject
                    ?: throw ProtocolException("workspace snapshot tab must be an object")
                val tab = parseWorkspaceTab(entry)
                if (!seen.add(tab.session)) {
                    throw ProtocolException("workspace snapshot carries duplicate session ${tab.session}")
                }
                tabs.add(tab)
            }
        }
        val rawActive = optionalStringField(json, "active_tab", "workspace snapshot")
        if (rawActive.isNotEmpty() && !isValidSessionName(rawActive)) {
            throw ProtocolException("workspace snapshot carries an invalid active tab")
        }
        val activeTab = when {
            rawActive.isNotEmpty() && tabs.any { it.session == rawActive } -> rawActive
            tabs.isNotEmpty() -> tabs.first().session
            else -> ""
        }
        return WorkspaceSnapshot(
            schema = schema,
            savedAtEpochSeconds = savedAt,
            activeTab = activeTab,
            tabs = tabs,
        )
    }

    fun parseWorkspaceRestore(reply: String): WorkspaceRestoreResult {
        val json = jsonFromOkReply(reply)
        requireAllowedKeys(json, WORKSPACE_RESTORE_KEYS, "workspace restore")
        val restored = mutableListOf<WorkspaceTab>()
        val seen = HashSet<String>()
        if (json.has("restored")) {
            val rawRestored = json.opt("restored")
            if (rawRestored !is org.json.JSONArray) {
                throw ProtocolException("workspace restore tabs must be an array")
            }
            if (rawRestored.length() > MAX_WORKSPACE_TABS) {
                throw ProtocolException("workspace restore exceeds $MAX_WORKSPACE_TABS tabs")
            }
            for (index in 0 until rawRestored.length()) {
                val entry = rawRestored.opt(index) as? JSONObject
                    ?: throw ProtocolException("workspace restore entry must be an object")
                val tab = parseWorkspaceTab(entry)
                if (!seen.add(tab.session)) {
                    throw ProtocolException("workspace restore carries duplicate session ${tab.session}")
                }
                restored.add(tab)
            }
        }
        val rawActive = optionalStringField(json, "active_tab", "workspace restore")
        if (rawActive.isNotEmpty() && !isValidSessionName(rawActive)) {
            throw ProtocolException("workspace restore carries an invalid active tab")
        }
        val activeTab = when {
            rawActive.isNotEmpty() && restored.any { it.session == rawActive } -> rawActive
            restored.isNotEmpty() -> restored.first().session
            else -> ""
        }
        return WorkspaceRestoreResult(
            activeTab = activeTab,
            restored = restored,
        )
    }

    fun containerStatsLine(): String = "CONTAINER_STATS\n"

    fun parseContainerStats(reply: String): ContainerStats {
        val json = jsonFromOkReply(reply)
        requireAllowedKeys(json, CONTAINER_STATS_KEYS, "container stats")
        val processCount = requireStrictIntField(json, "process_count", "container stats")
        val cpuCores = requireStrictIntField(json, "cpu_cores", "container stats")
        val cpuTenths = requireStrictIntField(json, "cpu_tenths", "container stats")
        if (processCount < 0 || cpuCores < 1 || cpuTenths < 0) {
            throw ProtocolException("container stats carries negative counter")
        }
        val totalRss = optionalNonNegativeLongField(json, "total_rss_bytes", "container stats")
        val pssRaw = json.opt("total_pss_bytes")
        val totalPss = when {
            !json.has("total_pss_bytes") -> -1L
            pssRaw !is Number || pssRaw is Double || pssRaw is Float ->
                throw ProtocolException("container stats carries invalid total_pss_bytes")
            else -> pssRaw.toLong().also {
                if (it < -1L) {
                    throw ProtocolException("container stats carries invalid total_pss_bytes")
                }
            }
        }
        val memTotal = optionalNonNegativeLongField(json, "mem_total_bytes", "container stats")
        val memAvailable = optionalNonNegativeLongField(json, "mem_available_bytes", "container stats")
        val top = mutableListOf<ContainerProcessStat>()
        if (json.has("top")) {
            val rawTop = json.opt("top")
            if (rawTop !is org.json.JSONArray) {
                throw ProtocolException("container stats top must be an array")
            }
            if (rawTop.length() > MAX_TOP_PROCESSES) {
                throw ProtocolException("container stats top exceeds $MAX_TOP_PROCESSES entries")
            }
            for (index in 0 until rawTop.length()) {
                val entry = rawTop.opt(index) as? JSONObject
                    ?: throw ProtocolException("container stats top entry must be an object")
                requireAllowedKeys(entry, CONTAINER_PROC_STAT_KEYS, "container process stat")
                val pid = requireStrictIntField(entry, "pid", "container process stat")
                val comm = sanitizeWorkspaceLine(requireStringField(entry, "comm", "container process stat"))
                val rss = optionalNonNegativeLongField(entry, "rss_bytes", "container process stat")
                val procCpu = requireStrictIntField(entry, "cpu_tenths", "container process stat")
                if (pid <= 0 || procCpu < 0) {
                    throw ProtocolException("container process stat carries invalid value")
                }
                top.add(
                    ContainerProcessStat(
                        pid = pid,
                        comm = comm.ifEmpty { "pid-$pid" },
                        rssBytes = rss,
                        cpuTenths = procCpu,
                    ),
                )
            }
        }
        return ContainerStats(
            processCount = processCount,
            cpuCores = cpuCores,
            cpuTenths = cpuTenths,
            totalRssBytes = totalRss,
            totalPssBytes = totalPss,
            memTotalBytes = memTotal,
            memAvailableBytes = memAvailable,
            top = top,
        )
    }

    fun listPortsLine(): String = "LIST_PORTS\n"

    fun localPortPreviewUrl(port: Int): String? =
        if (port in 1..65535) "http://127.0.0.1:$port" else null

    fun localPortPreviewUrl(entry: ListeningPort): String? {
        if (entry.port !in 1..65535) {
            return null
        }
        return if (entry.bind == "::1") {
            "http://[::1]:${entry.port}"
        } else {
            "http://127.0.0.1:${entry.port}"
        }
    }

    fun parseListeningPorts(reply: String): List<ListeningPort> {
        val json = jsonFromOkReply(reply)
        requireAllowedKeys(json, LISTENING_PORTS_KEYS, "listening ports")
        val rawPorts = json.opt("ports")
        if (rawPorts !is org.json.JSONArray) {
            throw ProtocolException("listening ports must be an array")
        }
        if (rawPorts.length() > MAX_LISTENING_PORTS) {
            throw ProtocolException("listening ports exceeds $MAX_LISTENING_PORTS entries")
        }
        val out = mutableListOf<ListeningPort>()
        for (index in 0 until rawPorts.length()) {
            val entry = rawPorts.opt(index) as? JSONObject
                ?: throw ProtocolException("listening port entry must be an object")
            requireAllowedKeys(entry, LISTENING_PORT_ENTRY_KEYS, "listening port")
            val port = requireStrictIntField(entry, "port", "listening port")
            if (port !in 1..65535) {
                throw ProtocolException("listening port out of range $port")
            }
            val proto = requireStringField(entry, "proto", "listening port")
            if (proto != "tcp" && proto != "tcp6") {
                throw ProtocolException("listening port carries invalid proto $proto")
            }
            val bind = requireStringField(entry, "bind", "listening port")
            if (bind.isEmpty() || bind.length > 64 || bind.any { isForbiddenControlOrBidi(it, allowNewline = false) }) {
                throw ProtocolException("listening port carries invalid bind address")
            }
            val loopbackRaw = entry.opt("loopback")
            if (loopbackRaw !is Boolean) {
                throw ProtocolException("listening port carries invalid loopback flag")
            }
            val pid = requireStrictIntField(entry, "pid", "listening port")
            if (pid <= 0) {
                throw ProtocolException("listening port carries invalid pid")
            }
            val comm = sanitizeWorkspaceLine(optionalStringField(entry, "comm", "listening port"))
            out.add(
                ListeningPort(
                    port = port,
                    proto = proto,
                    bind = bind,
                    loopback = loopbackRaw,
                    pid = pid,
                    comm = comm.ifEmpty { "pid-$pid" },
                ),
            )
        }
        return out
    }

    fun isValidUsbId(id: String): Boolean {
        if (id.isEmpty() || id.length > MAX_USB_ID_LENGTH) {
            return false
        }
        val groups = id.split('-')
        if (groups.size != 2) {
            return false
        }
        if (!isUsbNumberGroup(groups[0])) {
            return false
        }
        val ports = groups[1].split('.')
        if (ports.size > 6) {
            return false
        }
        return ports.all { isUsbNumberGroup(it) }
    }

    fun isValidUsbFingerprint(value: String): Boolean =
        value.length == USB_FINGERPRINT_LENGTH &&
            value.all { it in '0'..'9' || it in 'a'..'f' }

    fun isValidUsbNode(name: String): Boolean {
        val digits = when {
            name.startsWith("ttyACM") -> name.removePrefix("ttyACM")
            name.startsWith("ttyUSB") -> name.removePrefix("ttyUSB")
            else -> return false
        }
        if (digits.isEmpty() || digits.length > 3) {
            return false
        }
        return digits.all { it in '0'..'9' }
    }

    fun isValidUsbKind(kind: String): Boolean = kind == USB_KIND_USBFS || kind == USB_KIND_TTY

    fun isValidUsbHexQuad(value: String): Boolean =
        value.length == 4 && value.all { it in '0'..'9' || it in 'a'..'f' }

    fun usbListLine(): String = "USB_LIST\n"

    fun usbGrantLine(id: String, fingerprint: String, kind: String, node: String?): String {
        if (!isValidUsbId(id)) {
            throw ProtocolException("invalid usb device id")
        }
        if (!isValidUsbFingerprint(fingerprint)) {
            throw ProtocolException("invalid usb fingerprint")
        }
        if (!isValidUsbKind(kind)) {
            throw ProtocolException("invalid usb kind")
        }
        val payload = StringBuilder()
            .append("{\"id\":\"").append(id)
            .append("\",\"fingerprint\":\"").append(fingerprint)
            .append("\",\"kind\":\"").append(kind)
            .append('"')
        if (kind == USB_KIND_TTY) {
            if (node == null || !isValidUsbNode(node)) {
                throw ProtocolException("invalid usb node")
            }
            payload.append(",\"node\":\"").append(node).append('"')
        } else if (node != null) {
            throw ProtocolException("a raw usb grant carries no node")
        }
        payload.append('}')
        return "USB_GRANT $payload\n"
    }

    fun usbRevokeLine(id: String?): String {
        if (id == null) {
            return "USB_REVOKE {\"all\":true}\n"
        }
        if (!isValidUsbId(id)) {
            throw ProtocolException("invalid usb device id")
        }
        return "USB_REVOKE {\"id\":\"$id\"}\n"
    }

    fun sanitizeUsbText(raw: String): String {
        val out = StringBuilder()
        var pendingSpace = false
        for (symbol in raw) {
            val code = symbol.code
            if (code < 0x20 || code > 0x7E || code == 0x20) {
                pendingSpace = out.isNotEmpty()
                continue
            }
            if (pendingSpace) {
                if (out.length + 1 >= MAX_USB_TEXT_LENGTH) {
                    break
                }
                out.append(' ')
                pendingSpace = false
            }
            if (out.length >= MAX_USB_TEXT_LENGTH) {
                break
            }
            out.append(symbol)
        }
        return out.toString()
    }

    fun parseUsbInventory(reply: String): UsbInventory {
        val json = jsonFromOkReply(reply)
        val devices = mutableListOf<UsbDeviceSummary>()
        val deviceArray = json.optJSONArray("devices")
        if (deviceArray != null) {
            for (index in 0 until deviceArray.length()) {
                if (devices.size >= MAX_USB_DEVICES) {
                    break
                }
                val entry = deviceArray.optJSONObject(index) ?: continue
                parseUsbDevice(entry)?.let { devices.add(it) }
            }
        }
        val grants = mutableListOf<UsbGrantSummary>()
        val grantArray = json.optJSONArray("grants")
        if (grantArray != null) {
            for (index in 0 until grantArray.length()) {
                if (grants.size >= MAX_USB_GRANTS) {
                    break
                }
                val entry = grantArray.optJSONObject(index) ?: continue
                val id = entry.optString("id", "")
                val kind = entry.optString("kind", "")
                if (!isValidUsbId(id) || !isValidUsbKind(kind)) {
                    continue
                }
                grants.add(
                    UsbGrantSummary(
                        id = id,
                        kind = kind,
                        node = sanitizeUsbText(entry.optString("node", "")),
                        vendorId = entry.optString("vid", ""),
                        productId = entry.optString("pid", ""),
                        sinceSeconds = entry.optLong("since_sec", 0L).coerceAtLeast(0L),
                        label = sanitizeUsbText(entry.optString("label", "")),
                    ),
                )
            }
        }
        return UsbInventory(
            supported = json.optBoolean("supported", false),
            policy = normalizeUsbPolicy(json.optString("policy", UsbInventory.POLICY_OFF)),
            revision = json.optLong("revision", 0L).coerceAtLeast(0L),
            hidden = json.optInt("hidden", 0).coerceAtLeast(0),
            devices = devices,
            grants = grants,
        )
    }

    fun parseUsbGrant(reply: String): UsbGrantResult {
        val json = jsonFromOkReply(reply)
        val granted = json.optJSONObject("granted")
            ?: throw ProtocolException("usb grant reply carries no device")
        val id = granted.optString("id", "")
        if (!isValidUsbId(id)) {
            throw ProtocolException("usb grant reply carries an invalid id")
        }
        val kind = granted.optString("kind", "")
        if (!isValidUsbKind(kind)) {
            throw ProtocolException("usb grant reply carries an invalid kind")
        }
        return UsbGrantResult(
            revision = json.optLong("revision", 0L).coerceAtLeast(0L),
            id = id,
            kind = kind,
            node = sanitizeUsbText(granted.optString("node", "")),
            path = sanitizeUsbText(granted.optString("path", "")),
            label = sanitizeUsbText(granted.optString("label", "")),
        )
    }

    fun parseUsbRevoke(reply: String): UsbRevokeResult {
        val json = jsonFromOkReply(reply)
        val holders = mutableListOf<Int>()
        val array = json.optJSONArray("holders")
        if (array != null) {
            for (index in 0 until array.length()) {
                val pid = array.optInt(index, 0)
                if (pid > 0) {
                    holders.add(pid)
                }
            }
        }
        return UsbRevokeResult(
            revision = json.optLong("revision", 0L).coerceAtLeast(0L),
            revoked = json.optInt("revoked", 0).coerceAtLeast(0),
            holders = holders,
        )
    }

    private fun normalizeUsbPolicy(raw: String): String = when (raw) {
        UsbInventory.POLICY_SERIAL -> UsbInventory.POLICY_SERIAL
        UsbInventory.POLICY_FULL -> UsbInventory.POLICY_FULL
        else -> UsbInventory.POLICY_OFF
    }

    private fun isUsbNumberGroup(group: String): Boolean =
        group.isNotEmpty() && group.length <= 3 && group.all { it in '0'..'9' }

    private fun parseUsbDevice(entry: JSONObject): UsbDeviceSummary? {
        val id = entry.optString("id", "")
        val fingerprint = entry.optString("fingerprint", "")
        val vendorId = entry.optString("vid", "")
        val productId = entry.optString("pid", "")
        if (!isValidUsbId(id) || !isValidUsbFingerprint(fingerprint)) {
            return null
        }
        if (!isValidUsbHexQuad(vendorId) || !isValidUsbHexQuad(productId)) {
            return null
        }
        val kinds = mutableListOf<String>()
        val kindArray = entry.optJSONArray("kinds")
        if (kindArray != null) {
            for (index in 0 until kindArray.length()) {
                val kind = kindArray.optString(index, "")
                if (isValidUsbKind(kind) && !kinds.contains(kind)) {
                    kinds.add(kind)
                }
            }
        }
        val ttys = mutableListOf<UsbTtySummary>()
        val ttyArray = entry.optJSONArray("tty")
        if (ttyArray != null) {
            for (index in 0 until ttyArray.length()) {
                if (ttys.size >= MAX_USB_TTY_PER_DEVICE) {
                    break
                }
                val tty = ttyArray.optJSONObject(index) ?: continue
                val name = tty.optString("name", "")
                if (!isValidUsbNode(name)) {
                    continue
                }
                ttys.add(
                    UsbTtySummary(
                        name = name,
                        major = tty.optInt("major", 0),
                        minor = tty.optInt("minor", 0),
                        driver = sanitizeUsbText(tty.optString("driver", "")),
                    ),
                )
            }
        }
        return UsbDeviceSummary(
            id = id,
            vendorId = vendorId,
            productId = productId,
            vendor = sanitizeUsbText(entry.optString("vendor", "")),
            product = sanitizeUsbText(entry.optString("product", "")),
            serial = sanitizeUsbText(entry.optString("serial", "")),
            deviceClass = entry.optString("class", ""),
            bus = entry.optInt("bus", 0).coerceIn(0, 255),
            device = entry.optInt("dev", 0).coerceIn(0, 999),
            speed = sanitizeUsbText(entry.optString("speed", "")),
            driver = sanitizeUsbText(entry.optString("driver", "")),
            kinds = kinds,
            ttys = ttys,
            fingerprint = fingerprint,
            granted = entry.optBoolean("granted", false),
        )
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
            fsckStatus = json.optString("fsck_status", "none"),
            fsckMessage = json.optString("fsck_message", ""),
            rootfsImageBytes = json.optLong("rootfs_image_bytes", 0L),
            rootfsTotalBytes = json.optLong("rootfs_total_bytes", 0L),
            rootfsUsedBytes = json.optLong("rootfs_used_bytes", -1L),
            rootfsFreeBytes = json.optLong("rootfs_free_bytes", -1L),
            dataFreeBytes = json.optLong("data_free_bytes", -1L),
            selfUpdateSupported = json.optBoolean("self_update_supported", false),
            directIo = json.optBoolean("direct_io", false),
            pidNs = json.optBoolean("pid_ns", false),
            usbSupported = json.optBoolean("usb_supported", false),
            usbPolicy = normalizeUsbPolicy(json.optString("usb_policy", UsbInventory.POLICY_OFF)),
            usbGrants = json.optInt("usb_grants", 0).coerceIn(0, MAX_USB_GRANTS),
            usbRevision = json.optLong("usb_revision", 0L).coerceAtLeast(0L),
            usbUevents = json.optBoolean("usb_uevents", false),
            workspaceTabs = json.optInt("workspace_tabs", 0).coerceIn(0, MAX_WORKSPACE_TABS),
            phoneControlEnabled = json.optBoolean("phone_control_enabled", false),
            phoneLeases = json.optInt("phone_leases", 0).coerceAtLeast(0),
            phonePendingRpcs = json.optInt("phone_pending_rpcs", 0).coerceAtLeast(0),
        )
    }

    fun resizeRootfsLine(targetMb: Long): String {
        if (targetMb < MIN_RESIZE_MB || targetMb > MAX_RESIZE_MB) {
            throw ProtocolException("target_mb must be between $MIN_RESIZE_MB and $MAX_RESIZE_MB")
        }
        return "RESIZE_ROOTFS $targetMb\n"
    }

    fun parseResizeResult(reply: String): ResizeResult {
        val json = jsonFromOkReply(reply)
        val total = json.optLong("rootfs_total_bytes", 0L)
        return ResizeResult(
            rootfsImageBytes = json.optLong("rootfs_image_bytes", total),
            rootfsTotalBytes = total,
            rootfsUsedBytes = json.optLong("rootfs_used_bytes", -1L),
            rootfsFreeBytes = json.optLong("rootfs_free_bytes", -1L),
            dataFreeBytes = json.optLong("data_free_bytes", -1L),
        )
    }

    fun selfUpdateLine(binarySize: Long, sigSize: Int): String {
        if (binarySize <= 0L || binarySize > MAX_UPDATE_BINARY_BYTES) {
            throw ProtocolException("update binary size out of range")
        }
        if (sigSize <= 0 || sigSize > MAX_UPDATE_SIG_BYTES) {
            throw ProtocolException("update signature size out of range")
        }
        return "SELF_UPDATE $binarySize $sigSize\n"
    }

    fun parseSelfUpdateResult(reply: String): SelfUpdateResult {
        val json = jsonFromOkReply(reply)
        val version = json.optString("version", "").trim()
        if (version.isEmpty()) {
            throw ProtocolException("self-update reply missing version")
        }
        return SelfUpdateResult(
            version = version,
            restarting = json.optBoolean("restarting", false),
        )
    }

    fun setSudoLine(action: KeepAwakeAction): String = "SET_SUDO ${action.wire}\n"

    fun parseSetSudo(reply: String): SudoStatus {
        val json = jsonFromOkReply(reply)
        val configured = json.optBoolean("allow_sudo", true)
        return SudoStatus(
            allowSudo = configured,
            restartRequired = json.optBoolean("restart_required", false),
            activeAllowSudo = json.optBoolean("active_allow_sudo", configured),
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
                    activityEpochSeconds = entry.optLong("activity", 0L).coerceAtLeast(0L),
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
                    session = json.optString("session", "")
                        .takeIf { isValidSessionName(it) }
                        .orEmpty(),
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

            EVENT_SHOW_QR -> {
                val mode = json.optString("mode", "")
                if (mode != HandoffKind.BRIEF.wire && mode != HandoffKind.BUNDLE.wire) {
                    throw ProtocolException("show_qr carries an unknown mode")
                }
                val payload = json.optString("payload", "")
                if (!isValidQrPayload(payload)) {
                    throw ProtocolException("show_qr carries a rejected payload")
                }
                val title = json.optString("title", "")
                if (!isValidTitle(title) && title.isNotEmpty()) {
                    throw ProtocolException("show_qr carries an invalid title")
                }
                DaemonEvent.ShowQr(
                    mode = mode,
                    payload = payload,
                    title = title,
                    expiresSeconds = json.optInt("expires_sec", MAX_SHOW_QR_EXPIRES_DEFAULT)
                        .coerceIn(MIN_SHOW_QR_EXPIRES, MAX_SHOW_QR_EXPIRES),
                    timestamp = timestamp,
                )
            }

            EVENT_USB -> {
                val action = json.optString("action", "")
                val known = action == USB_ACTION_GRANTED || action == USB_ACTION_REVOKED ||
                    action == USB_ACTION_UNPLUGGED || action == USB_ACTION_ADDED
                if (!known) {
                    DaemonEvent.Unsupported("$EVENT_USB:$action", timestamp)
                } else {
                    val id = json.optString("id", "")
                    if (!isValidUsbId(id)) {
                        throw ProtocolException("usb event carries an invalid id")
                    }
                    DaemonEvent.Usb(
                        action = action,
                        id = id,
                        kind = json.optString("kind", ""),
                        revision = json.optLong("revision", 0L).coerceAtLeast(0L),
                        timestamp = timestamp,
                    )
                }
            }

            EVENT_PHONE_RPC -> {
                val parsed = PhoneControlProtocol.parsePhoneRpcObject(json, timestamp)
                DaemonEvent.PhoneRpc(request = parsed, timestamp = timestamp)
            }

            EVENT_PHONE_RPC_CLOSED -> {
                val id = json.optString("id", "")
                if (!isValidTag(id)) {
                    throw ProtocolException("phone_rpc_closed carries an invalid id")
                }
                DaemonEvent.PhoneRpcClosed(
                    id = id,
                    status = json.optString("status", ""),
                    timestamp = timestamp,
                )
            }

            EVENT_PHONE_KILL -> DaemonEvent.PhoneKill(
                revokedLeases = json.optInt("revoked_leases", 0).coerceAtLeast(0),
                cancelledRpcs = json.optInt("cancelled_rpcs", 0).coerceAtLeast(0),
                timestamp = timestamp,
            )

            EVENT_PHONE_CIRCUIT_BREAKER -> {
                val caller = json.optJSONObject("caller")
                DaemonEvent.PhoneCircuitBreaker(
                    targetPackage = json.optString("package", ""),
                    callerComm = caller?.optString("comm", "").orEmpty(),
                    timestamp = timestamp,
                )
            }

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

class FrameDecoder(private val capacity: Int = ProtocolFrames.HEADER_SIZE + ProtocolFrames.MAX_PAYLOAD + 65536) {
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
            while (grown < size + length && grown < capacity) {
                grown = (grown * 2).coerceAtMost(capacity)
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
        if (size == 0 && buffer.size > 65536) {
            buffer = ByteArray(8192)
        }
        return PtyFrame(type, payload)
    }

    fun reset() {
        size = 0
        if (buffer.size > 65536) {
            buffer = ByteArray(8192)
        }
    }
}
