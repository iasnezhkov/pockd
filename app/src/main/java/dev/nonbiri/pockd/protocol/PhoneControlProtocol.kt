// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0
package dev.nonbiri.pockd.protocol

import org.json.JSONArray
import org.json.JSONObject

data class PhoneCallerInfo(
    val pid: Int,
    val uid: Long,
    val gid: Long,
    val comm: String,
    val session: String,
)

data class PhoneTaintInfo(
    val active: Boolean = false,
    val ageSeconds: Long = 0L,
    val sourcePackage: String = "",
    val sourceConversation: String = "",
    val sourceOp: String = "",
)

data class PhoneRpcRequestEvent(
    val id: String,
    val op: String,
    val tier: Int,
    val category: String,
    val paramsJson: String,
    val caller: PhoneCallerInfo,
    val leaseId: String,
    val targetPackage: String,
    val allowedPackages: List<String> = emptyList(),
    val requiresApproval: Boolean,
    val requiresBiometric: Boolean,
    val autoReply: Boolean = false,
    val locationPrecision: String = "",
    val approvalNonce: String,
    val taint: PhoneTaintInfo,
    val timeoutSeconds: Int,
    val timestamp: Long,
)

data class PhoneLeaseSummary(
    val id: String,
    val categories: List<String>,
    val packages: List<String>,
    val remainingSeconds: Long,
    val usedCalls: Int,
    val maxCalls: Int,
    val revokeOnScreenLock: Boolean,
    val chatScopePackage: String = "",
    val chatScopeConversation: String = "",
    val chatRemainingMessages: Int = 0,
    val locationPrecision: String = "",
)

data class PhoneControlStatus(
    val enabled: Boolean = false,
    val categories: Set<String> = emptySet(),
    val leases: List<PhoneLeaseSummary> = emptyList(),
    val pendingCount: Int = 0,
    val killEpoch: Long = 0L,
    val approvalUiActive: Boolean = false,
    val circuitBreakerTrips: Long = 0L,
    val recentTier4Denials: Int = 0,
    val auditHeadHash: String = "",
)

data class PhoneAuditEntry(
    val seq: Long,
    val timestamp: Long,
    val event: String,
    val op: String,
    val tier: Int,
    val decision: String,
    val code: String,
    val callerPid: Int,
    val callerComm: String,
    val targetPackage: String,
    val leaseId: String,
    val tainted: Boolean,
    val redactions: Int,
    val hash: String,
)

data class PhoneAuditTail(
    val chainValid: Boolean = true,
    val headHash: String = "",
    val entries: List<PhoneAuditEntry> = emptyList(),
)

data class PhoneKillResult(
    val revokedLeases: Int,
    val cancelledRpcs: Int,
)

data class PhoneStageWriteResult(
    val path: String,
    val bytes: Long,
)

enum class PhoneStageKind(val wire: String) {
    PNG("png"),
    WEBP("webp"),
    JPG("jpg"),
    JSON("json"),
}

object PhoneControlProtocol {
    const val MAX_STAGE_BYTES: Int = 8 * 1024 * 1024
    const val MAX_RPC_REPLY_BYTES: Int = 60 * 1024

    fun bridgeRpcReplyLine(
        id: String,
        status: String,
        code: String = "",
        error: String = "",
        data: JSONObject? = null,
        attestation: JSONObject? = null,
    ): String {
        if (!ProtocolFrames.isValidTag(id)) {
            throw ProtocolException("invalid phone rpc id")
        }
        if (status !in setOf("approved", "denied", "unavailable", "error")) {
            throw ProtocolException("invalid phone rpc reply status")
        }
        val payload = JSONObject()
            .put("id", id)
            .put("status", status)
        if (code.isNotEmpty()) {
            payload.put("code", code)
        }
        if (error.isNotEmpty()) {
            payload.put("error", error)
        }
        if (data != null) {
            payload.put("data", data)
        }
        if (attestation != null) {
            payload.put("attestation", attestation)
        }
        val serialized = payload.toString()
        if (serialized.toByteArray(Charsets.UTF_8).size > MAX_RPC_REPLY_BYTES) {
            throw ProtocolException("phone rpc reply exceeds $MAX_RPC_REPLY_BYTES bytes")
        }
        return "BRIDGE_RPC_REPLY $serialized\n"
    }

    fun pendingRequestsLine(): String = "PENDING_REQUESTS\n"

    fun phoneStageWriteLine(id: String, kind: PhoneStageKind, bytes: Int): String {
        if (id.length != 16 || !id.all { it in '0'..'9' || it in 'a'..'f' }) {
            throw ProtocolException("stage id must be 16 lower-case hex characters")
        }
        if (bytes < 1 || bytes > MAX_STAGE_BYTES) {
            throw ProtocolException("stage size out of range")
        }
        return "PHONE_STAGE_WRITE $id ${kind.wire} $bytes\n"
    }

    fun parsePhoneStageWriteResult(reply: String): PhoneStageWriteResult {
        val json = ProtocolFrames.jsonFromOkReply(reply)
        val path = json.optString("path", "")
        if (path.isEmpty()) {
            throw ProtocolException("daemon reported no stage path")
        }
        return PhoneStageWriteResult(path = path, bytes = json.optLong("bytes", 0L))
    }

    fun phoneControlStatusLine(): String = "PHONE_CONTROL status\n"

    fun phoneControlEnableLine(enabled: Boolean, categories: Set<String>? = null): String {
        val obj = JSONObject().put("enabled", enabled)
        if (categories != null) {
            val arr = JSONArray()
            categories.sorted().forEach { arr.put(it) }
            obj.put("categories", arr)
        }
        return "PHONE_CONTROL enable $obj\n"
    }

    fun phoneControlGrantLeaseLine(
        categories: Set<String>,
        packages: Set<String>,
        ttlSec: Int = 900,
        maxCalls: Int = 60,
        revokeOnScreenLock: Boolean = true,
        chatScope: JSONObject? = null,
        locationPrecision: String? = null,
    ): String {
        val cats = JSONArray()
        categories.sorted().forEach { cats.put(it) }
        val pkgs = JSONArray()
        packages.sorted().forEach { pkgs.put(it) }
        val obj = JSONObject()
            .put("categories", cats)
            .put("packages", pkgs)
            .put("ttl_sec", ttlSec)
            .put("max_calls", maxCalls)
            .put("revoke_on_screen_lock", revokeOnScreenLock)
        if (chatScope != null) {
            obj.put("chat_scope", chatScope)
        }
        if (!locationPrecision.isNullOrEmpty()) {
            obj.put("location_precision", locationPrecision)
        }
        return "PHONE_CONTROL lease_grant $obj\n"
    }

    fun phoneControlRevokeLeaseLine(id: String?): String {
        val obj = if (id == null) {
            JSONObject().put("all", true)
        } else {
            if (!ProtocolFrames.isValidTag(id)) {
                throw ProtocolException("invalid lease id")
            }
            JSONObject().put("id", id)
        }
        return "PHONE_CONTROL lease_revoke $obj\n"
    }

    fun phoneControlKillLine(): String = "PHONE_CONTROL kill\n"

    fun phoneControlScreenLockLine(): String = "PHONE_CONTROL screen_lock\n"

    fun phoneControlApprovalStateLine(active: Boolean): String =
        "PHONE_CONTROL approval_state ${JSONObject().put("active", active)}\n"

    fun phoneControlAuditTailLine(limit: Int = 50): String =
        "PHONE_CONTROL audit_tail ${JSONObject().put("limit", limit.coerceIn(1, 200))}\n"

    fun parsePhoneRpcObject(json: JSONObject, fallbackTs: Long = 0L): PhoneRpcRequestEvent {
        val id = json.optString("id", "")
        if (!ProtocolFrames.isValidTag(id)) {
            throw ProtocolException("phone_rpc carries an invalid id")
        }
        val op = json.optString("op", "")
        if (op.isEmpty()) {
            throw ProtocolException("phone_rpc missing op")
        }
        val callerObj = json.optJSONObject("caller") ?: JSONObject()
        val caller = PhoneCallerInfo(
            pid = callerObj.optInt("pid", 0),
            uid = callerObj.optLong("uid", 0L),
            gid = callerObj.optLong("gid", 0L),
            comm = callerObj.optString("comm", "unknown"),
            session = callerObj.optString("session", ""),
        )
        val taintObj = json.optJSONObject("taint")
        val taint = if (taintObj != null && taintObj.optBoolean("active", false)) {
            PhoneTaintInfo(
                active = true,
                ageSeconds = taintObj.optLong("age_sec", 0L).coerceAtLeast(0L),
                sourcePackage = taintObj.optString("package", ""),
                sourceConversation = taintObj.optString("conversation_id", ""),
                sourceOp = taintObj.optString("op", ""),
            )
        } else {
            PhoneTaintInfo()
        }
        val allowed = mutableListOf<String>()
        json.optJSONArray("allowed_packages")?.let { arr ->
            for (i in 0 until arr.length()) {
                val p = arr.optString(i, "")
                if (p.isNotEmpty()) allowed.add(p)
            }
        }
        val params = json.optJSONObject("params") ?: JSONObject()
        return PhoneRpcRequestEvent(
            id = id,
            op = op,
            tier = json.optInt("tier", 0).coerceIn(0, 4),
            category = json.optString("category", ""),
            paramsJson = params.toString(),
            caller = caller,
            leaseId = json.optString("lease_id", ""),
            targetPackage = json.optString("package", ""),
            allowedPackages = allowed,
            requiresApproval = json.optBoolean("requires_approval", false),
            requiresBiometric = json.optBoolean("requires_biometric", false),
            autoReply = json.optBoolean("auto_reply", false),
            locationPrecision = json.optString("location_precision", ""),
            approvalNonce = json.optString("approval_nonce", ""),
            taint = taint,
            timeoutSeconds = json.optInt("timeout_sec", 60).coerceIn(1, 300),
            timestamp = json.optLong("ts", fallbackTs),
        )
    }

    fun parsePendingRequests(reply: String): List<PhoneRpcRequestEvent> {
        val json = ProtocolFrames.jsonFromOkReply(reply)
        val arr = json.optJSONArray("requests") ?: return emptyList()
        val out = mutableListOf<PhoneRpcRequestEvent>()
        for (index in 0 until arr.length()) {
            val item = arr.optJSONObject(index) ?: continue
            if (item.optString("kind", "") == "phone_rpc") {
                runCatching { parsePhoneRpcObject(item) }.getOrNull()?.let { out.add(it) }
            }
        }
        return out
    }

    fun parseLease(obj: JSONObject): PhoneLeaseSummary {
        val cats = mutableListOf<String>()
        obj.optJSONArray("categories")?.let { arr ->
            for (i in 0 until arr.length()) {
                val s = arr.optString(i, "")
                if (s.isNotEmpty()) cats.add(s)
            }
        }
        val pkgs = mutableListOf<String>()
        obj.optJSONArray("packages")?.let { arr ->
            for (i in 0 until arr.length()) {
                val s = arr.optString(i, "")
                if (s.isNotEmpty()) pkgs.add(s)
            }
        }
        val chatScope = obj.optJSONObject("chat_scope")
        return PhoneLeaseSummary(
            id = obj.optString("id", ""),
            categories = cats,
            packages = pkgs,
            remainingSeconds = obj.optLong("remaining_sec", 0L).coerceAtLeast(0L),
            usedCalls = obj.optInt("used_calls", 0).coerceAtLeast(0),
            maxCalls = obj.optInt("max_calls", 0).coerceAtLeast(0),
            revokeOnScreenLock = obj.optBoolean("revoke_on_screen_lock", true),
            chatScopePackage = chatScope?.optString("package", "").orEmpty(),
            chatScopeConversation = chatScope?.optString("conversation_id", "").orEmpty(),
            chatRemainingMessages = chatScope?.optInt("remaining_messages", 0)?.coerceAtLeast(0) ?: 0,
            locationPrecision = obj.optString("location_precision", ""),
        )
    }

    fun parsePhoneControlStatus(reply: String): PhoneControlStatus {
        val json = ProtocolFrames.jsonFromOkReply(reply)
        val cats = LinkedHashSet<String>()
        json.optJSONArray("categories")?.let { arr ->
            for (i in 0 until arr.length()) {
                val s = arr.optString(i, "")
                if (s.isNotEmpty()) cats.add(s)
            }
        }
        val leases = mutableListOf<PhoneLeaseSummary>()
        json.optJSONArray("leases")?.let { arr ->
            for (i in 0 until arr.length()) {
                arr.optJSONObject(i)?.let { leases.add(parseLease(it)) }
            }
        }
        return PhoneControlStatus(
            enabled = json.optBoolean("enabled", false),
            categories = cats,
            leases = leases,
            pendingCount = json.optInt("pending_count", 0).coerceAtLeast(0),
            killEpoch = json.optLong("kill_epoch", 0L).coerceAtLeast(0L),
            approvalUiActive = json.optBoolean("approval_ui_active", false),
            circuitBreakerTrips = json.optLong("circuit_breaker_trips", 0L).coerceAtLeast(0L),
            recentTier4Denials = json.optInt("recent_tier4_denials", 0).coerceAtLeast(0),
            auditHeadHash = json.optString("audit_head_hash", ""),
        )
    }

    fun parseKillResult(reply: String): PhoneKillResult {
        val json = ProtocolFrames.jsonFromOkReply(reply)
        return PhoneKillResult(
            revokedLeases = json.optInt("revoked_leases", 0).coerceAtLeast(0),
            cancelledRpcs = json.optInt("cancelled_rpcs", 0).coerceAtLeast(0),
        )
    }

    fun parseAuditTail(reply: String): PhoneAuditTail {
        val json = ProtocolFrames.jsonFromOkReply(reply)
        val entries = mutableListOf<PhoneAuditEntry>()
        json.optJSONArray("entries")?.let { arr ->
            for (i in 0 until arr.length()) {
                val e = arr.optJSONObject(i) ?: continue
                entries.add(
                    PhoneAuditEntry(
                        seq = e.optLong("seq", 0L),
                        timestamp = e.optLong("ts", 0L),
                        event = e.optString("event", ""),
                        op = e.optString("op", ""),
                        tier = e.optInt("tier", 0),
                        decision = e.optString("decision", ""),
                        code = e.optString("code", ""),
                        callerPid = e.optInt("caller_pid", 0),
                        callerComm = e.optString("caller_comm", ""),
                        targetPackage = e.optString("package", ""),
                        leaseId = e.optString("lease_id", ""),
                        tainted = e.optBoolean("tainted", false),
                        redactions = e.optInt("redactions", 0),
                        hash = e.optString("hash", ""),
                    ),
                )
            }
        }
        return PhoneAuditTail(
            chainValid = json.optBoolean("chain_valid", false),
            headHash = json.optString("head_hash", ""),
            entries = entries,
        )
    }
}
