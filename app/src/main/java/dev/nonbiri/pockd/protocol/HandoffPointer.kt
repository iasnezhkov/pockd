// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0
package dev.nonbiri.pockd.protocol

class HandoffPointerException(message: String) : Exception(message)

data class HandoffPointer(
    val role: String,
    val ip: String,
    val port: Int,
    val key: ByteArray,
    val nonce: ByteArray,
    val digest: ByteArray,
    val size: Int,
    val expiresAt: Long,
    val kidHex: String?,
    val verified: Boolean,
) {
    val pathToken: String get() = HandoffCrypto.derivePathToken(key)

    fun secondsLeft(nowSeconds: Long): Long = expiresAt - nowSeconds

    fun expired(nowSeconds: Long, skewSeconds: Long): Boolean =
        nowSeconds - skewSeconds > expiresAt

    override fun equals(other: Any?): Boolean {
        if (this === other) {
            return true
        }
        val typed = other as? HandoffPointer ?: return false
        return role == typed.role && ip == typed.ip && port == typed.port &&
            key.contentEquals(typed.key) && nonce.contentEquals(typed.nonce) &&
            digest.contentEquals(typed.digest) && size == typed.size &&
            expiresAt == typed.expiresAt && kidHex == typed.kidHex && verified == typed.verified
    }

    override fun hashCode(): Int {
        var result = role.hashCode()
        result = result * 31 + ip.hashCode()
        result = result * 31 + port
        result = result * 31 + key.contentHashCode()
        result = result * 31 + nonce.contentHashCode()
        result = result * 31 + digest.contentHashCode()
        result = result * 31 + size
        result = result * 31 + expiresAt.hashCode()
        result = result * 31 + (kidHex?.hashCode() ?: 0)
        return result * 31 + verified.hashCode()
    }
}

object HandoffPointerCodec {
    const val PREFIX: String = "pockd-handoff://v1/bundle?"
    const val MAX_QUERY: Int = 512
    const val BUNDLE_SERVED_MAX: Int = 8388608
    const val CLOCK_SKEW_SECONDS: Long = 30L
    const val ROLE_GET: String = "get"
    const val ROLE_PUT: String = "put"

    private val KEYS = listOf("r", "ip", "port", "k", "n", "h", "s", "x", "kid", "m")
    private val CANONICAL = listOf("r", "ip", "port", "k", "n", "h", "s", "x", "kid")
    private val REQUIRED = listOf("r", "ip", "port", "k", "n", "h", "s", "x")

    private val ALLOWED_V4 = listOf(
        "10.0.0.0" to 8,
        "172.16.0.0" to 12,
        "192.168.0.0" to 16,
        "100.64.0.0" to 10,
    )

    private val LOOPBACK_V4 = listOf("127.0.0.0" to 8)

    fun isPrivateLiteralIp(text: String, allowLoopbackForTest: Boolean = false): Boolean {
        if (text.isEmpty() || text != text.trim()) {
            return false
        }
        if (text.contains(':')) {
            return isAllowedIpv6(text, allowLoopbackForTest)
        }
        val octets = parseIpv4(text) ?: return false
        val value = octets.fold(0L) { accumulator, octet -> (accumulator shl 8) or octet.toLong() }
        val networks = if (allowLoopbackForTest) ALLOWED_V4 + LOOPBACK_V4 else ALLOWED_V4
        for ((network, bits) in networks) {
            val base = parseIpv4(network)!!
                .fold(0L) { accumulator, octet -> (accumulator shl 8) or octet.toLong() }
            val mask = if (bits == 0) 0L else (0xFFFFFFFFL shl (32 - bits)) and 0xFFFFFFFFL
            if (value and mask == base and mask) {
                return true
            }
        }
        return false
    }

    private fun parseIpv4(text: String): IntArray? {
        val parts = text.split(".")
        if (parts.size != 4) {
            return null
        }
        val out = IntArray(4)
        for (index in parts.indices) {
            val part = parts[index]
            if (part.isEmpty() || part.length > 3 || !part.all { it in '0'..'9' }) {
                return null
            }
            if (part.length > 1 && part[0] == '0') {
                return null
            }
            val value = part.toInt()
            if (value > 255) {
                return null
            }
            out[index] = value
        }
        return out
    }

    private fun isAllowedIpv6(text: String, allowLoopbackForTest: Boolean): Boolean {
        val words = expandIpv6(text) ?: return false
        if (words.all { it == 0 }) {
            return false
        }
        if (words.take(7).all { it == 0 } && words[7] == 1) {
            return allowLoopbackForTest
        }
        if (words[0] and 0xFE00 == 0xFC00) {
            return true
        }
        return words[0] and 0xFFC0 == 0xFE80
    }

    private fun expandIpv6(text: String): IntArray? {
        if (text.count { it == ':' } > 8 || text.contains(":::")) {
            return null
        }
        val halves = text.split("::")
        if (halves.size > 2) {
            return null
        }
        val head = halves[0].split(":").filter { it.isNotEmpty() }
        val tail = if (halves.size == 2) halves[1].split(":").filter { it.isNotEmpty() } else
            emptyList()
        if (halves.size == 1 && head.size != 8) {
            return null
        }
        if (head.size + tail.size > 8) {
            return null
        }
        val words = IntArray(8)
        for (index in head.indices) {
            words[index] = parseHextet(head[index]) ?: return null
        }
        for (index in tail.indices) {
            words[8 - tail.size + index] = parseHextet(tail[index]) ?: return null
        }
        return words
    }

    private fun parseHextet(text: String): Int? {
        if (text.isEmpty() || text.length > 4) {
            return null
        }
        var value = 0
        for (symbol in text) {
            val digit = when (symbol) {
                in '0'..'9' -> symbol - '0'
                in 'a'..'f' -> symbol - 'a' + 10
                in 'A'..'F' -> symbol - 'A' + 10
                else -> return null
            }
            value = value * 16 + digit
        }
        return value
    }

    fun parse(
        text: String,
        pairKeys: Map<String, ByteArray>,
        allowLoopbackForTest: Boolean = false,
    ): HandoffPointer {
        val trimmed = text.trim()
        if (!trimmed.startsWith(PREFIX)) {
            throw HandoffPointerException("handoff pointer must start with $PREFIX")
        }
        val query = trimmed.substring(PREFIX.length)
        if (query.length > MAX_QUERY) {
            throw HandoffPointerException("handoff pointer exceeds $MAX_QUERY characters")
        }
        for (symbol in query) {
            if (symbol.code < 0x21 || symbol.code > 0x7E) {
                throw HandoffPointerException(
                    "handoff pointer contains a non printable ascii character",
                )
            }
        }
        val fields = LinkedHashMap<String, String>()
        for (chunk in query.split("&")) {
            val separator = chunk.indexOf('=')
            if (separator < 0) {
                throw HandoffPointerException("handoff pointer has a parameter without a value")
            }
            val name = chunk.substring(0, separator)
            if (name !in KEYS) {
                throw HandoffPointerException("handoff pointer carries unknown parameter $name")
            }
            if (fields.containsKey(name)) {
                throw HandoffPointerException("handoff pointer repeats parameter $name")
            }
            fields[name] = chunk.substring(separator + 1)
        }
        REQUIRED.firstOrNull { it !in fields }?.let {
            throw HandoffPointerException("handoff pointer is missing parameter $it")
        }
        val role = fields.getValue("r")
        if (role != ROLE_GET && role != ROLE_PUT) {
            throw HandoffPointerException("pointer field r must be get or put")
        }
        val ip = fields.getValue("ip")
        if (!isPrivateLiteralIp(ip, allowLoopbackForTest)) {
            throw HandoffPointerException(
                "pointer ip must be a literal private or cgnat address on the local network",
            )
        }
        val port = requireDecimal(fields.getValue("port"), "port", 1, 65535)
        val key = requireHex(fields.getValue("k"), "k", HandoffCrypto.KEY_SIZE * 2)
        val nonce = requireHex(fields.getValue("n"), "n", HandoffCrypto.NONCE_SIZE * 2)
        val digest = requireHex(fields.getValue("h"), "h", HandoffCrypto.DIGEST_SIZE * 2)
        val size = requireDecimal(fields.getValue("s"), "s", 1, BUNDLE_SERVED_MAX)
        val expiresAt = requireDecimal(fields.getValue("x"), "x", 1, Int.MAX_VALUE).toLong()
        val hasKid = fields.containsKey("kid")
        val hasMac = fields.containsKey("m")
        if (hasKid != hasMac) {
            throw HandoffPointerException("handoff pointer must carry kid and m together")
        }
        var kidHex: String? = null
        var verified = false
        if (hasKid) {
            val kid = requireHex(fields.getValue("kid"), "kid", HandoffCrypto.KID_SIZE * 2)
            val mac = requireHex(fields.getValue("m"), "m", HandoffCrypto.MAC_SIZE * 2)
            kidHex = HandoffCrypto.toHex(kid)
            val canonical = CANONICAL.filter { fields.containsKey(it) }
                .joinToString("&") { "$it=${fields.getValue(it)}" }
            for (pairKey in pairKeys.values) {
                if (!HandoffCrypto.constantTimeEquals(HandoffCrypto.deriveKid(pairKey), kid)) {
                    continue
                }
                val expected = HandoffCrypto.hmacRaw(
                    pairKey,
                    HandoffCrypto.POINTER_MAC_LABEL + canonical.toByteArray(Charsets.US_ASCII),
                ).copyOf(HandoffCrypto.MAC_SIZE)
                if (!HandoffCrypto.constantTimeEquals(expected, mac)) {
                    throw HandoffPointerException(
                        "handoff pointer mac does not match the paired sender key",
                    )
                }
                verified = true
                break
            }
        }
        return HandoffPointer(role, ip, port, key, nonce, digest, size, expiresAt, kidHex,
            verified)
    }

    private fun requireHex(value: String, field: String, nibbles: Int): ByteArray {
        if (!HandoffCrypto.isLowerHex(value, nibbles)) {
            throw HandoffPointerException(
                "pointer field $field must be $nibbles lower-case hex digits",
            )
        }
        return HandoffCrypto.fromHex(value)
    }

    private fun requireDecimal(value: String, field: String, low: Int, high: Int): Int {
        if (value.isEmpty() || value.length > 12 || !value.all { it in '0'..'9' }) {
            throw HandoffPointerException("pointer field $field must be a decimal number")
        }
        val number = value.toLongOrNull()
            ?: throw HandoffPointerException("pointer field $field must be a decimal number")
        if (number < low || number > high) {
            throw HandoffPointerException("pointer field $field must be between $low and $high")
        }
        return number.toInt()
    }

    fun openServedBundle(blob: ByteArray, pointer: HandoffPointer): ByteArray {
        if (blob.size != pointer.size) {
            throw HandoffPointerException(
                "served bundle is ${blob.size} bytes, expected ${pointer.size}",
            )
        }
        if (!HandoffCrypto.constantTimeEquals(HandoffCrypto.sha256(blob), pointer.digest)) {
            throw HandoffPointerException("served bundle sha256 does not match the pointer")
        }
        return HandoffBundle.openFrame(blob, pointer.key, pointer.nonce, pointer.expiresAt,
            pointer.kidHex)
    }
}
