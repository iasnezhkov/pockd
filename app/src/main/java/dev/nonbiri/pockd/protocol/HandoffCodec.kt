// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0
package dev.nonbiri.pockd.protocol

import java.io.ByteArrayOutputStream
import java.util.zip.DataFormatException
import java.util.zip.Deflater
import java.util.zip.Inflater

class HandoffCodecException(message: String) : Exception(message)

data class HandoffEnvelope(
    val body: ByteArray,
    val kidHex: String?,
    val verified: Boolean,
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) {
            return true
        }
        val typed = other as? HandoffEnvelope ?: return false
        return body.contentEquals(typed.body) && kidHex == typed.kidHex &&
            verified == typed.verified
    }

    override fun hashCode(): Int =
        (body.contentHashCode() * 31 + (kidHex?.hashCode() ?: 0)) * 31 + verified.hashCode()
}

object HandoffCodec {
    const val QR_PREFIX: String = "PKD1:"
    const val TEXT_PREFIX: String = "PKD1B:"
    const val PAIR_PREFIX: String = "PKDK1:"
    const val ENVELOPE_VERSION: Int = 1
    const val FLAG_MAC: Int = 0x01
    const val FLAG_RESERVED: Int = 0xFE
    const val BRIEF_BODY_MIN: Int = 1
    const val BRIEF_BODY_MAX: Int = 1800
    const val BRIEF_JSON_MAX: Int = 262144
    const val BUNDLE_TAR_MAX: Int = 25165824
    const val INFLATE_RATIO_MAX: Int = 200
    const val PAIR_LABEL_MAX: Int = 40

    private const val MAGIC_FIRST = 'P'.code.toByte()
    private const val MAGIC_SECOND = 'K'.code.toByte()
    private const val BASE45_ALPHABET = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ \$%*+-./:"
    private const val BASE64URL_ALPHABET =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"

    fun base45Encode(payload: ByteArray): String {
        val builder = StringBuilder()
        var offset = 0
        while (offset + 1 < payload.size) {
            var value = (payload[offset].toInt() and 0xFF) * 256 +
                (payload[offset + 1].toInt() and 0xFF)
            repeat(3) {
                builder.append(BASE45_ALPHABET[value % 45])
                value /= 45
            }
            offset += 2
        }
        if (payload.size % 2 == 1) {
            var value = payload[payload.size - 1].toInt() and 0xFF
            repeat(2) {
                builder.append(BASE45_ALPHABET[value % 45])
                value /= 45
            }
        }
        return builder.toString()
    }

    fun base45Decode(text: String): ByteArray {
        val digits = IntArray(text.length)
        for (index in text.indices) {
            val position = BASE45_ALPHABET.indexOf(text[index])
            if (position < 0) {
                throw HandoffCodecException(
                    "base45 payload has a character outside the rfc 9285 alphabet",
                )
            }
            digits[index] = position
        }
        val remainder = text.length % 3
        if (remainder == 1) {
            throw HandoffCodecException("base45 payload length is not a valid group sequence")
        }
        val out = ByteArrayOutputStream(text.length / 3 * 2 + 1)
        val fullGroups = (text.length - remainder) / 3
        for (group in 0 until fullGroups) {
            val offset = group * 3
            val value = digits[offset] + digits[offset + 1] * 45 + digits[offset + 2] * 2025
            if (value > 0xFFFF) {
                throw HandoffCodecException("base45 group decodes above 65535")
            }
            out.write(value ushr 8)
            out.write(value and 0xFF)
        }
        if (remainder == 2) {
            val value = digits[text.length - 2] + digits[text.length - 1] * 45
            if (value > 0xFF) {
                throw HandoffCodecException("base45 tail group decodes above 255")
            }
            out.write(value)
        }
        return out.toByteArray()
    }

    fun base64UrlEncode(payload: ByteArray): String {
        val builder = StringBuilder()
        var offset = 0
        while (offset < payload.size) {
            val remaining = payload.size - offset
            val first = payload[offset].toInt() and 0xFF
            val second = if (remaining > 1) payload[offset + 1].toInt() and 0xFF else 0
            val third = if (remaining > 2) payload[offset + 2].toInt() and 0xFF else 0
            builder.append(BASE64URL_ALPHABET[first ushr 2])
            builder.append(BASE64URL_ALPHABET[((first and 0x03) shl 4) or (second ushr 4)])
            if (remaining > 1) {
                builder.append(BASE64URL_ALPHABET[((second and 0x0F) shl 2) or (third ushr 6)])
            }
            if (remaining > 2) {
                builder.append(BASE64URL_ALPHABET[third and 0x3F])
            }
            offset += 3
        }
        return builder.toString()
    }

    fun base64UrlDecode(text: String): ByteArray {
        if (text.length % 4 == 1) {
            throw HandoffCodecException("base64url payload length is invalid")
        }
        val out = ByteArrayOutputStream(text.length / 4 * 3 + 2)
        var accumulator = 0
        var bits = 0
        for (symbol in text) {
            val position = BASE64URL_ALPHABET.indexOf(symbol)
            if (position < 0) {
                throw HandoffCodecException("base64url payload has an invalid character")
            }
            accumulator = (accumulator shl 6) or position
            bits += 6
            if (bits >= 8) {
                bits -= 8
                out.write((accumulator ushr bits) and 0xFF)
            }
        }
        return out.toByteArray()
    }

    fun deflateRaw(payload: ByteArray): ByteArray {
        val deflater = Deflater(Deflater.BEST_COMPRESSION, true)
        try {
            deflater.setInput(payload)
            deflater.finish()
            val out = ByteArrayOutputStream(payload.size)
            val buffer = ByteArray(8192)
            while (!deflater.finished()) {
                val produced = deflater.deflate(buffer)
                if (produced <= 0) {
                    break
                }
                out.write(buffer, 0, produced)
            }
            return out.toByteArray()
        } finally {
            deflater.end()
        }
    }

    fun inflateRaw(payload: ByteArray, limit: Int): ByteArray {
        if (payload.isEmpty()) {
            throw HandoffCodecException("compressed body is empty")
        }
        val inflater = Inflater(true)
        try {
            inflater.setInput(payload)
            val out = ByteArrayOutputStream(minOf(limit, payload.size * 4))
            val buffer = ByteArray(16384)
            while (!inflater.finished()) {
                val produced = try {
                    inflater.inflate(buffer)
                } catch (error: DataFormatException) {
                    throw HandoffCodecException("compressed body is not a raw deflate stream")
                }
                if (produced == 0) {
                    if (inflater.needsInput() || inflater.needsDictionary()) {
                        throw HandoffCodecException("compressed body is truncated")
                    }
                    continue
                }
                if (out.size() + produced > limit) {
                    throw HandoffCodecException(
                        "compressed body inflates above the $limit byte cap",
                    )
                }
                out.write(buffer, 0, produced)
            }
            if (inflater.remaining > 0) {
                throw HandoffCodecException("compressed body carries trailing bytes")
            }
            val result = out.toByteArray()
            if (result.size > payload.size * INFLATE_RATIO_MAX) {
                throw HandoffCodecException(
                    "compressed body exceeds the $INFLATE_RATIO_MAX:1 ratio cap",
                )
            }
            return result
        } finally {
            inflater.end()
        }
    }

    fun encodeEnvelope(body: ByteArray, pairKey: ByteArray?): ByteArray {
        if (body.size < BRIEF_BODY_MIN || body.size > BRIEF_BODY_MAX) {
            throw HandoffCodecException(
                "compressed brief body is ${body.size} bytes, outside 1..$BRIEF_BODY_MAX",
            )
        }
        val flags = if (pairKey != null) FLAG_MAC else 0
        val head = byteArrayOf(MAGIC_FIRST, MAGIC_SECOND, ENVELOPE_VERSION.toByte(),
            flags.toByte())
        if (pairKey == null) {
            return head + body
        }
        val kid = HandoffCrypto.deriveKid(pairKey)
        val message = HandoffCrypto.BRIEF_MAC_LABEL +
            byteArrayOf(ENVELOPE_VERSION.toByte(), flags.toByte()) + kid + body
        val tag = HandoffCrypto.hmacRaw(pairKey, message).copyOf(HandoffCrypto.MAC_SIZE)
        return head + kid + tag + body
    }

    fun decodeEnvelope(blob: ByteArray, pairKeys: Map<String, ByteArray>): HandoffEnvelope {
        if (blob.size < 4) {
            throw HandoffCodecException("handoff envelope is truncated")
        }
        if (blob[0] != MAGIC_FIRST || blob[1] != MAGIC_SECOND) {
            throw HandoffCodecException("handoff envelope has a bad magic")
        }
        val version = blob[2].toInt() and 0xFF
        if (version != ENVELOPE_VERSION) {
            throw HandoffCodecException("handoff envelope version $version is not supported")
        }
        val flags = blob[3].toInt() and 0xFF
        if (flags and FLAG_RESERVED != 0) {
            throw HandoffCodecException("handoff envelope sets a reserved flag bit")
        }
        var offset = 4
        var kidHex: String? = null
        var verified = false
        if (flags and FLAG_MAC != 0) {
            val headerEnd = offset + HandoffCrypto.KID_SIZE + HandoffCrypto.MAC_SIZE
            if (blob.size < headerEnd + BRIEF_BODY_MIN) {
                throw HandoffCodecException("handoff envelope is truncated before the mac")
            }
            val kid = blob.copyOfRange(offset, offset + HandoffCrypto.KID_SIZE)
            val tag = blob.copyOfRange(offset + HandoffCrypto.KID_SIZE, headerEnd)
            offset = headerEnd
            kidHex = HandoffCrypto.toHex(kid)
            val body = blob.copyOfRange(offset, blob.size)
            for (pairKey in pairKeys.values) {
                if (!HandoffCrypto.constantTimeEquals(HandoffCrypto.deriveKid(pairKey), kid)) {
                    continue
                }
                val message = HandoffCrypto.BRIEF_MAC_LABEL +
                    byteArrayOf(ENVELOPE_VERSION.toByte(), flags.toByte()) + kid + body
                val expected = HandoffCrypto.hmacRaw(pairKey, message)
                    .copyOf(HandoffCrypto.MAC_SIZE)
                if (!HandoffCrypto.constantTimeEquals(expected, tag)) {
                    throw HandoffCodecException(
                        "handoff brief mac does not match the paired sender key",
                    )
                }
                verified = true
                break
            }
        }
        val body = blob.copyOfRange(offset, blob.size)
        if (body.size < BRIEF_BODY_MIN || body.size > BRIEF_BODY_MAX) {
            throw HandoffCodecException(
                "compressed brief body is ${body.size} bytes, outside 1..$BRIEF_BODY_MAX",
            )
        }
        return HandoffEnvelope(body, kidHex, verified)
    }

    fun decodeBriefText(text: String, pairKeys: Map<String, ByteArray>): HandoffEnvelope {
        val trimmed = text.trim()
        val blob = when {
            trimmed.startsWith(TEXT_PREFIX) -> base64UrlDecode(trimmed.substring(TEXT_PREFIX.length))
            trimmed.startsWith(QR_PREFIX) -> base45Decode(trimmed.substring(QR_PREFIX.length))
            else -> throw HandoffCodecException(
                "handoff text must start with $QR_PREFIX or $TEXT_PREFIX",
            )
        }
        return decodeEnvelope(blob, pairKeys)
    }

    fun encodeBriefText(json: String, pairKey: ByteArray?, textForm: Boolean): String {
        val blob = encodeEnvelope(deflateRaw(json.toByteArray(Charsets.UTF_8)), pairKey)
        return if (textForm) {
            TEXT_PREFIX + base64UrlEncode(blob)
        } else {
            QR_PREFIX + base45Encode(blob)
        }
    }

    fun decodePairPayload(text: String): Pair<String, ByteArray> {
        val trimmed = text.trim()
        if (!trimmed.startsWith(PAIR_PREFIX)) {
            throw HandoffCodecException("pairing text must start with $PAIR_PREFIX")
        }
        val blob = base45Decode(trimmed.substring(PAIR_PREFIX.length))
        if (blob.size < 3) {
            throw HandoffCodecException("pairing payload is truncated")
        }
        if ((blob[0].toInt() and 0xFF) != ENVELOPE_VERSION) {
            throw HandoffCodecException("pairing payload version is not supported")
        }
        val labelLength = blob[1].toInt() and 0xFF
        if (labelLength < 1 || labelLength > PAIR_LABEL_MAX) {
            throw HandoffCodecException("pairing label length is out of range")
        }
        if (blob.size != 2 + labelLength + HandoffCrypto.KEY_SIZE) {
            throw HandoffCodecException("pairing payload length does not match the label")
        }
        val label = String(blob, 2, labelLength, Charsets.UTF_8)
        if (!HandoffSchema.isPlainLabel(label)) {
            throw HandoffCodecException("pairing label carries a control or bidi codepoint")
        }
        val key = blob.copyOfRange(2 + labelLength, blob.size)
        return label to key
    }
}
