// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0
package dev.nonbiri.pockd.protocol

import java.security.MessageDigest
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

class HandoffCryptoException(message: String) : Exception(message)

object HandoffCrypto {
    const val KEY_SIZE: Int = 32
    const val NONCE_SIZE: Int = 12
    const val TAG_SIZE: Int = 16
    const val KID_SIZE: Int = 8
    const val MAC_SIZE: Int = 16
    const val PATH_TOKEN_SIZE: Int = 8
    const val DIGEST_SIZE: Int = 32

    private const val HMAC_ALGORITHM = "HmacSHA256"
    private const val AEAD_TRANSFORM = "AES/GCM/NoPadding"
    private const val AES_KEY_ALGORITHM = "AES"
    private const val GCM_TAG_BITS = 128

    val BRIEF_MAC_LABEL: ByteArray = "pockd-handoff-brief-v1".toByteArray(Charsets.US_ASCII)
    val POINTER_MAC_LABEL: ByteArray = "pockd-handoff-pointer-v1".toByteArray(Charsets.US_ASCII)
    val KID_LABEL: ByteArray = "pockd-handoff-kid-v1".toByteArray(Charsets.US_ASCII)
    val PATH_LABEL: ByteArray = "pockd-handoff-path-v1".toByteArray(Charsets.US_ASCII)
    private val BUNDLE_AAD_LABEL = "pockd-handoff-bundle-v1|".toByteArray(Charsets.US_ASCII)

    private val random = SecureRandom()

    fun randomBytes(size: Int): ByteArray {
        val out = ByteArray(size)
        random.nextBytes(out)
        return out
    }

    fun hmacRaw(rawKey: ByteArray, message: ByteArray): ByteArray {
        if (rawKey.isEmpty()) {
            throw HandoffCryptoException("hmac key is empty")
        }
        val mac = Mac.getInstance(HMAC_ALGORITHM)
        mac.init(SecretKeySpec(rawKey, HMAC_ALGORITHM))
        return mac.doFinal(message)
    }

    fun deriveKid(pairKey: ByteArray): ByteArray =
        hmacRaw(pairKey, KID_LABEL).copyOf(KID_SIZE)

    fun derivePathToken(key: ByteArray): String =
        toHex(hmacRaw(key, PATH_LABEL).copyOf(PATH_TOKEN_SIZE))

    fun bundleAad(size: Int, expiresAt: Long, kidHex: String?): ByteArray {
        val suffix = "$size|$expiresAt|${kidHex ?: "-"}"
        return BUNDLE_AAD_LABEL + suffix.toByteArray(Charsets.US_ASCII)
    }

    fun sha256(payload: ByteArray): ByteArray =
        MessageDigest.getInstance("SHA-256").digest(payload)

    fun decrypt(key: ByteArray, nonce: ByteArray, payload: ByteArray, aad: ByteArray): ByteArray {
        if (key.size != KEY_SIZE) {
            throw HandoffCryptoException("aes-gcm key must be $KEY_SIZE bytes")
        }
        if (nonce.size != NONCE_SIZE) {
            throw HandoffCryptoException("aes-gcm nonce must be $NONCE_SIZE bytes")
        }
        if (payload.size < TAG_SIZE) {
            throw HandoffCryptoException("aes-gcm payload is shorter than the tag")
        }
        return try {
            val cipher = Cipher.getInstance(AEAD_TRANSFORM)
            cipher.init(
                Cipher.DECRYPT_MODE,
                SecretKeySpec(key, AES_KEY_ALGORITHM),
                GCMParameterSpec(GCM_TAG_BITS, nonce),
            )
            cipher.updateAAD(aad)
            cipher.doFinal(payload)
        } catch (error: Throwable) {
            throw HandoffCryptoException("aes-gcm authentication tag mismatch")
        }
    }

    fun encrypt(key: ByteArray, nonce: ByteArray, plaintext: ByteArray, aad: ByteArray): ByteArray {
        if (key.size != KEY_SIZE) {
            throw HandoffCryptoException("aes-gcm key must be $KEY_SIZE bytes")
        }
        if (nonce.size != NONCE_SIZE) {
            throw HandoffCryptoException("aes-gcm nonce must be $NONCE_SIZE bytes")
        }
        val cipher = Cipher.getInstance(AEAD_TRANSFORM)
        cipher.init(
            Cipher.ENCRYPT_MODE,
            SecretKeySpec(key, AES_KEY_ALGORITHM),
            GCMParameterSpec(GCM_TAG_BITS, nonce),
        )
        cipher.updateAAD(aad)
        return cipher.doFinal(plaintext)
    }

    fun constantTimeEquals(left: ByteArray, right: ByteArray): Boolean {
        if (left.size != right.size) {
            return false
        }
        var difference = 0
        for (index in left.indices) {
            difference = difference or (left[index].toInt() xor right[index].toInt())
        }
        return difference == 0
    }

    fun toHex(payload: ByteArray): String {
        val builder = StringBuilder(payload.size * 2)
        for (byte in payload) {
            val value = byte.toInt() and 0xFF
            builder.append(HEX_DIGITS[value ushr 4])
            builder.append(HEX_DIGITS[value and 0x0F])
        }
        return builder.toString()
    }

    fun fromHex(text: String): ByteArray {
        if (text.length % 2 != 0) {
            throw HandoffCryptoException("hex string has an odd length")
        }
        val out = ByteArray(text.length / 2)
        for (index in out.indices) {
            val high = hexValue(text[index * 2])
            val low = hexValue(text[index * 2 + 1])
            out[index] = ((high shl 4) or low).toByte()
        }
        return out
    }

    fun isLowerHex(text: String, length: Int): Boolean {
        if (text.length != length) {
            return false
        }
        return text.all { it in '0'..'9' || it in 'a'..'f' }
    }

    private fun hexValue(symbol: Char): Int = when (symbol) {
        in '0'..'9' -> symbol - '0'
        in 'a'..'f' -> symbol - 'a' + 10
        in 'A'..'F' -> symbol - 'A' + 10
        else -> throw HandoffCryptoException("hex string has an invalid character")
    }

    private val HEX_DIGITS = "0123456789abcdef".toCharArray()
}
