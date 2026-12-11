// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0
package dev.nonbiri.pockd

import dev.nonbiri.pockd.protocol.HandoffBundle
import dev.nonbiri.pockd.protocol.HandoffBundleException
import dev.nonbiri.pockd.protocol.HandoffCrypto
import dev.nonbiri.pockd.protocol.HandoffCryptoException
import dev.nonbiri.pockd.protocol.ProtocolFrames
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class HandoffCryptoTest {
    @Test
    fun hmacMatchesRfc4231OnRawKeys() {
        assertEquals(
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
            HandoffCrypto.toHex(
                HandoffCrypto.hmacRaw(
                    ByteArray(20) { 0x0b },
                    "Hi There".toByteArray(Charsets.US_ASCII),
                ),
            ),
        )
        assertEquals(
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
            HandoffCrypto.toHex(
                HandoffCrypto.hmacRaw(
                    "Jefe".toByteArray(Charsets.US_ASCII),
                    "what do ya want for nothing?".toByteArray(Charsets.US_ASCII),
                ),
            ),
        )
    }

    @Test
    fun rawKeyHmacDiffersFromTheHexStringKeyedProofHelper() {
        val tokenHex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
        val message = "pockd-handoff-kid-v1"
        val rawKeyed = HandoffCrypto.toHex(
            HandoffCrypto.hmacRaw(
                HandoffCrypto.fromHex(tokenHex),
                message.toByteArray(Charsets.US_ASCII),
            ),
        )
        val hexKeyed = ProtocolFrames.hmacSha256Hex(tokenHex, message)
        assertNotEquals(hexKeyed, rawKeyed)
    }

    @Test
    fun aesGcmMatchesTheGcmSpecVectors() {
        assertAead(
            key = "0".repeat(64),
            nonce = "0".repeat(24),
            plaintext = "",
            aad = "",
            ciphertext = "",
            tag = "530f8afbc74536b9a963b4f1c4cb738b",
        )
        assertAead(
            key = "0".repeat(64),
            nonce = "0".repeat(24),
            plaintext = "0".repeat(32),
            aad = "",
            ciphertext = "cea7403d4d606b6e074ec5d3baf39d18",
            tag = "d0d1c8a799996bf0265b98b5d48ab919",
        )
        assertAead(
            key = "feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308",
            nonce = "cafebabefacedbaddecaf888",
            plaintext = PLAINTEXT_64,
            aad = "",
            ciphertext = CIPHERTEXT_256_64,
            tag = "b094dac5d93471bdec1a502270e3cc6c",
        )
    }

    @Test
    fun aesGcmRefusesAadMismatchTagTamperAndWrongKeys() {
        val key = HandoffCrypto.fromHex(HandoffVectors.BUNDLE_KEY_HEX)
        val nonce = HandoffCrypto.fromHex(HandoffVectors.BUNDLE_NONCE_HEX)
        val plaintext = "pockd".toByteArray(Charsets.US_ASCII)
        val aad = HandoffCrypto.bundleAad(365, HandoffVectors.BUNDLE_EXPIRES_AT,
            HandoffVectors.KID_HEX)
        val sealed = HandoffCrypto.encrypt(key, nonce, plaintext, aad)
        assertArrayEquals(plaintext, HandoffCrypto.decrypt(key, nonce, sealed, aad))
        assertThrows(HandoffCryptoException::class.java) {
            HandoffCrypto.decrypt(key, nonce, sealed,
                HandoffCrypto.bundleAad(366, HandoffVectors.BUNDLE_EXPIRES_AT,
                    HandoffVectors.KID_HEX))
        }
        assertThrows(HandoffCryptoException::class.java) {
            HandoffCrypto.decrypt(key, nonce, sealed,
                HandoffCrypto.bundleAad(365, HandoffVectors.BUNDLE_EXPIRES_AT, null))
        }
        val tampered = sealed.copyOf()
        tampered[tampered.size - 1] = (tampered[tampered.size - 1].toInt() xor 1).toByte()
        assertThrows(HandoffCryptoException::class.java) {
            HandoffCrypto.decrypt(key, nonce, tampered, aad)
        }
        val wrongKey = key.copyOf().also { it[0] = (it[0].toInt() xor 1).toByte() }
        assertThrows(HandoffCryptoException::class.java) {
            HandoffCrypto.decrypt(wrongKey, nonce, sealed, aad)
        }
    }

    @Test
    fun theBundleFrameFromPythonDecryptsAndInflates() {
        val frame = HandoffCrypto.fromHex(HandoffVectors.BUNDLE_FRAME_HEX)
        assertEquals(HandoffVectors.BUNDLE_FRAME_SHA256,
            HandoffCrypto.toHex(HandoffCrypto.sha256(frame)))
        val tar = HandoffBundle.openFrame(
            frame,
            HandoffCrypto.fromHex(HandoffVectors.BUNDLE_KEY_HEX),
            HandoffCrypto.fromHex(HandoffVectors.BUNDLE_NONCE_HEX),
            HandoffVectors.BUNDLE_EXPIRES_AT,
            HandoffVectors.KID_HEX,
        )
        assertEquals(HandoffVectors.BUNDLE_TAR_LENGTH, tar.size)
        assertEquals(HandoffVectors.BUNDLE_TAR_SHA256,
            HandoffCrypto.toHex(HandoffCrypto.sha256(tar)))
    }

    @Test
    fun theBundleFrameRefusesAWrongNonceOrExpiry() {
        val frame = HandoffCrypto.fromHex(HandoffVectors.BUNDLE_FRAME_HEX)
        val key = HandoffCrypto.fromHex(HandoffVectors.BUNDLE_KEY_HEX)
        val nonce = HandoffCrypto.fromHex(HandoffVectors.BUNDLE_NONCE_HEX)
        assertThrows(HandoffBundleException::class.java) {
            HandoffBundle.openFrame(frame, key, nonce.copyOf().also { it[0] = 0 },
                HandoffVectors.BUNDLE_EXPIRES_AT, HandoffVectors.KID_HEX)
        }
        assertThrows(HandoffCryptoException::class.java) {
            HandoffBundle.openFrame(frame, key, nonce, HandoffVectors.BUNDLE_EXPIRES_AT + 1,
                HandoffVectors.KID_HEX)
        }
    }

    @Test
    fun kidAndPathTokenDerivationMatchThePythonSender() {
        val pairKey = HandoffCrypto.fromHex(HandoffVectors.PAIR_KEY_HEX)
        assertEquals(HandoffVectors.KID_HEX,
            HandoffCrypto.toHex(HandoffCrypto.deriveKid(pairKey)))
        assertEquals(
            HandoffVectors.PATH_TOKEN,
            HandoffCrypto.derivePathToken(HandoffCrypto.fromHex(HandoffVectors.BUNDLE_KEY_HEX)),
        )
    }

    @Test
    fun randomBytesAreFreshPerCall() {
        val first = HandoffCrypto.randomBytes(HandoffCrypto.NONCE_SIZE)
        val second = HandoffCrypto.randomBytes(HandoffCrypto.NONCE_SIZE)
        assertEquals(HandoffCrypto.NONCE_SIZE, first.size)
        assertFalse(first.contentEquals(second))
    }

    @Test
    fun constantTimeEqualsComparesLengthAndContent() {
        assertTrue(HandoffCrypto.constantTimeEquals(byteArrayOf(1, 2), byteArrayOf(1, 2)))
        assertFalse(HandoffCrypto.constantTimeEquals(byteArrayOf(1, 2), byteArrayOf(1, 3)))
        assertFalse(HandoffCrypto.constantTimeEquals(byteArrayOf(1), byteArrayOf(1, 2)))
    }

    @Test
    fun hexHelpersRefuseMalformedInput() {
        assertThrows(HandoffCryptoException::class.java) { HandoffCrypto.fromHex("abc") }
        assertThrows(HandoffCryptoException::class.java) { HandoffCrypto.fromHex("zz") }
        assertFalse(HandoffCrypto.isLowerHex("AA", 2))
        assertTrue(HandoffCrypto.isLowerHex("aa", 2))
        assertFalse(HandoffCrypto.isLowerHex("aa", 4))
    }

    private fun assertAead(
        key: String,
        nonce: String,
        plaintext: String,
        aad: String,
        ciphertext: String,
        tag: String,
    ) {
        val sealed = HandoffCrypto.encrypt(
            HandoffCrypto.fromHex(key),
            HandoffCrypto.fromHex(nonce),
            HandoffCrypto.fromHex(plaintext),
            HandoffCrypto.fromHex(aad),
        )
        assertEquals(ciphertext + tag, HandoffCrypto.toHex(sealed))
        assertArrayEquals(
            HandoffCrypto.fromHex(plaintext),
            HandoffCrypto.decrypt(
                HandoffCrypto.fromHex(key),
                HandoffCrypto.fromHex(nonce),
                sealed,
                HandoffCrypto.fromHex(aad),
            ),
        )
    }

    private companion object {
        const val PLAINTEXT_64 =
            "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72" +
                "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b391aafd255"
        const val CIPHERTEXT_256_64 =
            "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa" +
                "8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662898015ad"
    }
}
