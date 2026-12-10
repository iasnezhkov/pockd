// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0
package dev.nonbiri.pockd

import dev.nonbiri.pockd.protocol.HandoffCodec
import dev.nonbiri.pockd.protocol.HandoffCodecException
import dev.nonbiri.pockd.protocol.HandoffCrypto
import kotlin.random.Random
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class HandoffCodecTest {
    @Test
    fun base45MatchesTheRfc9285Vectors() {
        assertEquals("BB8", HandoffCodec.base45Encode("AB".toByteArray(Charsets.US_ASCII)))
        assertEquals(
            "%69 VD92EX0",
            HandoffCodec.base45Encode("Hello!!".toByteArray(Charsets.US_ASCII)),
        )
        assertEquals(
            "UJCLQE7W581",
            HandoffCodec.base45Encode("base-45".toByteArray(Charsets.US_ASCII)),
        )
        assertEquals("QED8WEX0", HandoffCodec.base45Encode("ietf!".toByteArray(Charsets.US_ASCII)))
        assertEquals("AB", String(HandoffCodec.base45Decode("BB8"), Charsets.US_ASCII))
        assertEquals("ietf!", String(HandoffCodec.base45Decode("QED8WEX0"), Charsets.US_ASCII))
    }

    @Test
    fun base45RoundTripsEveryTailLength() {
        val random = Random(20261210)
        for (length in 0..260) {
            val payload = random.nextBytes(length)
            val encoded = HandoffCodec.base45Encode(payload)
            assertArrayEquals(payload, HandoffCodec.base45Decode(encoded))
        }
    }

    @Test
    fun base45RefusesIllegalInput() {
        assertThrows(HandoffCodecException::class.java) { HandoffCodec.base45Decode("ab") }
        assertThrows(HandoffCodecException::class.java) { HandoffCodec.base45Decode("B") }
        assertThrows(HandoffCodecException::class.java) { HandoffCodec.base45Decode("BB8B") }
        assertThrows(HandoffCodecException::class.java) { HandoffCodec.base45Decode("::::::") }
        assertThrows(HandoffCodecException::class.java) { HandoffCodec.base45Decode("ZZ") }
    }

    @Test
    fun base64UrlRoundTripsAndRefusesStandardAlphabet() {
        val random = Random(7)
        for (length in 0..64) {
            val payload = random.nextBytes(length)
            val encoded = HandoffCodec.base64UrlEncode(payload)
            assertTrue(encoded.none { it == '=' || it == '+' || it == '/' })
            assertArrayEquals(payload, HandoffCodec.base64UrlDecode(encoded))
        }
        assertThrows(HandoffCodecException::class.java) { HandoffCodec.base64UrlDecode("ab+c") }
        assertThrows(HandoffCodecException::class.java) { HandoffCodec.base64UrlDecode("ab=") }
    }

    @Test
    fun deflateRoundTripsAndRefusesZlibHeaders() {
        val payload = "pockd handoff ".repeat(64).toByteArray(Charsets.UTF_8)
        val raw = HandoffCodec.deflateRaw(payload)
        assertArrayEquals(payload, HandoffCodec.inflateRaw(raw, 1 shl 20))
        val zlibFramed = byteArrayOf(0x78, 0x9C.toByte()) + raw
        assertThrows(HandoffCodecException::class.java) {
            HandoffCodec.inflateRaw(zlibFramed, 1 shl 20)
        }
        assertThrows(HandoffCodecException::class.java) { HandoffCodec.inflateRaw(raw, 16) }
        assertThrows(HandoffCodecException::class.java) {
            HandoffCodec.inflateRaw(ByteArray(0), 1024)
        }
        assertThrows(HandoffCodecException::class.java) {
            HandoffCodec.inflateRaw(raw + byteArrayOf(1, 2, 3), 1 shl 20)
        }
    }

    @Test
    fun deflateRefusesBombsAboveTheRatioCap() {
        val bomb = HandoffCodec.deflateRaw(ByteArray(1 shl 18))
        assertTrue(bomb.size * HandoffCodec.INFLATE_RATIO_MAX < (1 shl 18))
        assertThrows(HandoffCodecException::class.java) {
            HandoffCodec.inflateRaw(bomb, HandoffCodec.BUNDLE_TAR_MAX)
        }
    }

    @Test
    fun decodesThePythonGeneratedSignedBrief() {
        val pairKeys = mapOf(HandoffVectors.KID_HEX to
            HandoffCrypto.fromHex(HandoffVectors.PAIR_KEY_HEX))
        val envelope = HandoffCodec.decodeBriefText(HandoffVectors.BRIEF_QR, pairKeys)
        assertTrue(envelope.verified)
        assertEquals(HandoffVectors.KID_HEX, envelope.kidHex)
        val json = HandoffCodec.inflateRaw(envelope.body, HandoffCodec.BRIEF_JSON_MAX)
            .toString(Charsets.UTF_8)
        assertEquals(HandoffVectors.BRIEF_JSON, json)
    }

    @Test
    fun decodesThePythonGeneratedTextForm() {
        val pairKeys = mapOf(HandoffVectors.KID_HEX to
            HandoffCrypto.fromHex(HandoffVectors.PAIR_KEY_HEX))
        val envelope = HandoffCodec.decodeBriefText(HandoffVectors.BRIEF_TEXT, pairKeys)
        assertTrue(envelope.verified)
        val json = HandoffCodec.inflateRaw(envelope.body, HandoffCodec.BRIEF_JSON_MAX)
            .toString(Charsets.UTF_8)
        assertEquals(HandoffVectors.BRIEF_JSON, json)
    }

    @Test
    fun encodesByteForByteLikeThePythonSender() {
        val pairKey = HandoffCrypto.fromHex(HandoffVectors.PAIR_KEY_HEX)
        assertEquals(
            HandoffVectors.BRIEF_QR,
            HandoffCodec.encodeBriefText(HandoffVectors.BRIEF_JSON, pairKey, false),
        )
        assertEquals(
            HandoffVectors.BRIEF_QR_UNSIGNED,
            HandoffCodec.encodeBriefText(HandoffVectors.BRIEF_JSON, null, false),
        )
        assertEquals(
            HandoffVectors.BRIEF_TEXT,
            HandoffCodec.encodeBriefText(HandoffVectors.BRIEF_JSON, pairKey, true),
        )
    }

    @Test
    fun theQrFormStaysInsideTheAlphanumericCharset() {
        val body = HandoffVectors.BRIEF_QR.removePrefix(HandoffCodec.QR_PREFIX)
        val alphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:"
        assertTrue(body.all { it in alphabet })
        assertTrue(HandoffVectors.BRIEF_QR.none { it.isLowerCase() })
    }
}
