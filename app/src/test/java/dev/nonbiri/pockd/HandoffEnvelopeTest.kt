// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0
package dev.nonbiri.pockd

import dev.nonbiri.pockd.protocol.HandoffCodec
import dev.nonbiri.pockd.protocol.HandoffCodecException
import dev.nonbiri.pockd.protocol.HandoffCrypto
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class HandoffEnvelopeTest {
    private val pairKey = HandoffCrypto.fromHex(HandoffVectors.PAIR_KEY_HEX)
    private val pairKeys = mapOf(HandoffVectors.KID_HEX to pairKey)
    private val body = HandoffCodec.deflateRaw("hello handoff".toByteArray(Charsets.UTF_8))

    @Test
    fun unsignedEnvelopesRoundTrip() {
        val blob = HandoffCodec.encodeEnvelope(body, null)
        val envelope = HandoffCodec.decodeEnvelope(blob, emptyMap())
        assertArrayEquals(body, envelope.body)
        assertNull(envelope.kidHex)
        assertFalse(envelope.verified)
    }

    @Test
    fun signedEnvelopesVerifyAgainstTheKnownKey() {
        val blob = HandoffCodec.encodeEnvelope(body, pairKey)
        val envelope = HandoffCodec.decodeEnvelope(blob, pairKeys)
        assertTrue(envelope.verified)
        assertEquals(HandoffVectors.KID_HEX, envelope.kidHex)
    }

    @Test
    fun anUnknownKeyIdStaysUnverifiedWithoutFailing() {
        val blob = HandoffCodec.encodeEnvelope(body, pairKey)
        val envelope = HandoffCodec.decodeEnvelope(blob, emptyMap())
        assertFalse(envelope.verified)
        assertEquals(HandoffVectors.KID_HEX, envelope.kidHex)
    }

    @Test
    fun aSingleBitTamperInTheBodyBreaksTheMac() {
        val blob = HandoffCodec.encodeEnvelope(body, pairKey)
        val tampered = blob.copyOf()
        tampered[tampered.size - 1] = (tampered[tampered.size - 1].toInt() xor 0x01).toByte()
        assertThrows(HandoffCodecException::class.java) {
            HandoffCodec.decodeEnvelope(tampered, pairKeys)
        }
    }

    @Test
    fun aSingleBitTamperInTheTagBreaksTheMac() {
        val blob = HandoffCodec.encodeEnvelope(body, pairKey)
        val tampered = blob.copyOf()
        tampered[12] = (tampered[12].toInt() xor 0x80).toByte()
        assertThrows(HandoffCodecException::class.java) {
            HandoffCodec.decodeEnvelope(tampered, pairKeys)
        }
    }

    @Test
    fun aTamperedKeyIdSimplyMissesEveryPairedKey() {
        val blob = HandoffCodec.encodeEnvelope(body, pairKey)
        val tampered = blob.copyOf()
        tampered[4] = (tampered[4].toInt() xor 0xFF).toByte()
        val envelope = HandoffCodec.decodeEnvelope(tampered, pairKeys)
        assertFalse(envelope.verified)
    }

    @Test
    fun badMagicVersionAndReservedFlagsAreRefused() {
        val blob = HandoffCodec.encodeEnvelope(body, null)
        val badMagic = blob.copyOf().also { it[0] = 'Q'.code.toByte() }
        assertThrows(HandoffCodecException::class.java) {
            HandoffCodec.decodeEnvelope(badMagic, emptyMap())
        }
        val badVersion = blob.copyOf().also { it[2] = 2 }
        assertThrows(HandoffCodecException::class.java) {
            HandoffCodec.decodeEnvelope(badVersion, emptyMap())
        }
        for (bit in 1..7) {
            val reserved = blob.copyOf().also { it[3] = (1 shl bit).toByte() }
            assertThrows(HandoffCodecException::class.java) {
                HandoffCodec.decodeEnvelope(reserved, emptyMap())
            }
        }
    }

    @Test
    fun everyTruncationLengthIsRefused() {
        val blob = HandoffCodec.encodeEnvelope(body, pairKey)
        for (length in 0 until 4 + HandoffCrypto.KID_SIZE + HandoffCrypto.MAC_SIZE + 1) {
            assertThrows(HandoffCodecException::class.java) {
                HandoffCodec.decodeEnvelope(blob.copyOf(length), pairKeys)
            }
        }
    }

    @Test
    fun anOversizeBodyIsRefused() {
        val oversize = ByteArray(HandoffCodec.BRIEF_BODY_MAX + 1) { 0x41 }
        assertThrows(HandoffCodecException::class.java) {
            HandoffCodec.encodeEnvelope(oversize, null)
        }
        val blob = byteArrayOf('P'.code.toByte(), 'K'.code.toByte(), 1, 0) + oversize
        assertThrows(HandoffCodecException::class.java) {
            HandoffCodec.decodeEnvelope(blob, emptyMap())
        }
    }

    @Test
    fun textMustCarryAKnownPrefix() {
        assertThrows(HandoffCodecException::class.java) {
            HandoffCodec.decodeBriefText("PKD2:AAAA", emptyMap())
        }
        assertThrows(HandoffCodecException::class.java) {
            HandoffCodec.decodeBriefText("https://example.invalid", emptyMap())
        }
    }
}
