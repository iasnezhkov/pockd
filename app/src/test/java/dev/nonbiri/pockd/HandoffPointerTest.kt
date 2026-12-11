// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0
package dev.nonbiri.pockd

import dev.nonbiri.pockd.protocol.HandoffCrypto
import dev.nonbiri.pockd.protocol.HandoffPointerCodec
import dev.nonbiri.pockd.protocol.HandoffPointerException
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class HandoffPointerTest {
    private val pairKeys = mapOf(
        HandoffVectors.KID_HEX to HandoffCrypto.fromHex(HandoffVectors.PAIR_KEY_HEX),
    )

    @Test
    fun parsesThePythonGeneratedPointer() {
        val pointer = HandoffPointerCodec.parse(HandoffVectors.POINTER, pairKeys)
        assertEquals(HandoffPointerCodec.ROLE_GET, pointer.role)
        assertEquals("192.168.1.42", pointer.ip)
        assertEquals(49173, pointer.port)
        assertEquals(HandoffVectors.KID_HEX, pointer.kidHex)
        assertTrue(pointer.verified)
        assertEquals(HandoffVectors.PATH_TOKEN, pointer.pathToken)
        assertEquals(HandoffVectors.BUNDLE_EXPIRES_AT, pointer.expiresAt)
        assertEquals(HandoffVectors.BUNDLE_FRAME_SHA256, HandoffCrypto.toHex(pointer.digest))
    }

    @Test
    fun parameterOrderDoesNotMatter() {
        val query = HandoffVectors.POINTER.removePrefix(HandoffPointerCodec.PREFIX)
        val reordered = HandoffPointerCodec.PREFIX + query.split("&").reversed()
            .joinToString("&")
        val pointer = HandoffPointerCodec.parse(reordered, pairKeys)
        assertTrue(pointer.verified)
        assertEquals(49173, pointer.port)
    }

    @Test
    fun anUnknownKeyIdStaysUnverified() {
        val pointer = HandoffPointerCodec.parse(HandoffVectors.POINTER, emptyMap())
        assertFalse(pointer.verified)
        assertEquals(HandoffVectors.KID_HEX, pointer.kidHex)
    }

    @Test
    fun aTamperedMacIsRefused() {
        val tampered = HandoffVectors.POINTER.dropLast(1) +
            if (HandoffVectors.POINTER.last() == '0') "1" else "0"
        assertThrows(HandoffPointerException::class.java) {
            HandoffPointerCodec.parse(tampered, pairKeys)
        }
    }

    @Test
    fun aTamperedSizeBreaksTheMac() {
        val tampered = HandoffVectors.POINTER.replace("&s=365&", "&s=366&")
        assertThrows(HandoffPointerException::class.java) {
            HandoffPointerCodec.parse(tampered, pairKeys)
        }
    }

    @Test
    fun onlyPrivateLiteralAddressesAreAccepted() {
        for (allowed in listOf("10.1.2.3", "172.16.0.1", "192.168.1.42",
                "100.64.0.1", "fd00::1", "fe80::1")) {
            assertTrue(allowed, HandoffPointerCodec.isPrivateLiteralIp(allowed))
        }
        for (refused in listOf("8.8.8.8", "1.1.1.1", "0.0.0.0", "::", "255.255.255.255",
                "224.0.0.1", "172.32.0.1", "100.128.0.1", "evil.example", "localhost",
                "2001:4860:4860::8888", " 127.0.0.1", "01.1.1.1", "127.0.0.1.", "")) {
            assertFalse(refused, HandoffPointerCodec.isPrivateLiteralIp(refused))
        }
    }

    @Test
    fun loopbackAndLinkLocalAreRefusedOnThePhone() {
        for (refused in listOf("127.0.0.1", "127.1.2.3", "169.254.1.1", "169.254.169.254",
                "::1")) {
            assertFalse(refused, HandoffPointerCodec.isPrivateLiteralIp(refused))
            val hostile = HandoffVectors.POINTER.replace("ip=192.168.1.42", "ip=$refused")
            assertThrows(refused, HandoffPointerException::class.java) {
                HandoffPointerCodec.parse(hostile, pairKeys)
            }
        }
        assertTrue(
            HandoffPointerCodec.isPrivateLiteralIp("127.0.0.1", allowLoopbackForTest = true),
        )
        assertTrue(HandoffPointerCodec.isPrivateLiteralIp("::1", allowLoopbackForTest = true))
        assertFalse(
            HandoffPointerCodec.isPrivateLiteralIp("169.254.169.254", allowLoopbackForTest = true),
        )
    }

    @Test
    fun aPublicAddressInAPointerIsRefused() {
        val hostile = HandoffVectors.POINTER.replace("ip=192.168.1.42", "ip=8.8.8.8")
        assertThrows(HandoffPointerException::class.java) {
            HandoffPointerCodec.parse(hostile, pairKeys)
        }
        val named = HandoffVectors.POINTER.replace("ip=192.168.1.42", "ip=evil.example")
        assertThrows(HandoffPointerException::class.java) {
            HandoffPointerCodec.parse(named, pairKeys)
        }
        val unspecified = HandoffVectors.POINTER.replace("ip=192.168.1.42", "ip=0.0.0.0")
        assertThrows(HandoffPointerException::class.java) {
            HandoffPointerCodec.parse(unspecified, pairKeys)
        }
    }

    @Test
    fun portBoundsAreEnforced() {
        for (port in listOf("0", "65536", "-1", "80x", "")) {
            val probe = HandoffVectors.POINTER.replace("port=49173", "port=$port")
            assertThrows(port, HandoffPointerException::class.java) {
                HandoffPointerCodec.parse(probe, emptyMap())
            }
        }
    }

    @Test
    fun hexLengthsAndCharsetsAreEnforced() {
        val shortKey = HandoffVectors.POINTER.replace(
            "k=" + HandoffVectors.BUNDLE_KEY_HEX,
            "k=" + HandoffVectors.BUNDLE_KEY_HEX.dropLast(2),
        )
        assertThrows(HandoffPointerException::class.java) {
            HandoffPointerCodec.parse(shortKey, emptyMap())
        }
        val upperKey = HandoffVectors.POINTER.replace(
            "k=" + HandoffVectors.BUNDLE_KEY_HEX,
            "k=" + HandoffVectors.BUNDLE_KEY_HEX.uppercase(),
        )
        assertThrows(HandoffPointerException::class.java) {
            HandoffPointerCodec.parse(upperKey, emptyMap())
        }
    }

    @Test
    fun missingRepeatedAndUnknownParametersAreRefused() {
        assertThrows(HandoffPointerException::class.java) {
            HandoffPointerCodec.parse(
                HandoffVectors.POINTER.replace("&x=1796947260", ""),
                emptyMap(),
            )
        }
        assertThrows(HandoffPointerException::class.java) {
            HandoffPointerCodec.parse(HandoffVectors.POINTER + "&r=put", emptyMap())
        }
        assertThrows(HandoffPointerException::class.java) {
            HandoffPointerCodec.parse(HandoffVectors.POINTER + "&cmd=sh", emptyMap())
        }
        assertThrows(HandoffPointerException::class.java) {
            HandoffPointerCodec.parse(HandoffVectors.POINTER + "&kid", emptyMap())
        }
    }

    @Test
    fun kidAndMacMustTravelTogether() {
        val onlyKid = HandoffVectors.POINTER.substringBefore("&m=")
        assertThrows(HandoffPointerException::class.java) {
            HandoffPointerCodec.parse(onlyKid, pairKeys)
        }
    }

    @Test
    fun aPointerWithoutPairingParsesUnverified() {
        val bare = HandoffVectors.POINTER.substringBefore("&kid=")
        val pointer = HandoffPointerCodec.parse(bare, pairKeys)
        assertFalse(pointer.verified)
        assertNull(pointer.kidHex)
    }

    @Test
    fun roleMustBeGetOrPut() {
        val bad = HandoffVectors.POINTER.replace("r=get", "r=run")
        assertThrows(HandoffPointerException::class.java) {
            HandoffPointerCodec.parse(bad, emptyMap())
        }
    }

    @Test
    fun nonAsciiAndOversizePointersAreRefused() {
        assertThrows(HandoffPointerException::class.java) {
            HandoffPointerCodec.parse(HandoffVectors.POINTER + "&h=‮", emptyMap())
        }
        val padded = HandoffVectors.POINTER + "&m=" + "a".repeat(600)
        assertThrows(HandoffPointerException::class.java) {
            HandoffPointerCodec.parse(padded, emptyMap())
        }
        assertThrows(HandoffPointerException::class.java) {
            HandoffPointerCodec.parse("pockd-handoff://v2/bundle?r=get", emptyMap())
        }
    }

    @Test
    fun expiryUsesAClockSkewWindow() {
        val pointer = HandoffPointerCodec.parse(HandoffVectors.POINTER, pairKeys)
        assertFalse(pointer.expired(HandoffVectors.BUNDLE_EXPIRES_AT, 0L))
        assertFalse(
            pointer.expired(
                HandoffVectors.BUNDLE_EXPIRES_AT + HandoffPointerCodec.CLOCK_SKEW_SECONDS,
                HandoffPointerCodec.CLOCK_SKEW_SECONDS,
            ),
        )
        assertTrue(
            pointer.expired(
                HandoffVectors.BUNDLE_EXPIRES_AT + HandoffPointerCodec.CLOCK_SKEW_SECONDS + 1,
                HandoffPointerCodec.CLOCK_SKEW_SECONDS,
            ),
        )
        assertEquals(60L, pointer.secondsLeft(HandoffVectors.BUNDLE_EXPIRES_AT - 60L))
        assertEquals(30L, HandoffPointerCodec.CLOCK_SKEW_SECONDS)
        assertTrue(
            pointer.expired(HandoffVectors.BUNDLE_EXPIRES_AT + 31L,
                HandoffPointerCodec.CLOCK_SKEW_SECONDS),
        )
    }

    @Test
    fun servedBundlesAreVerifiedAgainstSizeAndDigest() {
        val pointer = HandoffPointerCodec.parse(HandoffVectors.POINTER, pairKeys)
        val frame = HandoffCrypto.fromHex(HandoffVectors.BUNDLE_FRAME_HEX)
        assertEquals(HandoffVectors.BUNDLE_TAR_LENGTH,
            HandoffPointerCodec.openServedBundle(frame, pointer).size)
        assertThrows(HandoffPointerException::class.java) {
            HandoffPointerCodec.openServedBundle(frame.copyOf(frame.size - 1), pointer)
        }
        val tampered = frame.copyOf().also { it[it.size - 1] = (it[it.size - 1] + 1).toByte() }
        assertThrows(HandoffPointerException::class.java) {
            HandoffPointerCodec.openServedBundle(tampered, pointer)
        }
    }
}
