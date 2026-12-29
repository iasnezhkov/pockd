// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0
package dev.nonbiri.pockd

import dev.nonbiri.pockd.protocol.HandoffCodec
import dev.nonbiri.pockd.protocol.HandoffCrypto
import dev.nonbiri.pockd.protocol.HandoffCryptoException
import dev.nonbiri.pockd.protocol.HandoffPairingStore
import java.io.File
import java.nio.file.Files
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class HandoffPairingStoreTest {
    @Test
    fun adoptsAndReloadsASenderKey() {
        withStore { file ->
            val store = HandoffPairingStore(file)
            assertTrue(store.senders().isEmpty())
            val key = HandoffCrypto.fromHex(HandoffVectors.PAIR_KEY_HEX)
            val sender = store.adopt("studio", key)
            assertEquals(HandoffVectors.KID_HEX, sender.kidHex)
            assertEquals("studio", sender.label)
            assertTrue(store.contains(HandoffVectors.KID_HEX))
            assertEquals("studio", store.labelFor(HandoffVectors.KID_HEX))

            val reloaded = HandoffPairingStore(file)
            assertEquals("studio", reloaded.labelFor(HandoffVectors.KID_HEX))
            assertEquals(1, reloaded.senders().size)
            assertTrue(
                reloaded.keys().getValue(HandoffVectors.KID_HEX).contentEquals(key),
            )
        }
    }

    @Test
    fun replacingAKeyIdKeepsOneEntry() {
        withStore { file ->
            val store = HandoffPairingStore(file)
            val key = HandoffCrypto.fromHex(HandoffVectors.PAIR_KEY_HEX)
            store.adopt("studio", key)
            store.adopt("studio renamed", key)
            assertEquals(1, store.senders().size)
            assertEquals("studio renamed", store.labelFor(HandoffVectors.KID_HEX))
        }
    }

    @Test
    fun aLabelCollisionIsVisibleThroughKidForLabel() {
        withStore { file ->
            val store = HandoffPairingStore(file)
            val first = HandoffCrypto.fromHex(HandoffVectors.PAIR_KEY_HEX)
            store.adopt("studio", first)
            assertEquals(HandoffVectors.KID_HEX, store.kidForLabel("studio"))
            assertNull(store.kidForLabel("laptop"))
            val hostile = HandoffCrypto.randomBytes(HandoffCrypto.KEY_SIZE)
            val hostileKid = HandoffCrypto.toHex(HandoffCrypto.deriveKid(hostile))
            assertNotEquals(hostileKid, store.kidForLabel("studio"))
            store.adopt("studio", hostile)
            assertEquals(2, store.senders().size)
            assertEquals(listOf("studio", "studio"), store.senders().map { it.label })
            assertNotNull(store.kidForLabel("studio"))
            val reloaded = HandoffPairingStore(file)
            assertEquals(2, reloaded.senders().size)
        }
    }

    @Test
    fun twoDistinctKeysCoexist() {
        withStore { file ->
            val store = HandoffPairingStore(file)
            store.adopt("studio", HandoffCrypto.fromHex(HandoffVectors.PAIR_KEY_HEX))
            val other = HandoffCrypto.randomBytes(HandoffCrypto.KEY_SIZE)
            val sender = store.adopt("laptop", other)
            assertEquals(2, store.senders().size)
            assertEquals(listOf("laptop", "studio"), store.senders().map { it.label })
            assertTrue(store.contains(sender.kidHex))
        }
    }

    @Test
    fun forgettingRemovesOnlyThatSender() {
        withStore { file ->
            val store = HandoffPairingStore(file)
            store.adopt("studio", HandoffCrypto.fromHex(HandoffVectors.PAIR_KEY_HEX))
            val other = store.adopt("laptop", HandoffCrypto.randomBytes(HandoffCrypto.KEY_SIZE))
            store.forget(HandoffVectors.KID_HEX)
            assertFalse(store.contains(HandoffVectors.KID_HEX))
            assertTrue(store.contains(other.kidHex))
            assertEquals(1, HandoffPairingStore(file).senders().size)
        }
    }

    @Test
    fun clearDropsEverySender() {
        withStore { file ->
            val store = HandoffPairingStore(file)
            store.adopt("studio", HandoffCrypto.fromHex(HandoffVectors.PAIR_KEY_HEX))
            store.clear()
            assertTrue(store.senders().isEmpty())
            assertTrue(HandoffPairingStore(file).keys().isEmpty())
        }
    }

    @Test
    fun aMalformedKeyOrLabelIsRefused() {
        withStore { file ->
            val store = HandoffPairingStore(file)
            assertThrows(HandoffCryptoException::class.java) {
                store.adopt("studio", ByteArray(16))
            }
            assertThrows(HandoffCryptoException::class.java) {
                store.adopt("", HandoffCrypto.randomBytes(HandoffCrypto.KEY_SIZE))
            }
            assertThrows(HandoffCryptoException::class.java) {
                store.adopt("a‮b", HandoffCrypto.randomBytes(HandoffCrypto.KEY_SIZE))
            }
            assertThrows(HandoffCryptoException::class.java) {
                store.adopt("x".repeat(HandoffCodec.PAIR_LABEL_MAX + 1),
                    HandoffCrypto.randomBytes(HandoffCrypto.KEY_SIZE))
            }
        }
    }

    @Test
    fun aCorruptFileLoadsAsEmptyInsteadOfThrowing() {
        withStore { file ->
            file.writeText("{not json", Charsets.UTF_8)
            assertTrue(HandoffPairingStore(file).keys().isEmpty())
            file.writeText("{\"v\":9,\"senders\":[]}", Charsets.UTF_8)
            assertTrue(HandoffPairingStore(file).keys().isEmpty())
            file.writeText("", Charsets.UTF_8)
            assertTrue(HandoffPairingStore(file).keys().isEmpty())
        }
    }

    @Test
    fun entriesWhoseKeyIdDoesNotMatchTheKeyAreDropped() {
        withStore { file ->
            file.writeText(
                "{\"v\":1,\"senders\":[{\"kid\":\"0000000000000000\",\"label\":\"spoof\"," +
                    "\"adopted\":1,\"key\":\"" + HandoffVectors.PAIR_KEY_HEX + "\"}]}",
                Charsets.UTF_8,
            )
            val store = HandoffPairingStore(file)
            assertTrue(store.keys().isEmpty())
            assertNull(store.labelFor("0000000000000000"))
        }
    }

    @Test
    fun entriesWithMalformedHexOrLabelsAreDropped() {
        withStore { file ->
            file.writeText(
                "{\"v\":1,\"senders\":[" +
                    "{\"kid\":\"zz\",\"label\":\"a\",\"key\":\"" +
                    HandoffVectors.PAIR_KEY_HEX + "\"}," +
                    "{\"kid\":\"" + HandoffVectors.KID_HEX + "\",\"label\":\"a\\u202eb\"," +
                    "\"key\":\"" + HandoffVectors.PAIR_KEY_HEX + "\"}]}",
                Charsets.UTF_8,
            )
            assertTrue(HandoffPairingStore(file).keys().isEmpty())
        }
    }

    @Test
    fun theStoreFileIsOwnerOnly() {
        withStore { file ->
            val store = HandoffPairingStore(file)
            store.adopt("studio", HandoffCrypto.fromHex(HandoffVectors.PAIR_KEY_HEX))
            assertTrue(file.isFile)
            assertTrue(file.canRead())
            val permissions = runCatching {
                Files.getPosixFilePermissions(file.toPath()).map { it.toString() }
            }.getOrNull()
            if (permissions != null) {
                assertTrue(permissions.none { it.startsWith("OTHERS") })
                assertTrue(permissions.none { it.startsWith("GROUP") })
            }
            val leftovers = file.parentFile?.listFiles()?.filter { it.name.endsWith(".tmp") }.orEmpty()
            assertTrue(leftovers.isEmpty())
        }
    }

    @Test
    fun theDecodedPairingPayloadCarriesTheLabelAndKey() {
        val key = HandoffCrypto.fromHex(HandoffVectors.PAIR_KEY_HEX)
        val label = "studio"
        val raw = byteArrayOf(1, label.length.toByte()) +
            label.toByteArray(Charsets.UTF_8) + key
        val payload = HandoffCodec.PAIR_PREFIX + HandoffCodec.base45Encode(raw)
        val (decodedLabel, decodedKey) = HandoffCodec.decodePairPayload(payload)
        assertEquals(label, decodedLabel)
        assertTrue(decodedKey.contentEquals(key))
    }

    @Test
    fun aMalformedPairingPayloadIsRefused() {
        val key = HandoffCrypto.fromHex(HandoffVectors.PAIR_KEY_HEX)
        val tooShort = HandoffCodec.PAIR_PREFIX +
            HandoffCodec.base45Encode(byteArrayOf(1, 6) + "studio".toByteArray() + key.copyOf(16))
        assertThrows(Exception::class.java) { HandoffCodec.decodePairPayload(tooShort) }
        val badVersion = HandoffCodec.PAIR_PREFIX +
            HandoffCodec.base45Encode(byteArrayOf(9, 6) + "studio".toByteArray() + key)
        assertThrows(Exception::class.java) { HandoffCodec.decodePairPayload(badVersion) }
        assertThrows(Exception::class.java) { HandoffCodec.decodePairPayload("PKD1:AAAA") }
    }

    private fun withStore(body: (File) -> Unit) {
        val directory = Files.createTempDirectory("pockd-pairing").toFile()
        try {
            body(File(directory, HandoffPairingStore.FILE_NAME))
        } finally {
            directory.deleteRecursively()
        }
    }
}
