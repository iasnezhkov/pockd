// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0
package dev.nonbiri.pockd.protocol

import java.io.File
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.nio.file.attribute.PosixFilePermissions
import org.json.JSONArray
import org.json.JSONObject

data class HandoffPairedSender(val kidHex: String, val label: String, val adoptedAt: Long)

class HandoffPairingStore(private val file: File) {
    @Volatile
    private var cache: Map<String, ByteArray>? = null

    @Volatile
    private var labels: Map<String, HandoffPairedSender> = emptyMap()

    fun keys(): Map<String, ByteArray> {
        cache?.let { return it }
        return synchronized(this) {
            cache ?: load().also { cache = it }
        }
    }

    fun senders(): List<HandoffPairedSender> {
        keys()
        return labels.values.sortedBy { it.label }
    }

    fun labelFor(kidHex: String?): String? {
        if (kidHex == null) {
            return null
        }
        keys()
        return labels[kidHex]?.label
    }

    fun kidForLabel(label: String): String? {
        keys()
        return labels.values.firstOrNull { it.label == label }?.kidHex
    }

    fun contains(kidHex: String): Boolean = keys().containsKey(kidHex)

    fun adopt(label: String, key: ByteArray): HandoffPairedSender {
        if (key.size != HandoffCrypto.KEY_SIZE) {
            throw HandoffCryptoException("a pairing key must be ${HandoffCrypto.KEY_SIZE} bytes")
        }
        if (!HandoffSchema.isPlainLabel(label) ||
            label.toByteArray(Charsets.UTF_8).size > HandoffCodec.PAIR_LABEL_MAX
        ) {
            throw HandoffCryptoException("a pairing label must be printable and short")
        }
        val kidHex = HandoffCrypto.toHex(HandoffCrypto.deriveKid(key))
        synchronized(this) {
            val current = keys().toMutableMap()
            val entries = labels.toMutableMap()
            current[kidHex] = key
            val sender = HandoffPairedSender(kidHex, label, System.currentTimeMillis() / 1000L)
            entries[kidHex] = sender
            persist(current, entries)
            return sender
        }
    }

    fun forget(kidHex: String) {
        synchronized(this) {
            val current = keys().toMutableMap()
            val entries = labels.toMutableMap()
            current.remove(kidHex)
            entries.remove(kidHex)
            persist(current, entries)
        }
    }

    fun clear() {
        synchronized(this) {
            persist(emptyMap(), emptyMap())
        }
    }

    private fun persist(
        current: Map<String, ByteArray>,
        entries: Map<String, HandoffPairedSender>,
    ) {
        val array = JSONArray()
        for ((kidHex, key) in current) {
            val sender = entries[kidHex] ?: HandoffPairedSender(kidHex, kidHex, 0L)
            array.put(
                JSONObject()
                    .put("kid", kidHex)
                    .put("label", sender.label)
                    .put("adopted", sender.adoptedAt)
                    .put("key", HandoffCrypto.toHex(key)),
            )
        }
        val document = JSONObject().put("v", VERSION).put("senders", array)
        val parentDir = file.parentFile
        if (parentDir != null && !parentDir.exists()) {
            parentDir.mkdirs()
        }
        val payload = document.toString().toByteArray(Charsets.UTF_8)
        val dirPath = (parentDir ?: file.absoluteFile.parentFile).toPath()
        val attrs = PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------"))
        val tmpPath = Files.createTempFile(dirPath, ".handoff-senders.", ".tmp", attrs)
        try {
            Files.write(tmpPath, payload)
            runCatching {
                Files.setPosixFilePermissions(tmpPath, PosixFilePermissions.fromString("rw-------"))
            }
            runCatching {
                Files.move(
                    tmpPath,
                    file.toPath(),
                    StandardCopyOption.ATOMIC_MOVE,
                    StandardCopyOption.REPLACE_EXISTING,
                )
            }.getOrElse {
                Files.move(tmpPath, file.toPath(), StandardCopyOption.REPLACE_EXISTING)
            }
        } catch (err: Throwable) {
            runCatching { Files.deleteIfExists(tmpPath) }
            throw err
        }
        cache = current
        labels = entries
    }

    private fun load(): Map<String, ByteArray> {
        if (!file.isFile) {
            labels = emptyMap()
            return emptyMap()
        }
        val raw = runCatching { file.readText(Charsets.UTF_8) }.getOrNull()
        if (raw.isNullOrBlank()) {
            labels = emptyMap()
            return emptyMap()
        }
        val document = runCatching { JSONObject(raw) }.getOrNull()
        if (document == null || document.optInt("v", 0) != VERSION) {
            labels = emptyMap()
            return emptyMap()
        }
        val array = document.optJSONArray("senders") ?: JSONArray()
        val out = LinkedHashMap<String, ByteArray>()
        val entries = LinkedHashMap<String, HandoffPairedSender>()
        for (index in 0 until array.length()) {
            val entry = array.optJSONObject(index) ?: continue
            val kidHex = entry.optString("kid", "")
            val keyHex = entry.optString("key", "")
            val label = entry.optString("label", kidHex)
            if (!HandoffCrypto.isLowerHex(kidHex, HandoffCrypto.KID_SIZE * 2)) {
                continue
            }
            if (!HandoffCrypto.isLowerHex(keyHex, HandoffCrypto.KEY_SIZE * 2)) {
                continue
            }
            if (!HandoffSchema.isPlainLabel(label)) {
                continue
            }
            val key = HandoffCrypto.fromHex(keyHex)
            if (HandoffCrypto.toHex(HandoffCrypto.deriveKid(key)) != kidHex) {
                continue
            }
            out[kidHex] = key
            entries[kidHex] = HandoffPairedSender(kidHex, label, entry.optLong("adopted", 0L))
        }
        labels = entries
        return out
    }

    companion object {
        const val FILE_NAME: String = "handoff-senders.json"
        private const val VERSION = 1
    }
}
