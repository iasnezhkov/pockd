// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0
package dev.nonbiri.pockd.protocol

class HandoffBundleException(message: String) : Exception(message)

data class HandoffMember(val name: String, val size: Int, val offset: Int)

data class HandoffDiffStat(val files: Int, val added: Int, val removed: Int) {
    fun summary(): String = "$files files, +$added −$removed"
}

data class HandoffBundlePreview(
    val members: List<HandoffMember>,
    val briefMarkdown: String,
    val diffStat: HandoffDiffStat?,
    val patchHead: List<String>,
    val fileList: List<String>,
    val manifestRepo: String,
    val manifestBranch: String,
    val manifestCommit: String,
    val manifestAgent: String,
    val manifestDirty: Boolean,
    val transcriptRecords: Int,
    val transcriptSession: String,
    val redactions: List<String>,
)

object HandoffBundle {
    const val MAGIC: String = "PKDB"
    const val FRAME_VERSION: Int = 1
    const val MEMBER_COUNT_MAX: Int = 64
    const val MEMBER_SIZE_MAX: Int = 8388608
    const val BLOCK_SIZE: Int = 512
    const val PREFIX_OFFSET: Int = 345
    const val PREFIX_LENGTH: Int = 155
    const val PATCH_PREVIEW_LINES: Int = 200
    const val MEMBER_BRIEF: String = "brief.md"
    const val MEMBER_MANIFEST: String = "manifest.json"
    const val MEMBER_PATCH: String = "diff/work.patch"
    const val MEMBER_TRANSCRIPT: String = "transcript/session.jsonl"

    private val MEMBER_PATTERN = Regex(
        "^(?:manifest\\.json|brief\\.md|diff/[a-z]+\\.patch" +
            "|transcript/(?!\\.{1,2}$)[A-Za-z0-9._-]{1,80})$",
    )

    fun openFrame(
        blob: ByteArray,
        key: ByteArray,
        nonce: ByteArray,
        expiresAt: Long,
        kidHex: String?,
    ): ByteArray {
        val headerSize = MAGIC.length + 1 + HandoffCrypto.NONCE_SIZE
        if (blob.size < headerSize + HandoffCrypto.TAG_SIZE) {
            throw HandoffBundleException("bundle frame is too short to carry an aead payload")
        }
        if (String(blob, 0, MAGIC.length, Charsets.US_ASCII) != MAGIC) {
            throw HandoffBundleException("bundle frame has a bad magic")
        }
        if ((blob[MAGIC.length].toInt() and 0xFF) != FRAME_VERSION) {
            throw HandoffBundleException("bundle frame version is not supported")
        }
        val carried = blob.copyOfRange(MAGIC.length + 1, headerSize)
        if (!HandoffCrypto.constantTimeEquals(carried, nonce)) {
            throw HandoffBundleException("bundle frame nonce does not match the pointer")
        }
        val aad = HandoffCrypto.bundleAad(blob.size, expiresAt, kidHex)
        val plaintext = HandoffCrypto.decrypt(key, nonce,
            blob.copyOfRange(headerSize, blob.size), aad)
        return HandoffCodec.inflateRaw(plaintext, HandoffCodec.BUNDLE_TAR_MAX)
    }

    fun sealFrame(
        tar: ByteArray,
        key: ByteArray,
        nonce: ByteArray,
        expiresAt: Long,
        kidHex: String?,
    ): ByteArray {
        val plaintext = HandoffCodec.deflateRaw(tar)
        val size = MAGIC.length + 1 + HandoffCrypto.NONCE_SIZE + plaintext.size +
            HandoffCrypto.TAG_SIZE
        if (size > HandoffPointerCodec.BUNDLE_SERVED_MAX) {
            throw HandoffBundleException(
                "sealed bundle exceeds ${HandoffPointerCodec.BUNDLE_SERVED_MAX} bytes",
            )
        }
        val aad = HandoffCrypto.bundleAad(size, expiresAt, kidHex)
        val ciphertext = HandoffCrypto.encrypt(key, nonce, plaintext, aad)
        return MAGIC.toByteArray(Charsets.US_ASCII) + byteArrayOf(FRAME_VERSION.toByte()) +
            nonce + ciphertext
    }

    fun index(tar: ByteArray): List<HandoffMember> {
        if (tar.size % BLOCK_SIZE != 0 || tar.isEmpty()) {
            throw HandoffBundleException("bundle is not a block aligned tar archive")
        }
        val members = mutableListOf<HandoffMember>()
        val seen = mutableSetOf<String>()
        var offset = 0
        while (offset + BLOCK_SIZE <= tar.size) {
            if (isZeroBlock(tar, offset)) {
                break
            }
            if (members.size >= MEMBER_COUNT_MAX) {
                throw HandoffBundleException("bundle carries more than $MEMBER_COUNT_MAX members")
            }
            val name = readString(tar, offset, 100)
            if (!isZeroField(tar, offset + PREFIX_OFFSET, PREFIX_LENGTH)) {
                throw HandoffBundleException(
                    "bundle member $name carries a ustar path prefix",
                )
            }
            val typeFlag = tar[offset + 156].toInt().toChar()
            if (typeFlag != '0' && tar[offset + 156].toInt() != 0) {
                throw HandoffBundleException("bundle member $name is not a regular file")
            }
            if (!MEMBER_PATTERN.matches(name)) {
                throw HandoffBundleException("bundle member $name is not on the allow list")
            }
            if (name.split("/").size > 3) {
                throw HandoffBundleException("bundle member $name is nested too deeply")
            }
            if (!seen.add(name)) {
                throw HandoffBundleException("bundle repeats member $name")
            }
            val size = readOctal(tar, offset + 124, 12, name)
            if (size > MEMBER_SIZE_MAX) {
                throw HandoffBundleException("bundle member $name exceeds $MEMBER_SIZE_MAX bytes")
            }
            val body = offset + BLOCK_SIZE
            val padded = (size + BLOCK_SIZE - 1) / BLOCK_SIZE * BLOCK_SIZE
            if (body.toLong() + padded.toLong() > tar.size.toLong()) {
                throw HandoffBundleException("bundle member $name is truncated")
            }
            members.add(HandoffMember(name, size, body))
            offset = body + padded
        }
        if (members.isEmpty()) {
            throw HandoffBundleException("bundle carries no members")
        }
        return members
    }

    fun read(tar: ByteArray, members: List<HandoffMember>, name: String): ByteArray? {
        val member = members.firstOrNull { it.name == name } ?: return null
        return tar.copyOfRange(member.offset, member.offset + member.size)
    }

    fun text(tar: ByteArray, members: List<HandoffMember>, name: String): String? =
        read(tar, members, name)?.toString(Charsets.UTF_8)

    fun parseDiffStat(patch: String): HandoffDiffStat {
        var files = 0
        var added = 0
        var removed = 0
        for (line in patch.lineSequence()) {
            when {
                line.startsWith("diff --git ") -> files += 1
                line.startsWith("+++") || line.startsWith("---") -> Unit
                line.startsWith("+") -> added += 1
                line.startsWith("-") -> removed += 1
            }
        }
        return HandoffDiffStat(files, added, removed)
    }

    fun preview(tar: ByteArray): HandoffBundlePreview {
        val members = index(tar)
        val manifest = text(tar, members, MEMBER_MANIFEST)
        val document = manifest?.let {
            runCatching { org.json.JSONObject(it) }.getOrNull()
        }
        val patch = text(tar, members, MEMBER_PATCH)
        val diffStat = patch?.let { parseDiffStat(it) }
        val patchHead = patch?.lineSequence()?.take(PATCH_PREVIEW_LINES)
            ?.map { HandoffSchema.sanitizeForDisplay(it) }?.toList() ?: emptyList()
        val fileList = mutableListOf<String>()
        document?.optJSONArray("files")?.let { array ->
            for (index in 0 until array.length()) {
                fileList.add(HandoffSchema.sanitizeForDisplay(array.optString(index, "")))
            }
        }
        val redactions = mutableListOf<String>()
        document?.optJSONArray("redacted")?.let { array ->
            for (index in 0 until array.length()) {
                redactions.add(HandoffSchema.sanitizeForDisplay(array.optString(index, "")))
            }
        }
        val transcript = document?.optJSONObject("transcript")
        return HandoffBundlePreview(
            members = members,
            briefMarkdown = HandoffSchema.sanitizeForDisplay(
                text(tar, members, MEMBER_BRIEF).orEmpty(),
            ),
            diffStat = diffStat,
            patchHead = patchHead,
            fileList = fileList,
            manifestRepo = HandoffSchema.sanitizeForDisplay(document?.optString("repo", "")
                .orEmpty()),
            manifestBranch = HandoffSchema.sanitizeForDisplay(document?.optString("branch", "")
                .orEmpty()),
            manifestCommit = HandoffSchema.sanitizeForDisplay(document?.optString("commit", "")
                .orEmpty()),
            manifestAgent = HandoffSchema.sanitizeForDisplay(document?.optString("agent", "")
                .orEmpty()),
            manifestDirty = document?.optBoolean("dirty", false) ?: false,
            transcriptRecords = transcript?.optInt("records", 0) ?: 0,
            transcriptSession = HandoffSchema.sanitizeForDisplay(
                transcript?.optString("session", "").orEmpty(),
            ),
            redactions = redactions,
        )
    }

    private fun isZeroBlock(tar: ByteArray, offset: Int): Boolean =
        isZeroField(tar, offset, BLOCK_SIZE)

    private fun isZeroField(tar: ByteArray, offset: Int, length: Int): Boolean {
        for (index in offset until offset + length) {
            if (tar[index].toInt() != 0) {
                return false
            }
        }
        return true
    }

    private fun readString(tar: ByteArray, offset: Int, length: Int): String {
        var end = offset
        while (end < offset + length && tar[end].toInt() != 0) {
            end += 1
        }
        val raw = String(tar, offset, end - offset, Charsets.UTF_8)
        if (raw.any { it.code < 0x20 || it.code == 0x7F }) {
            throw HandoffBundleException("bundle member name carries a control character")
        }
        return raw
    }

    private fun readOctal(tar: ByteArray, offset: Int, length: Int, name: String): Int {
        var value = 0L
        for (index in offset until offset + length) {
            val symbol = tar[index].toInt().toChar()
            if (symbol == '\u0000' || symbol == ' ') {
                break
            }
            if (symbol < '0' || symbol > '7') {
                throw HandoffBundleException("bundle member $name has a malformed size field")
            }
            value = value * 8 + (symbol - '0')
            if (value > MEMBER_SIZE_MAX.toLong()) {
                throw HandoffBundleException("bundle member $name exceeds $MEMBER_SIZE_MAX bytes")
            }
        }
        return value.toInt()
    }
}
