// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0
package dev.nonbiri.pockd

import dev.nonbiri.pockd.protocol.HandoffBundle
import dev.nonbiri.pockd.protocol.HandoffBundleException
import dev.nonbiri.pockd.protocol.HandoffCrypto
import dev.nonbiri.pockd.protocol.HandoffSchema
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class HandoffBundleIndexTest {
    @Test
    fun indexesThePythonGeneratedBundle() {
        val tar = pythonTar()
        val members = HandoffBundle.index(tar)
        assertEquals(
            listOf("brief.md", "diff/work.patch", "manifest.json"),
            members.map { it.name },
        )
        assertTrue(members.all { it.size > 0 })
        assertEquals(
            "# pockd handoff\n\n- repo: pockd\n",
            HandoffBundle.text(tar, members, HandoffBundle.MEMBER_BRIEF),
        )
        assertNull(HandoffBundle.text(tar, members, HandoffBundle.MEMBER_TRANSCRIPT))
    }

    @Test
    fun previewSummarisesTheManifestAndDiff() {
        val preview = HandoffBundle.preview(pythonTar())
        assertEquals("pockd", preview.manifestRepo)
        assertEquals("release/0.3.0", preview.manifestBranch)
        assertEquals("b".repeat(40), preview.manifestCommit)
        assertEquals("claude", preview.manifestAgent)
        assertTrue(preview.manifestDirty)
        assertEquals(listOf("daemon/Server.h"), preview.fileList)
        assertEquals(1, preview.diffStat?.files)
        assertEquals(2, preview.diffStat?.added)
        assertEquals(1, preview.diffStat?.removed)
        assertEquals("1 files, +2 −1", preview.diffStat?.summary())
        assertTrue(preview.patchHead.first().startsWith("diff --git"))
        assertEquals(0, preview.transcriptRecords)
    }

    @Test
    fun diffStatIgnoresHeaderLines() {
        val stat = HandoffBundle.parseDiffStat(
            "diff --git a/x b/x\nindex 1..2 100644\n--- a/x\n+++ b/x\n@@ -1 +1,2 @@\n+a\n+b\n-c\n",
        )
        assertEquals(1, stat.files)
        assertEquals(2, stat.added)
        assertEquals(1, stat.removed)
    }

    @Test
    fun aTraversalMemberIsRefusedBeforeAnyWrite() {
        assertThrows(HandoffBundleException::class.java) {
            HandoffBundle.index(tarOf(listOf(entry("../escape.json", "x"))))
        }
        assertThrows(HandoffBundleException::class.java) {
            HandoffBundle.index(tarOf(listOf(entry("/etc/passwd", "x"))))
        }
        assertThrows(HandoffBundleException::class.java) {
            HandoffBundle.index(tarOf(listOf(entry("diff/../../x.patch", "x"))))
        }
        assertThrows(HandoffBundleException::class.java) {
            HandoffBundle.index(tarOf(listOf(entry("transcript/a/b/c.jsonl", "x"))))
        }
        assertThrows(HandoffBundleException::class.java) {
            HandoffBundle.index(tarOf(listOf(entry("secrets.env", "x"))))
        }
        for (name in listOf("transcript/..", "transcript/.")) {
            assertThrows(name, HandoffBundleException::class.java) {
                HandoffBundle.index(tarOf(listOf(entry(name, "x"))))
            }
        }
    }

    @Test
    fun aUstarPathPrefixIsRefused() {
        val planted = tarOf(
            listOf(entry("brief.md", "hello", prefix = "../../escape")),
        )
        val error = assertThrows(HandoffBundleException::class.java) {
            HandoffBundle.index(planted)
        }
        assertTrue(error.message!!.contains("prefix"))
        assertEquals(
            listOf("brief.md"),
            HandoffBundle.index(tarOf(listOf(entry("brief.md", "hello")))).map { it.name },
        )
    }

    @Test
    fun nonRegularMembersAreRefused() {
        for (typeFlag in listOf('1', '2', '3', '4', '5', '6', 'x')) {
            assertThrows(typeFlag.toString(), HandoffBundleException::class.java) {
                HandoffBundle.index(tarOf(listOf(entry("brief.md", "x", typeFlag))))
            }
        }
    }

    @Test
    fun duplicateAndOversizeMembersAreRefused() {
        assertThrows(HandoffBundleException::class.java) {
            HandoffBundle.index(tarOf(listOf(entry("brief.md", "a"), entry("brief.md", "b"))))
        }
        val oversize = tarOf(
            listOf(entry("brief.md", "x", '0', HandoffBundle.MEMBER_SIZE_MAX + 1L)),
        )
        assertThrows(HandoffBundleException::class.java) { HandoffBundle.index(oversize) }
    }

    @Test
    fun tooManyMembersAreRefused() {
        val entries = (1..HandoffBundle.MEMBER_COUNT_MAX + 1).map {
            entry("transcript/part-$it.jsonl", "x")
        }
        assertThrows(HandoffBundleException::class.java) { HandoffBundle.index(tarOf(entries)) }
    }

    @Test
    fun emptyAndMisalignedArchivesAreRefused() {
        assertThrows(HandoffBundleException::class.java) { HandoffBundle.index(ByteArray(0)) }
        assertThrows(HandoffBundleException::class.java) { HandoffBundle.index(ByteArray(100)) }
        assertThrows(HandoffBundleException::class.java) {
            HandoffBundle.index(ByteArray(HandoffBundle.BLOCK_SIZE * 2))
        }
    }

    @Test
    fun aTruncatedMemberBodyIsRefused() {
        val tar = tarOf(listOf(entry("brief.md", "hello")))
        assertThrows(HandoffBundleException::class.java) {
            HandoffBundle.index(tar.copyOf(HandoffBundle.BLOCK_SIZE))
        }
    }

    @Test
    fun aMalformedSizeFieldIsRefused() {
        val tar = tarOf(listOf(entry("brief.md", "hello")))
        val broken = tar.copyOf()
        broken[124] = '9'.code.toByte()
        broken[125] = '9'.code.toByte()
        assertThrows(HandoffBundleException::class.java) { HandoffBundle.index(broken) }
    }

    @Test
    fun sanitiserDropsEveryControlBidiAndEscapeCodepoint() {
        val hostile = "ok\u001b[31m\u0007‮txet⁦x⁩​ \u0085done\u007f"
        val clean = HandoffSchema.sanitizeForDisplay(hostile)
        assertEquals("ok[31mtxetxdone", clean)
        assertTrue(clean.none { it.code == 0x1B || it.code == 0x7F || it.code < 0x20 })
        assertTrue(clean.none { it.code in 0x202A..0x202E || it.code in 0x2066..0x2069 })
        assertTrue(clean.none { it.code in 0x80..0x9F || it.code in 0x200B..0x200F })
        assertFalse(clean.contains(' '))
        assertEquals("line\nline", HandoffSchema.sanitizeForDisplay("line\nline"))
    }

    @Test
    fun previewTruncatesTheDiffToTheFirstLines() {
        val patch = (1..HandoffBundle.PATCH_PREVIEW_LINES * 2)
            .joinToString("\n") { "+line $it" }
        val tar = tarOf(
            listOf(entry("manifest.json", "{}"), entry("diff/work.patch", patch)),
        )
        val preview = HandoffBundle.preview(tar)
        assertEquals(HandoffBundle.PATCH_PREVIEW_LINES, preview.patchHead.size)
    }

    private fun pythonTar(): ByteArray = HandoffBundle.openFrame(
        HandoffCrypto.fromHex(HandoffVectors.BUNDLE_FRAME_HEX),
        HandoffCrypto.fromHex(HandoffVectors.BUNDLE_KEY_HEX),
        HandoffCrypto.fromHex(HandoffVectors.BUNDLE_NONCE_HEX),
        HandoffVectors.BUNDLE_EXPIRES_AT,
        HandoffVectors.KID_HEX,
    )

    private data class TarEntry(
        val name: String,
        val body: ByteArray,
        val typeFlag: Char,
        val declaredSize: Long,
        val prefix: String,
    )

    private fun entry(
        name: String,
        body: String,
        typeFlag: Char = '0',
        declaredSize: Long = -1L,
        prefix: String = "",
    ): TarEntry {
        val payload = body.toByteArray(Charsets.UTF_8)
        return TarEntry(
            name,
            payload,
            typeFlag,
            if (declaredSize >= 0L) declaredSize else payload.size.toLong(),
            prefix,
        )
    }

    private fun tarOf(entries: List<TarEntry>): ByteArray {
        val out = java.io.ByteArrayOutputStream()
        for (item in entries) {
            val header = ByteArray(HandoffBundle.BLOCK_SIZE)
            val nameBytes = item.name.toByteArray(Charsets.UTF_8)
            System.arraycopy(nameBytes, 0, header, 0, minOf(nameBytes.size, 100))
            writeOctal(header, 100, 8, 0x180L)
            writeOctal(header, 108, 8, 0L)
            writeOctal(header, 116, 8, 0L)
            writeOctal(header, 124, 12, item.declaredSize)
            writeOctal(header, 136, 12, 0L)
            header[156] = item.typeFlag.code.toByte()
            val magic = "ustar\u000000".toByteArray(Charsets.US_ASCII)
            System.arraycopy(magic, 0, header, 257, minOf(magic.size, 8))
            val prefixBytes = item.prefix.toByteArray(Charsets.US_ASCII)
            System.arraycopy(prefixBytes, 0, header, HandoffBundle.PREFIX_OFFSET,
                minOf(prefixBytes.size, HandoffBundle.PREFIX_LENGTH))
            for (index in 148 until 156) {
                header[index] = ' '.code.toByte()
            }
            var checksum = 0
            for (byte in header) {
                checksum += byte.toInt() and 0xFF
            }
            writeOctal(header, 148, 7, checksum.toLong())
            header[155] = ' '.code.toByte()
            out.write(header)
            out.write(item.body)
            val padding = (HandoffBundle.BLOCK_SIZE -
                item.body.size % HandoffBundle.BLOCK_SIZE) % HandoffBundle.BLOCK_SIZE
            out.write(ByteArray(padding))
        }
        out.write(ByteArray(HandoffBundle.BLOCK_SIZE * 2))
        return out.toByteArray()
    }

    private fun writeOctal(target: ByteArray, offset: Int, width: Int, value: Long) {
        val text = java.lang.Long.toOctalString(value).padStart(width - 1, '0')
        val bytes = text.toByteArray(Charsets.US_ASCII)
        System.arraycopy(bytes, maxOf(0, bytes.size - (width - 1)), target, offset,
            minOf(bytes.size, width - 1))
        target[offset + width - 1] = 0
    }
}
