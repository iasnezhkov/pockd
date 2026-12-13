// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0
package dev.nonbiri.pockd

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import dev.nonbiri.pockd.protocol.ProtocolFrames
import dev.nonbiri.pockd.service.KitCatalog
import dev.nonbiri.pockd.service.KitProbeParser
import dev.nonbiri.pockd.service.KitRules

class KitProbeParseTest {
    private val sample = """
        {"schema":1,"helper_version":8,"catalog_version":4,"distro":"debian","libc":"glibc",
         "node_major":22,"npm_prefix":"/home/pockd/.local","free_bytes":4123456789,
         "free_inodes":120344,"sudo_usable":true,
         "kits":[{"id":"agy","installed":false},
                 {"id":"claude-code","installed":true,"version":"2.1.341","method":"vendor-release",
                  "path":"/home/pockd/.local/bin/claude","source":"symlink"},
                 {"id":"codex","installed":false},
                 {"id":"opencode","installed":false},
                 {"id":"zai-glm","installed":true,"version":"0.2.1","method":"npm-home",
                  "path":"/home/pockd/.local/bin/chelper","source":"package.json"}]}
    """.trimIndent()

    @Test
    fun theProbeLineIsArgumentFree() {
        assertEquals("PROBE_KITS\n", ProtocolFrames.probeKitsLine())
    }

    @Test
    fun theDocumentedSampleParses() {
        val probe = KitProbeParser.parse(JSONObject(sample)).getOrThrow()
        assertEquals(1, probe.schema)
        assertEquals(8, probe.helperVersion)
        assertEquals(4, probe.catalogVersion)
        assertFalse(probe.helperOutdated)
        assertEquals("debian", probe.distro)
        assertEquals("glibc", probe.libc)
        assertEquals(22, probe.nodeMajor)
        assertEquals("/home/pockd/.local", probe.npmPrefix)
        assertEquals(4123456789L, probe.freeBytes)
        assertEquals(120344L, probe.freeInodes)
        assertTrue(probe.sudoUsable)
        assertTrue(probe.measured)
        assertEquals(setOf("agy", "claude-code", "codex", "opencode", "zai-glm"), probe.kitIds)
        val claude = probe.entry("claude-code")!!
        assertTrue(claude.installed)
        assertEquals("2.1.341", claude.version)
        assertEquals("vendor-release", claude.method)
        assertEquals("symlink", claude.source)
        assertEquals("/home/pockd/.local/bin/claude", claude.path)
        val zai = probe.entry("zai-glm")!!
        assertTrue(zai.installed)
        assertEquals("0.2.1", zai.version)
        assertEquals("npm-home", zai.method)
        assertEquals("package.json", zai.source)
        assertFalse(probe.entry("codex")!!.installed)
        assertNull(probe.entry("codex")!!.version)
    }

    @Test
    fun entriesAreSortedAndUnknownIdsAreIgnored() {
        val json = JSONObject(
            """
            {"schema":1,"kits":[{"id":"zzz-unknown","installed":true},
                                {"id":"codex","installed":false},
                                {"id":"BAD ID","installed":true},
                                {"id":"claude-code","installed":false}]}
            """.trimIndent(),
        )
        val probe = KitProbeParser.parse(json).getOrThrow()
        assertEquals(listOf("claude-code", "codex", "zzz-unknown"), probe.entries.map { it.id })
        for (kit in KitCatalog.ALL) {
            KitRules.status(kit, probe)
        }
    }

    @Test
    fun aReplyWithoutSchemaFails() {
        val result = KitProbeParser.parse(JSONObject("""{"kits":[]}"""))
        assertTrue(result.isFailure)
    }

    @Test
    fun missingFieldsFallBackToUnknownAndBlockInstalls() {
        val probe = KitProbeParser.parse(JSONObject("""{"schema":1}""")).getOrThrow()
        assertEquals(-1L, probe.freeBytes)
        assertEquals(-1L, probe.freeInodes)
        assertEquals(-1, probe.nodeMajor)
        assertFalse(probe.measured)
        assertFalse(probe.sudoUsable)
        assertTrue(probe.entries.isEmpty())
        assertTrue(probe.helperOutdated)
    }

    @Test
    fun anUnsupportedProbeSchemaIsRefusedInsteadOfParsedWithV1Semantics() {
        for (schema in listOf(0, 2, 99, -1)) {
            val outcome = KitProbeParser.parse(
                JSONObject("""{"schema":$schema,"kits":[{"id":"codex","installed":true}]}"""),
            )
            assertTrue(outcome.isFailure)
            assertTrue(
                outcome.exceptionOrNull()?.message.orEmpty().contains("not supported"),
            )
        }
        assertTrue(KitProbeParser.parse(JSONObject("""{"schema":1}""")).isSuccess)
        assertTrue(KitProbeParser.parse(JSONObject("""{"kits":[]}""")).isFailure)
    }

    @Test
    fun anErrReplyIsAFailureNotAProbe() {
        val outcome = runCatching {
            ProtocolFrames.jsonFromOkReply("ERR unknown command")
        }
        assertTrue(outcome.isFailure)
        assertEquals("unknown command", outcome.exceptionOrNull()?.message)
    }

    @Test
    fun anOkReplyCarriesTheProbeJson() {
        val json = ProtocolFrames.jsonFromOkReply("OK " + JSONObject(sample).toString())
        assertTrue(KitProbeParser.parse(json).isSuccess)
    }
}
