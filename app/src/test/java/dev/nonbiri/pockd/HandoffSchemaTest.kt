// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0
package dev.nonbiri.pockd

import dev.nonbiri.pockd.protocol.HandoffSchema
import dev.nonbiri.pockd.protocol.HandoffSchemaException
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class HandoffSchemaTest {
    @Test
    fun parsesThePythonGeneratedBrief() {
        val brief = HandoffSchema.parse(HandoffVectors.BRIEF_JSON)
        assertEquals("pockd", brief.repo)
        assertEquals("release/0.3.0", brief.branch)
        assertEquals("claude", brief.agent)
        assertEquals("a".repeat(40), brief.commit)
        assertEquals(HandoffVectors.CREATED, brief.created)
        assertEquals("https://example.invalid/pockd.git", brief.url)
        assertEquals("pockd", brief.cwdHint)
        assertEquals("QR handoff", brief.title)
        assertEquals(listOf("wrote the codec"), brief.done)
        assertEquals(listOf("wire the ui"), brief.next)
        assertEquals("Finish track 2.\nKeep the tests green.", brief.prompt)
    }

    @Test
    fun reserializeIsStableAcrossParseAndSerialize() {
        val first = HandoffSchema.parse(HandoffVectors.BRIEF_JSON)
        val json = HandoffSchema.reserialize(first)
        val second = HandoffSchema.parse(json)
        assertEquals(first, second)
        assertEquals(json, HandoffSchema.reserialize(second))
    }

    @Test
    fun reserializeDropsEveryNonAllowListedField() {
        val hostile = HandoffVectors.BRIEF_JSON.dropLast(1) + ",\"cmd\":\"rm -rf ~\"}"
        assertThrows(HandoffSchemaException::class.java) { HandoffSchema.parse(hostile) }
        val reserialized = HandoffSchema.reserialize(
            HandoffSchema.parse(HandoffVectors.BRIEF_JSON),
        )
        assertTrue(reserialized.none { it == ';' })
        assertTrue(!reserialized.contains("cmd"))
        assertTrue(!reserialized.contains("argv"))
        assertTrue(!reserialized.contains("env"))
    }

    @Test
    fun unknownFieldsAreRefused() {
        assertThrows(HandoffSchemaException::class.java) {
            HandoffSchema.parse("{\"v\":1,\"t\":\"brief\",\"repo\":\"p\",\"branch\":\"m\"," +
                "\"agent\":\"claude\",\"prompt\":\"x\",\"created\":1,\"argv\":[\"sh\"]}")
        }
    }

    @Test
    fun missingRequiredFieldsAreRefused() {
        for (missing in listOf("v", "t", "repo", "branch", "agent", "prompt", "created")) {
            val body = HandoffVectors.BRIEF_JSON
            val stripped = org.json.JSONObject(body).apply { remove(missing) }.toString()
            assertThrows(missing, HandoffSchemaException::class.java) {
                HandoffSchema.parse(stripped)
            }
        }
    }

    @Test
    fun capsAreEnforcedExactlyAtTheBoundary() {
        assertTrue(HandoffSchema.parse(briefWith("prompt", "p".repeat(HandoffSchema.MAX_PROMPT)))
            .prompt.length == HandoffSchema.MAX_PROMPT)
        assertThrows(HandoffSchemaException::class.java) {
            HandoffSchema.parse(briefWith("prompt", "p".repeat(HandoffSchema.MAX_PROMPT + 1)))
        }
        assertTrue(HandoffSchema.parse(briefWith("repo", "r".repeat(HandoffSchema.MAX_REPO)))
            .repo.length == HandoffSchema.MAX_REPO)
        assertThrows(HandoffSchemaException::class.java) {
            HandoffSchema.parse(briefWith("repo", "r".repeat(HandoffSchema.MAX_REPO + 1)))
        }
        assertThrows(HandoffSchemaException::class.java) {
            HandoffSchema.parse(briefWith("branch", "b".repeat(HandoffSchema.MAX_BRANCH + 1)))
        }
        assertThrows(HandoffSchemaException::class.java) {
            HandoffSchema.parse(briefWith("title", "t".repeat(HandoffSchema.MAX_TITLE + 1)))
        }
    }

    @Test
    fun agentMustBeOnTheEnum() {
        assertThrows(HandoffSchemaException::class.java) {
            HandoffSchema.parse(briefWith("agent", "bash"))
        }
        for (agent in HandoffSchema.AGENTS) {
            assertEquals(agent, HandoffSchema.parse(briefWith("agent", agent)).agent)
        }
    }

    @Test
    fun commitMustBeEmptyOrFullLowerHex() {
        assertEquals("", HandoffSchema.parse(briefWith("commit", "")).commit)
        assertEquals("a".repeat(64), HandoffSchema.parse(briefWith("commit", "a".repeat(64)))
            .commit)
        for (bad in listOf("a".repeat(39), "a".repeat(41), "A".repeat(40), "g".repeat(40))) {
            assertThrows(bad, HandoffSchemaException::class.java) {
                HandoffSchema.parse(briefWith("commit", bad))
            }
        }
    }

    @Test
    fun branchMustNotLeadWithADashOrCarrySpaces() {
        assertThrows(HandoffSchemaException::class.java) {
            HandoffSchema.parse(briefWith("branch", "--upload-pack=sh"))
        }
        assertThrows(HandoffSchemaException::class.java) {
            HandoffSchema.parse(briefWith("branch", "main branch"))
        }
        assertThrows(HandoffSchemaException::class.java) {
            HandoffSchema.parse(briefWith("branch", ""))
        }
    }

    @Test
    fun cwdHintRejectsTraversalAbsoluteAndControlPaths() {
        for (bad in listOf("../x", "/abs", "a/../../b", "~/x", "a\\b", "a//b", "./x", "a/.",
                "a/b/c/d/e/f/g/h/i")) {
            assertThrows(bad, HandoffSchemaException::class.java) {
                HandoffSchema.parse(briefWith("cwd_hint", bad))
            }
        }
        assertEquals("work/pockd", HandoffSchema.parse(briefWith("cwd_hint", "work/pockd"))
            .cwdHint)
    }

    @Test
    fun controlBidiAndSurrogatePayloadsAreRefused() {
        for (bad in listOf("a\u0000b", "a\u0007b", "a\u001bb", "a\u0085b", "a‮b",
                "a⁦b", "a\u007fb")) {
            assertThrows(HandoffSchemaException::class.java) {
                HandoffSchema.parse(briefWith("title", bad))
            }
        }
        assertThrows(HandoffSchemaException::class.java) {
            HandoffSchema.parse(briefWith("title", "a\ud800b"))
        }
        assertEquals("a😀b", HandoffSchema.parse(briefWith("title", "a😀b"))
            .title)
    }

    @Test
    fun newlinesAreOnlyAllowedInThePrompt() {
        assertTrue(HandoffSchema.parse(briefWith("prompt", "a\nb")).prompt == "a\nb")
        assertThrows(HandoffSchemaException::class.java) {
            HandoffSchema.parse(briefWith("title", "a\nb"))
        }
    }

    @Test
    fun listCapsAreEnforced() {
        val items = (1..HandoffSchema.MAX_LIST_ITEMS + 1).joinToString(",") { "\"item $it\"" }
        assertThrows(HandoffSchemaException::class.java) {
            HandoffSchema.parse(
                org.json.JSONObject(HandoffVectors.BRIEF_JSON)
                    .put("done", org.json.JSONArray("[$items]")).toString(),
            )
        }
        val long = "x".repeat(HandoffSchema.MAX_LIST_ITEM + 1)
        assertThrows(HandoffSchemaException::class.java) {
            HandoffSchema.parse(
                org.json.JSONObject(HandoffVectors.BRIEF_JSON)
                    .put("next", org.json.JSONArray(listOf(long))).toString(),
            )
        }
    }

    @Test
    fun urlsMustBeHttpsOrGitForm() {
        assertThrows(HandoffSchemaException::class.java) {
            HandoffSchema.parse(briefWith("url", "http://example.invalid/x.git"))
        }
        assertThrows(HandoffSchemaException::class.java) {
            HandoffSchema.parse(briefWith("url", "file:///etc/passwd"))
        }
        assertEquals("git@example.invalid:p/x.git",
            HandoffSchema.parse(briefWith("url", "git@example.invalid:p/x.git")).url)
    }

    @Test
    fun createdMustBeAnIntegerSecondCount() {
        assertThrows(HandoffSchemaException::class.java) {
            HandoffSchema.parse(
                org.json.JSONObject(HandoffVectors.BRIEF_JSON).put("created", 1.5).toString(),
            )
        }
        assertThrows(HandoffSchemaException::class.java) {
            HandoffSchema.parse(
                org.json.JSONObject(HandoffVectors.BRIEF_JSON).put("created", "now").toString(),
            )
        }
        assertThrows(HandoffSchemaException::class.java) {
            HandoffSchema.parse(
                org.json.JSONObject(HandoffVectors.BRIEF_JSON).put("created", -1).toString(),
            )
        }
    }

    @Test
    fun markdownRendersEveryFilledField() {
        val markdown = HandoffSchema.markdown(HandoffSchema.parse(HandoffVectors.BRIEF_JSON))
        assertTrue(markdown.contains("# pockd handoff"))
        assertTrue(markdown.contains("## QR handoff"))
        assertTrue(markdown.contains("- repo: pockd"))
        assertTrue(markdown.contains("- branch: release/0.3.0"))
        assertTrue(markdown.contains("- agent: claude"))
        assertTrue(markdown.contains("- wrote the codec"))
        assertTrue(markdown.contains("- wire the ui"))
        assertTrue(markdown.contains("Keep the tests green."))
    }

    @Test
    fun labelValidationRejectsControlCodepoints() {
        assertTrue(HandoffSchema.isPlainLabel("studio laptop"))
        assertTrue(!HandoffSchema.isPlainLabel(""))
        assertTrue(!HandoffSchema.isPlainLabel("a‮b"))
        assertTrue(!HandoffSchema.isPlainLabel("a\nb"))
    }

    @Test
    fun anAbsentOptionalFieldStaysNull() {
        val minimal = "{\"v\":1,\"t\":\"brief\",\"repo\":\"p\",\"branch\":\"main\"," +
            "\"agent\":\"shell\",\"prompt\":\"x\",\"created\":1}"
        val brief = HandoffSchema.parse(minimal)
        assertNull(brief.url)
        assertNull(brief.cwdHint)
        assertNull(brief.title)
        assertEquals("", brief.commit)
        assertTrue(brief.done.isEmpty())
        assertTrue(brief.next.isEmpty())
    }

    private fun briefWith(field: String, value: String): String =
        org.json.JSONObject(HandoffVectors.BRIEF_JSON).put(field, value).toString()
}
