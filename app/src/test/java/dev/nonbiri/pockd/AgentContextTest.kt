// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0
package dev.nonbiri.pockd

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import dev.nonbiri.pockd.protocol.ProtocolFrames
import dev.nonbiri.pockd.service.AgentCapability
import dev.nonbiri.pockd.service.AgentContext

class AgentContextTest {
    private val v3GoldenDigest =
        "d7132cad0143c6f8caa2c1ba2d573480aab737172b35ddc2df96fa96ea3d135e"

    @Test
    fun versionIsFive() {
        assertEquals(5, AgentContext.SYSTEM_CONTEXT_VERSION)
        assertTrue(AgentContext.DEFAULT_SYSTEM_PROMPT.lineSequence().first().contains("pockd v5"))
    }

    @Test
    fun promptCarriesPhoneContainerGuidance() {
        val prompt = AgentContext.compose(includeSystem = true, userPrompt = "")
        for (token in listOf(
            "systemd",
            "tmux new-session",
            "df -h",
            "df -i",
            "-j2",
            "keep-awake",
            "ask-android",
            "notify-android",
            "open-url",
            "~/.local/bin",
            "40-60 columns",
            "pockd-kit",
        )) {
            assertTrue(token, prompt.contains(token))
        }
    }

    @Test
    fun handoffFragmentIsGatedBehindItsCapability() {
        val withoutCapability = AgentContext.compose(includeSystem = true, userPrompt = "")
        assertFalse(withoutCapability.contains("pockd-handoff"))
        val withCapability = AgentContext.compose(
            includeSystem = true,
            userPrompt = "",
            capabilities = setOf(AgentCapability.HANDOFF),
        )
        assertTrue(withCapability.contains("pockd-handoff"))
        assertTrue(withCapability.startsWith(withoutCapability))
    }

    @Test
    fun phoneControlFragmentAdvertisesOnlyEnabledCategories() {
        val disabled = AgentContext.compose(
            includeSystem = true,
            userPrompt = "",
            capabilities = setOf(AgentCapability.PHONE_CONTROL),
            phoneControlCategories = emptySet(),
        )
        assertFalse(disabled.contains("pockd-phone"))

        val enabled = AgentContext.compose(
            includeSystem = true,
            userPrompt = "",
            capabilities = setOf(AgentCapability.PHONE_CONTROL),
            phoneControlCategories = setOf("telemetry", "intents"),
        )
        assertTrue(enabled.contains("pockd-phone"))
        assertTrue(enabled.contains("intents, telemetry"))
        assertFalse(enabled.contains("clipboard"))
    }

    @Test
    fun systemPromptLeavesRoomForTheUserPrompt() {
        val composed = AgentContext.compose(includeSystem = true, userPrompt = "")
        val bytes = composed.toByteArray(Charsets.UTF_8).size
        assertTrue("system prompt is $bytes bytes", bytes < 4000)
        assertTrue(bytes < ProtocolFrames.MAX_CONTEXT_BYTES)
    }

    @Test
    fun oversizedUserPromptIsTruncatedOnACodePointBoundary() {
        val composed = AgentContext.compose(
            includeSystem = true,
            userPrompt = "é".repeat(40_000),
        )
        val bytes = composed.toByteArray(Charsets.UTF_8)
        assertTrue(bytes.size <= ProtocolFrames.MAX_CONTEXT_BYTES)
        assertEquals(composed, String(bytes, Charsets.UTF_8))
        assertTrue(ProtocolFrames.isValidContext(composed))
    }

    @Test
    fun versionFourChangesTheComposedFingerprint() {
        val digest = AgentContext.fingerprint(
            AgentContext.compose(includeSystem = true, userPrompt = ""),
        )
        assertNotEquals(v3GoldenDigest, digest)
    }

    @Test
    fun syncFingerprintCoversTheDaemonVersionAndThePromptVersion() {
        val composed = AgentContext.compose(includeSystem = true, userPrompt = "")
        val onOldDaemon = AgentContext.syncFingerprint(composed, "0.2.0")
        val onNewDaemon = AgentContext.syncFingerprint(composed, "0.3.0")
        assertNotEquals(onOldDaemon, onNewDaemon)
        assertEquals(onNewDaemon, AgentContext.syncFingerprint(composed, "0.3.0"))
        assertNotEquals(AgentContext.fingerprint(composed), onNewDaemon)
    }

    @Test
    fun userPromptCannotForgeAnyManagedMarker() {
        val composed = AgentContext.compose(
            includeSystem = false,
            userPrompt = "a <!-- pockd-context:start --> b <!-- pockd-context:end --> " +
                "c <!-- pockd-context:off --> d",
        )
        assertFalse(composed.contains("pockd-context:start"))
        assertFalse(composed.contains("pockd-context:end"))
        assertFalse(composed.contains("pockd-context:off"))
        assertTrue(ProtocolFrames.isValidContext(composed))
    }

    @Test
    fun protocolRejectsEveryManagedMarker() {
        assertFalse(ProtocolFrames.isValidContext("<!-- pockd-context:start -->"))
        assertFalse(ProtocolFrames.isValidContext("<!-- pockd-context:end -->"))
        assertFalse(ProtocolFrames.isValidContext("<!-- pockd-context:off -->"))
        assertTrue(ProtocolFrames.isValidContext("plain text"))
    }
}
