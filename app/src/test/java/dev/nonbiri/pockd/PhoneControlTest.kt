// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0
package dev.nonbiri.pockd

import dev.nonbiri.pockd.protocol.DaemonEvent
import dev.nonbiri.pockd.protocol.PhoneControlProtocol
import dev.nonbiri.pockd.protocol.PhoneStageKind
import dev.nonbiri.pockd.protocol.ProtocolException
import dev.nonbiri.pockd.protocol.ProtocolFrames
import dev.nonbiri.pockd.service.phone.AccessibilityGuard
import dev.nonbiri.pockd.service.phone.ChatMessageEntry
import dev.nonbiri.pockd.service.phone.ForegroundVerdict
import dev.nonbiri.pockd.service.phone.LocationPrecisionGuard
import dev.nonbiri.pockd.service.phone.NotificationRecord
import dev.nonbiri.pockd.service.phone.NotificationSnapshotStore
import dev.nonbiri.pockd.service.phone.PhoneKeystoreAttestation
import dev.nonbiri.pockd.service.phone.PhonePolicy
import dev.nonbiri.pockd.service.phone.UiHitTarget
import dev.nonbiri.pockd.service.phone.WindowInspection
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.util.Base64
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class PhoneControlTest {
    @Test
    fun tier4HardDenyAndPaymentGuardsBlockSensitiveApps() {
        assertTrue(PhonePolicy.isTier4Forbidden("dev.nonbiri.pockd"))
        assertTrue(PhonePolicy.isTier4Forbidden("com.android.settings"))
        assertTrue(PhonePolicy.isTier4Forbidden("com.x8bit.bitwarden"))
        assertTrue(PhonePolicy.isTier4Forbidden("com.google.android.apps.authenticator2"))
        assertTrue(PhonePolicy.isTier4Forbidden("com.topjohnwu.magisk"))
        assertTrue(PhonePolicy.isTier4Forbidden("com.example.mobilebanking"))
        assertFalse(PhonePolicy.isTier4Forbidden("com.booking"))
        assertFalse(PhonePolicy.isTier4Forbidden("org.telegram.messenger"))
        assertFalse(PhonePolicy.isTier4Forbidden("com.google.android.apps.maps"))

        assertTrue(PhonePolicy.matchesPaymentOrIrreversibleGuard("Complete Booking now"))
        assertTrue(PhonePolicy.matchesPaymentOrIrreversibleGuard("Подтвердить оплату"))
        assertFalse(PhonePolicy.matchesPaymentOrIrreversibleGuard("Filter by 4 stars"))
    }

    @Test
    fun displaySanitizerStripsBidiAndControlCharacters() {
        val raw = "Hello\u202ESpoof\u2066World\u0007\nLine2"
        assertEquals("HelloSpoofWorld\nLine2", PhonePolicy.sanitizeDisplay(raw, 100, true))
        assertEquals("HelloSpoofWorldLine2", PhonePolicy.sanitizeDisplay(raw, 100, false))
    }

    @Test
    fun draftIntentBuilderRejectsUnsafeSchemesAndTier4Packages() {
        assertTrue(PhonePolicy.buildSafeDraftIntent("geo", "geo:35.68,139.76?q=ramen").isSuccess)
        assertTrue(PhonePolicy.buildSafeDraftIntent("view", "https://nonbiri.dev").isSuccess)
        assertTrue(PhonePolicy.buildSafeDraftIntent("dial", "tel:+15550100").isSuccess)
        assertTrue(PhonePolicy.buildSafeDraftIntent("sendto", "mailto:team@example.com").isSuccess)

        assertTrue(PhonePolicy.buildSafeDraftIntent("call", "tel:+15550100").isFailure)
        assertTrue(PhonePolicy.buildSafeDraftIntent("view", "javascript:alert(1)").isFailure)
        assertTrue(PhonePolicy.buildSafeDraftIntent("view", "file:///etc/passwd").isFailure)
        assertTrue(
            PhonePolicy.buildSafeDraftIntent(
                action = "view",
                uriText = "https://example.com",
                targetPackage = "com.x8bit.bitwarden",
            ).isFailure,
        )
    }

    @Test
    fun protocolEncodesAndParsesPhoneControlFrames() {
        val replyLine = PhoneControlProtocol.bridgeRpcReplyLine(
            id = "rpc-abc-1",
            status = "approved",
            data = JSONObject().put("percent", 88),
        )
        assertTrue(replyLine.startsWith("BRIDGE_RPC_REPLY "))
        assertTrue(replyLine.contains("\"percent\":88"))

        val stageLine = PhoneControlProtocol.phoneStageWriteLine("0123456789abcdef", PhoneStageKind.PNG, 512)
        assertEquals("PHONE_STAGE_WRITE 0123456789abcdef png 512\n", stageLine)

        val event = ProtocolFrames.parseEvent(
            """{"event":"phone_rpc","id":"rpc-abc-2","op":"clipboard.read","tier":1,"category":"clipboard","params":{},"caller":{"pid":412,"uid":6500,"gid":6500,"comm":"claude","session":"work"},"lease_id":"lease-1","package":"","requires_approval":true,"requires_biometric":false,"approval_nonce":"deadbeef","taint":{"active":true,"age_sec":18,"package":"org.telegram.messenger","op":"chat.read"},"timeout_sec":60,"ts":1700000000}""",
        ) as DaemonEvent.PhoneRpc
        assertEquals("rpc-abc-2", event.request.id)
        assertEquals("claude", event.request.caller.comm)
        assertTrue(event.request.requiresApproval)
        assertTrue(event.request.taint.active)
        assertEquals(18L, event.request.taint.ageSeconds)
        assertEquals("org.telegram.messenger", event.request.taint.sourcePackage)

        val status = PhoneControlProtocol.parsePhoneControlStatus(
            """OK {"enabled":true,"categories":["telemetry","intents"],"leases":[{"id":"lease-1","categories":["clipboard"],"packages":["com.booking"],"remaining_sec":800,"used_calls":1,"max_calls":60,"revoke_on_screen_lock":true}],"pending_count":1,"kill_epoch":2,"approval_ui_active":false,"circuit_breaker_trips":0,"recent_tier4_denials":0,"audit_head_hash":"abcd"}""",
        )
        assertTrue(status.enabled)
        assertEquals(1, status.leases.size)
        assertEquals("com.booking", status.leases.first().packages.first())

        val audit = PhoneControlProtocol.parseAuditTail(
            """OK {"chain_valid":true,"head_hash":"abcd","entries":[{"seq":1,"ts":100,"event":"rpc_reply","op":"device.state","tier":0,"decision":"approved","code":"","caller_pid":12,"caller_comm":"claude","package":"","lease_id":"","tainted":false,"redactions":0,"hash":"abcd"}]}""",
        )
        assertTrue(audit.chainValid)
        assertEquals(1, audit.entries.size)
    }

    @Test(expected = ProtocolException::class)
    fun invalidStageIdIsRejected() {
        PhoneControlProtocol.phoneStageWriteLine("../escape", PhoneStageKind.PNG, 10)
    }

    @Test
    fun notificationSnapshotStoreEnforcesAllowListAndDropsTier4() {
        val store = NotificationSnapshotStore()
        assertFalse(
            store.upsert(
                NotificationRecord(
                    key = "k-bank",
                    packageName = "com.example.mobilebanking",
                    conversationId = "bank1",
                    title = "Bank",
                    text = "Code 123456",
                    timestampMs = 100L,
                    isMessaging = true,
                    hasRemoteInput = true,
                ),
            ),
        )
        assertTrue(
            store.upsert(
                NotificationRecord(
                    key = "k-tg",
                    packageName = "org.telegram.messenger",
                    conversationId = "conv_42",
                    title = "Alice",
                    text = "Dinner at 7?",
                    timestampMs = 200L,
                    isMessaging = true,
                    hasRemoteInput = true,
                    messages = listOf(
                        ChatMessageEntry("Alice", "Hey", 190L),
                        ChatMessageEntry("Alice", "Dinner at 7?", 200L),
                    ),
                ),
            ),
        )
        assertTrue(
            store.upsert(
                NotificationRecord(
                    key = "k-wa",
                    packageName = "com.whatsapp",
                    conversationId = "wa_9",
                    title = "Bob",
                    text = "See you",
                    timestampMs = 300L,
                    isMessaging = true,
                    hasRemoteInput = false,
                ),
            ),
        )

        assertTrue(store.listNotifications(emptySet(), null, 10).isEmpty())
        val onlyTg = store.listChatThreads(setOf("org.telegram.messenger"), null, 10)
        assertEquals(1, onlyTg.size)
        assertEquals("org.telegram.messenger", onlyTg.first().packageName)

        val thread = store.readChatThread(setOf("org.telegram.messenger"), "org.telegram.messenger", "conv_42", 1)
        assertEquals(1, thread?.messages?.size)
        assertEquals("Dinner at 7?", thread?.messages?.first()?.text)
        assertEquals(null, store.readChatThread(setOf("org.telegram.messenger"), "com.whatsapp", "wa_9", 10))

        store.clear()
        assertTrue(store.listNotifications(setOf("org.telegram.messenger", "com.whatsapp"), null, 10).isEmpty())
    }

    @Test
    fun phoneRpcEventParsesAllowedPackagesAndAutoReply() {
        val event = ProtocolFrames.parseEvent(
            """{"event":"phone_rpc","id":"rpc-abc-9","op":"chat.reply","tier":3,"category":"chat","params":{"package":"org.telegram.messenger","conversation_id":"conv_42","text":"ok","mode":"auto"},"caller":{"pid":99,"uid":6500,"gid":6500,"comm":"claude","session":"work"},"lease_id":"lease-2","package":"org.telegram.messenger","allowed_packages":["org.telegram.messenger"],"requires_approval":false,"requires_biometric":false,"auto_reply":true,"approval_nonce":"1122","taint":{"active":false},"timeout_sec":60,"ts":1700000001}""",
        ) as DaemonEvent.PhoneRpc
        assertEquals(listOf("org.telegram.messenger"), event.request.allowedPackages)
        assertTrue(event.request.autoReply)
        assertFalse(event.request.requiresApproval)
    }

    @Test
    fun accessibilityGuardBlocksLockedSecureTier4SelfAndToctouMismatch() {
        val bookingWin = WindowInspection(
            packageName = "com.booking",
            isSecure = false,
            isFocused = true,
            isActive = true,
            isApplication = true,
            hasRoot = true,
        )
        val allow = setOf("com.booking")

        val locked = AccessibilityGuard.evaluateForeground(true, false, listOf(bookingWin), allow)
        assertEquals("E_DEVICE_LOCKED", (locked as ForegroundVerdict.Blocked).code)

        val approval = AccessibilityGuard.evaluateForeground(false, true, listOf(bookingWin), allow)
        assertEquals("E_APPROVAL_ACTIVE", (approval as ForegroundVerdict.Blocked).code)

        val selfWin = bookingWin.copy(packageName = "dev.nonbiri.pockd")
        val selfBlocked = AccessibilityGuard.evaluateForeground(false, false, listOf(bookingWin, selfWin), allow)
        assertEquals("E_APPROVAL_ACTIVE", (selfBlocked as ForegroundVerdict.Blocked).code)

        val secureWin = bookingWin.copy(isSecure = true)
        val secBlocked = AccessibilityGuard.evaluateForeground(false, false, listOf(secureWin), allow)
        assertEquals("E_PROTECTED_WINDOW", (secBlocked as ForegroundVerdict.Blocked).code)

        val bankWin = bookingWin.copy(packageName = "com.chase.sig.android")
        val t4Blocked = AccessibilityGuard.evaluateForeground(false, false, listOf(bookingWin, bankWin), allow)
        assertEquals("E_TIER4_FORBIDDEN", (t4Blocked as ForegroundVerdict.Blocked).code)

        val notAllowed = AccessibilityGuard.evaluateForeground(false, false, listOf(bookingWin), setOf("com.google.android.apps.maps"))
        assertEquals("E_PACKAGE_NOT_ALLOWED", (notAllowed as ForegroundVerdict.Blocked).code)

        val ok = AccessibilityGuard.evaluateForeground(false, false, listOf(bookingWin), allow)
        assertEquals("com.booking", (ok as ForegroundVerdict.Allowed).activePackage)

        assertEquals(null, AccessibilityGuard.checkToctou("com.booking", 4L, "com.booking", 4L))
        assertEquals("E_TOCTOU_WINDOW_CHANGED", AccessibilityGuard.checkToctou("com.booking", 4L, "com.booking", 5L))
        assertEquals("[MASKED]", AccessibilityGuard.sanitizeNodeText("secret123", isPassword = true, isSensitive = false))
        assertEquals("[MASKED]", AccessibilityGuard.sanitizeNodeText("123456", isPassword = false, isSensitive = true))
        assertEquals("E_SENSITIVE_FIELD", AccessibilityGuard.checkNodeInteraction("Password", true, false, true))
        assertEquals("E_PAYMENT_GUARD", AccessibilityGuard.checkNodeInteraction("Pay now", false, false, false))
        assertEquals(null, AccessibilityGuard.checkNodeInteraction("Pay now", false, false, true))
    }

    @Test
    fun keystoreAttestationPayloadCarriesZeroValidityAndRealEs256Signature() {
        val payload = PhoneKeystoreAttestation.buildChallengePayload("rpc-1", "ui.tap", "nonce-abc")
        assertEquals("pockd-phone-approval-v1\nrpc-1\nui.tap\nnonce-abc", String(payload, Charsets.UTF_8))

        val gen = KeyPairGenerator.getInstance("EC")
        gen.initialize(ECGenParameterSpec("secp256r1"))
        val kp = gen.generateKeyPair()
        val signer = Signature.getInstance("SHA256withECDSA")
        signer.initSign(kp.private)
        signer.update(payload)
        val sigDer = signer.sign()

        val json = PhoneKeystoreAttestation.buildAttestationJson(
            rpcId = "rpc-1",
            op = "ui.tap",
            nonce = "nonce-abc",
            pubKeyDer = kp.public.encoded,
            signatureDer = sigDer,
        )
        assertEquals("ES256", json.getString("alg"))
        assertEquals("rpc-1", json.getString("rpc_id"))
        assertEquals("ui.tap", json.getString("op"))
        assertEquals("nonce-abc", json.getString("nonce"))
        assertEquals(0, json.getInt("validity_sec"))
        val decodedPub = Base64.getDecoder().decode(json.getString("pubkey_b64"))
        val decodedSig = Base64.getDecoder().decode(json.getString("sig_b64"))
        assertEquals(91, decodedPub.size)
        val verifier = Signature.getInstance("SHA256withECDSA")
        verifier.initVerify(kp.public)
        verifier.update(payload)
        assertTrue(verifier.verify(decodedSig))
    }

    @Test
    fun locationPrecisionGuardPreventsCoarseToFineUpgradeAndRoundsCoarseCoords() {
        assertEquals("coarse", LocationPrecisionGuard.effectivePrecision("coarse", "coarse"))
        assertEquals(null, LocationPrecisionGuard.effectivePrecision("fine", "coarse"))
        assertEquals("coarse", LocationPrecisionGuard.effectivePrecision("coarse", "fine"))
        assertEquals("fine", LocationPrecisionGuard.effectivePrecision("fine", "fine"))
        assertEquals(35.68, LocationPrecisionGuard.sanitizeCoordinate(35.681234, "coarse"), 0.0001)
        assertEquals(35.681234, LocationPrecisionGuard.sanitizeCoordinate(35.681234, "fine"), 0.0000001)
    }

    @Test
    fun adversarialGuardsBlockCoordinateBypassAndSystemSecurityDialogs() {
        val bookingWin = WindowInspection("com.booking", false, true, true, true, true)
        val permDialog = WindowInspection(
            packageName = "com.android.permissioncontroller",
            isSecure = false,
            isFocused = false,
            isActive = false,
            isApplication = false,
            hasRoot = true,
        )
        val permVerdict = AccessibilityGuard.evaluateForeground(
            deviceLocked = false,
            approvalUiActive = false,
            windows = listOf(bookingWin, permDialog),
            allowedPackages = setOf("com.booking"),
        )
        assertEquals("E_TIER4_FORBIDDEN", (permVerdict as ForegroundVerdict.Blocked).code)

        val statusBar = WindowInspection("com.android.systemui", false, false, false, false, true)
        val withBar = AccessibilityGuard.evaluateForeground(
            deviceLocked = false,
            approvalUiActive = false,
            windows = listOf(statusBar, bookingWin),
            allowedPackages = setOf("com.booking"),
        )
        assertEquals("com.booking", (withBar as ForegroundVerdict.Allowed).activePackage)

        val targets = listOf(
            UiHitTarget("Complete Booking", 100, 800, 900, 920, isPassword = false, isSensitive = false),
            UiHitTarget("Password", 100, 400, 900, 500, isPassword = true, isSensitive = true),
            UiHitTarget("Filter", 100, 100, 300, 180, isPassword = false, isSensitive = false),
        )
        assertEquals("E_PAYMENT_GUARD", AccessibilityGuard.checkPointInteraction(500, 850, targets, false))
        assertEquals(null, AccessibilityGuard.checkPointInteraction(500, 850, targets, true))
        assertEquals("E_SENSITIVE_FIELD", AccessibilityGuard.checkPointInteraction(500, 450, targets, true))
        assertEquals(null, AccessibilityGuard.checkPointInteraction(200, 140, targets, false))
    }

    @Test
    fun accessibilityGuardBlocksFocusedSystemOverlayWithoutRootAndSwipeBypasses() {
        val bookingWin = WindowInspection("com.booking", false, true, true, true, true)
        val protectedOverlay = WindowInspection(
            packageName = "",
            isSecure = false,
            isFocused = true,
            isActive = true,
            isApplication = false,
            hasRoot = false,
            isSystemOrOverlay = true,
        )
        val blocked = AccessibilityGuard.evaluateForeground(
            deviceLocked = false,
            approvalUiActive = false,
            windows = listOf(bookingWin, protectedOverlay),
            allowedPackages = setOf("com.booking"),
        )
        assertEquals("E_PROTECTED_WINDOW", (blocked as ForegroundVerdict.Blocked).code)

        assertEquals("E_INVALID_PARAMS", AccessibilityGuard.checkSwipeDistance(100, 100, 100, 100))
        assertEquals("E_INVALID_PARAMS", AccessibilityGuard.checkSwipeDistance(100, 100, 110, 110))
        assertEquals(null, AccessibilityGuard.checkSwipeDistance(100, 100, 124, 100))

        val targets = listOf(
            UiHitTarget("Pay now", 400, 800, 600, 900, isPassword = false, isSensitive = false),
            UiHitTarget("Password", 400, 400, 600, 500, isPassword = true, isSensitive = true),
        )
        assertEquals("E_INVALID_PARAMS", AccessibilityGuard.checkSwipeInteraction(500, 850, 505, 855, targets, false))
        assertEquals("E_PAYMENT_GUARD", AccessibilityGuard.checkSwipeInteraction(100, 850, 900, 850, targets, false))
        assertEquals(null, AccessibilityGuard.checkSwipeInteraction(100, 850, 900, 850, targets, true))
        assertEquals("E_SENSITIVE_FIELD", AccessibilityGuard.checkSwipeInteraction(100, 450, 900, 450, targets, true))
        assertEquals(null, AccessibilityGuard.checkSwipeInteraction(100, 100, 900, 100, targets, false))
    }

    @Test
    fun approvalPayloadFormatterPreservesFullPayloadUpToLimitAndReportsLength() {
        val medium = """{"text":"${"a".repeat(1200)}"}"""
        val display = PhonePolicy.formatApprovalPayload(medium, 4096)
        assertFalse(display.truncated)
        assertEquals(medium, display.text)
        assertEquals(medium.toByteArray(Charsets.UTF_8).size, display.totalBytes)
        assertEquals(medium.length, display.totalChars)

        val oversized = """{"text":"${"b".repeat(5000)}"}"""
        val truncated = PhonePolicy.formatApprovalPayload(oversized, 4096)
        assertTrue(truncated.truncated)
        assertTrue(truncated.text.toByteArray(Charsets.UTF_8).size <= 4096)
        assertEquals(oversized.toByteArray(Charsets.UTF_8).size, truncated.totalBytes)
    }

    @Test
    fun browserSelectionRestrictsHttpIntentsToInstalledNonTier4Browsers() {
        val browsers = listOf("com.android.chrome", "org.mozilla.firefox")
        assertEquals("com.android.chrome", PhonePolicy.selectBrowserPackage(browsers, "com.android.chrome", "").getOrThrow())
        assertEquals("org.mozilla.firefox", PhonePolicy.selectBrowserPackage(browsers, "com.android.chrome", "org.mozilla.firefox").getOrThrow())
        assertTrue(PhonePolicy.selectBrowserPackage(browsers, "com.android.chrome", "com.example.banking").isFailure)
        assertTrue(PhonePolicy.selectBrowserPackage(browsers, "com.android.chrome", "com.unknown.applink").isFailure)
        assertTrue(PhonePolicy.selectBrowserPackage(emptyList(), null, "").isFailure)
    }

    @Test
    fun notificationConversationIdUsesImmutableShortcutOrKeyAndRequiresShortcutForAutoReply() {
        val (withShortcut, immutable) = NotificationSnapshotStore.deriveConversationId(
            shortcutId = "chat_room_77",
            sbnKey = "0|org.telegram.messenger|1|tag|10123",
        )
        assertEquals("chat_room_77", withShortcut)
        assertTrue(immutable)
        assertEquals(null, NotificationSnapshotStore.validateReplyTarget(immutable, requireImmutableShortcut = true))

        val (withoutShortcut, nonImmutable) = NotificationSnapshotStore.deriveConversationId(
            shortcutId = "",
            sbnKey = "0|org.telegram.messenger|2|tag|10123",
        )
        assertFalse(nonImmutable)
        assertTrue(withoutShortcut.startsWith("0|org.telegram.messenger|2"))
        assertEquals(null, NotificationSnapshotStore.validateReplyTarget(nonImmutable, requireImmutableShortcut = false))
        assertEquals(
            "E_IMMUTABLE_THREAD_REQUIRED",
            NotificationSnapshotStore.validateReplyTarget(nonImmutable, requireImmutableShortcut = true),
        )
    }
}
