// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0
package dev.nonbiri.pockd.service.phone

import android.content.Intent
import android.net.Uri
import dev.nonbiri.pockd.protocol.UrlPolicy
import dev.nonbiri.pockd.service.BrowserLauncher

data class ApprovalPayloadDisplay(
    val text: String,
    val totalBytes: Int,
    val totalChars: Int,
    val truncated: Boolean,
)

object PhonePolicy {
    private val TIER4_EXACT: Set<String> = setOf(
        "dev.nonbiri.pockd",
        "com.android.permissioncontroller",
        "com.google.android.permissioncontroller",
        "com.android.packageinstaller",
        "com.google.android.packageinstaller",
        "com.android.systemui",
        "com.android.keychain",
        "com.android.vpndialogs",
        "com.android.certinstaller",
        "com.android.managedprovisioning",
        "com.android.settings",
        "com.android.nfc",
        "com.topjohnwu.magisk",
        "io.github.vvb2060.magisk",
        "me.weishu.kernelsu",
        "com.rifsxd.ksunext",
        "me.bmax.apatch",
        "eu.chainfire.supersu",
        "com.x8bit.bitwarden",
        "com.bitwarden.desktop",
        "com.onepassword.android",
        "com.agilebits.onepassword",
        "com.lastpass.lpandroid",
        "com.dashlane",
        "keepass2android.keepass2android",
        "com.kunzisoft.keepass.free",
        "com.kunzisoft.keepass.pro",
        "com.google.android.apps.authenticator2",
        "com.authy.authy",
        "com.beemdevelopment.aegis",
        "org.fedorahosted.freeotp",
        "com.yubico.yubioath",
        "com.duo.mobile",
        "com.microsoft.azureauthenticator",
        "io.ente.auth",
        "com.google.android.apps.walletnfcrel",
        "com.google.android.apps.nbu.paisa.user",
        "com.paypal.android.p2pmobile",
        "com.venmo",
        "com.squareup.cash",
        "com.revolut.revolut",
        "com.transferwise.android",
        "com.coinbase.android",
        "io.metamask",
        "com.wallet.crypto.trustapp",
        "com.binance.dev",
        "ru.sberbankmobile",
        "com.idamob.tinkoff.android",
        "ru.alfabank.mobile.android",
        "ru.vtb24.mobilebanking.android",
        "jp.co.rakuten_bank.rakutenbank",
        "jp.co.smbc.direct",
        "com.chase.sig.android",
        "com.wf.wellsfargomobile",
        "com.infonow.bofa",
        "com.citi.citimobile",
    )

    private val TIER4_SEGMENTS: Set<String> = setOf(
        "bank",
        "banking",
        "mobilebanking",
        "wallet",
        "authenticator",
        "passman",
        "password",
        "keepass",
        "keypass",
        "keystore",
        "keychain",
        "magisk",
        "kernelsu",
        "apatch",
        "supersu",
        "permissioncontroller",
        "packageinstaller",
        "lockscreen",
    )

    private val PAYMENT_GUARD_KEYWORDS: List<String> = listOf(
        "pay now",
        "confirm payment",
        "complete booking",
        "book now",
        "reserve now",
        "place order",
        "buy now",
        "checkout",
        "credit card",
        "card number",
        "cvv",
        "cvc",
        "delete account",
        "transfer money",
        "send money",
        "оплатить",
        "забронировать",
        "подтвердить оплату",
        "удалить аккаунт",
        "今すぐ支払う",
        "予約を確定",
        "購入する",
    )

    fun isValidPackageName(pkg: String): Boolean {
        if (pkg.length < 3 || pkg.length > 128) {
            return false
        }
        val parts = pkg.split('.')
        if (parts.size < 2) {
            return false
        }
        return parts.all { seg ->
            seg.isNotEmpty() &&
                seg[0].isLetter() &&
                seg.all { it.isLetterOrDigit() || it == '_' }
        }
    }

    fun isTier4Forbidden(pkg: String): Boolean {
        val lower = pkg.lowercase()
        if (TIER4_EXACT.contains(lower)) {
            return true
        }
        val segments = lower.split('.', '_', '-')
        return segments.any { seg ->
            TIER4_SEGMENTS.contains(seg) ||
                seg.startsWith("bank") ||
                seg.endsWith("bank") ||
                seg.contains("banking") ||
                seg.contains("wallet") ||
                seg.contains("authenticator") ||
                seg.contains("keepass") ||
                seg.contains("keypass") ||
                seg.contains("passman") ||
                seg.contains("keystore") ||
                seg.contains("keychain") ||
                seg.contains("magisk") ||
                seg.contains("kernelsu")
        }
    }

    fun matchesPaymentOrIrreversibleGuard(text: String): Boolean {
        if (text.isBlank()) {
            return false
        }
        val lower = text.lowercase()
        return PAYMENT_GUARD_KEYWORDS.any { lower.contains(it) }
    }

    fun sanitizeDisplay(raw: String, maxChars: Int = 500, allowNewlines: Boolean = true): String {
        val out = StringBuilder(raw.length.coerceAtMost(maxChars))
        for (ch in raw) {
            if (out.length >= maxChars) {
                break
            }
            val code = ch.code
            if (ch == '\n' && allowNewlines) {
                out.append('\n')
                continue
            }
            if (code < 0x20 ||
                code == 0x7F ||
                code in 0x80..0x9F ||
                code == 0x061C ||
                code in 0x200B..0x200F ||
                code in 0x2028..0x202E ||
                code in 0x2066..0x2069 ||
                code == 0xFEFF
            ) {
                continue
            }
            out.append(ch)
        }
        return out.toString()
    }

    fun formatApprovalPayload(rawJson: String, maxBytes: Int = 4096): ApprovalPayloadDisplay {
        val totalBytes = rawJson.toByteArray(Charsets.UTF_8).size
        val sanitized = sanitizeDisplay(rawJson, rawJson.length.coerceAtLeast(1), true)
        val out = StringBuilder(sanitized.length.coerceAtMost(maxBytes))
        var usedBytes = 0
        var truncated = false
        for (ch in sanitized) {
            val charBytes = ch.toString().toByteArray(Charsets.UTF_8).size
            if (usedBytes + charBytes > maxBytes) {
                truncated = true
                break
            }
            out.append(ch)
            usedBytes += charBytes
        }
        return ApprovalPayloadDisplay(
            text = out.toString(),
            totalBytes = totalBytes,
            totalChars = sanitized.length,
            truncated = truncated,
        )
    }

    fun selectBrowserPackage(
        installedBrowsers: Collection<String>,
        defaultBrowser: String?,
        requestedPackage: String = "",
    ): Result<String> {
        val safeBrowsers = installedBrowsers
            .filter { it.isNotEmpty() && it != "android" && isValidPackageName(it) && !isTier4Forbidden(it) }
            .distinct()
        if (safeBrowsers.isEmpty()) {
            return Result.failure(IllegalStateException("no allowed browser available for http/https intent"))
        }
        if (requestedPackage.isNotEmpty()) {
            if (!safeBrowsers.contains(requestedPackage)) {
                return Result.failure(
                    SecurityException("http/https intent package $requestedPackage is not an allowed browser"),
                )
            }
            return Result.success(requestedPackage)
        }
        if (!defaultBrowser.isNullOrEmpty() && safeBrowsers.contains(defaultBrowser)) {
            return Result.success(defaultBrowser)
        }
        if (safeBrowsers.contains(BrowserLauncher.CHROME_PACKAGE)) {
            return Result.success(BrowserLauncher.CHROME_PACKAGE)
        }
        return Result.success(safeBrowsers.first())
    }

    fun buildSafeDraftIntent(
        action: String,
        uriText: String,
        subject: String = "",
        body: String = "",
        targetPackage: String = "",
    ): Result<Intent> {
        val cleanUri = uriText.trim()
        if (cleanUri.isEmpty() || cleanUri.length > 2048) {
            return Result.failure(IllegalArgumentException("invalid intent uri"))
        }
        if (targetPackage.isNotEmpty()) {
            if (!isValidPackageName(targetPackage) || isTier4Forbidden(targetPackage)) {
                return Result.failure(SecurityException("target package is forbidden"))
            }
        }
        val lower = cleanUri.lowercase()
        val intent = when (action) {
            "view" -> {
                val isHttp = lower.startsWith("http://") || lower.startsWith("https://")
                if (isHttp) {
                    if (!UrlPolicy.isAllowed(cleanUri)) {
                        return Result.failure(IllegalArgumentException("url rejected by policy"))
                    }
                } else if (!lower.startsWith("geo:")) {
                    return Result.failure(IllegalArgumentException("view requires http, https, or geo uri"))
                }
                Intent(Intent.ACTION_VIEW, Uri.parse(cleanUri)).apply {
                    if (isHttp) {
                        addCategory(Intent.CATEGORY_BROWSABLE)
                    }
                }
            }

            "geo" -> {
                if (!lower.startsWith("geo:")) {
                    return Result.failure(IllegalArgumentException("geo action requires geo: uri"))
                }
                Intent(Intent.ACTION_VIEW, Uri.parse(cleanUri))
            }

            "dial" -> {
                if (!lower.startsWith("tel:")) {
                    return Result.failure(IllegalArgumentException("dial action requires tel: uri"))
                }
                val number = cleanUri.substring(4)
                if (number.isEmpty() || number.length > 32 ||
                    !number.all { it.isDigit() || it in "+- ()" }
                ) {
                    return Result.failure(IllegalArgumentException("invalid phone number"))
                }
                Intent(Intent.ACTION_DIAL, Uri.parse(cleanUri))
            }

            "sendto" -> {
                if (!lower.startsWith("mailto:") && !lower.startsWith("smsto:")) {
                    return Result.failure(IllegalArgumentException("sendto requires mailto: or smsto: uri"))
                }
                Intent(Intent.ACTION_SENDTO, Uri.parse(cleanUri)).apply {
                    if (subject.isNotEmpty()) {
                        putExtra(Intent.EXTRA_SUBJECT, sanitizeDisplay(subject, 200, false))
                    }
                    if (body.isNotEmpty()) {
                        val cleanBody = sanitizeDisplay(body, 1000, true)
                        putExtra(Intent.EXTRA_TEXT, cleanBody)
                        putExtra("sms_body", cleanBody)
                    }
                }
            }

            else -> return Result.failure(IllegalArgumentException("unsupported draft intent action"))
        }
        if (targetPackage.isNotEmpty()) {
            intent.setPackage(targetPackage)
        }
        intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        return Result.success(intent)
    }
}
