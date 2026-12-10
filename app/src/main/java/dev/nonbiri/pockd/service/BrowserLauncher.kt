// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0
package dev.nonbiri.pockd.service

import android.content.Context
import android.content.Intent
import android.os.PowerManager
import androidx.core.net.toUri
import dev.nonbiri.pockd.protocol.UrlPolicy

object BrowserLauncher {
    const val CHROME_PACKAGE: String = "com.android.chrome"

    enum class Outcome {
        LAUNCHED,
        DEFERRED,
        REJECTED,
    }

    fun viewIntent(url: String, preferChrome: Boolean): Intent? {
        if (!UrlPolicy.isAllowed(url)) {
            return null
        }
        val intent = Intent(Intent.ACTION_VIEW, url.toUri().normalizeScheme())
        intent.addCategory(Intent.CATEGORY_BROWSABLE)
        intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        intent.addFlags(Intent.FLAG_ACTIVITY_RESET_TASK_IF_NEEDED)
        if (preferChrome) {
            intent.setPackage(CHROME_PACKAGE)
        }
        return intent
    }

    fun resolvedIntent(context: Context, url: String): Intent? {
        val chrome = viewIntent(url, true)
        if (chrome != null && isResolvable(context, chrome)) {
            return chrome
        }
        val any = viewIntent(url, false) ?: return null
        return if (isResolvable(context, any)) any else null
    }

    fun launch(context: Context, url: String, foreground: Boolean): Outcome {
        if (!UrlPolicy.isAllowed(url)) {
            return Outcome.REJECTED
        }
        val intent = resolvedIntent(context, url) ?: return Outcome.DEFERRED
        if (!foreground || !isInteractive(context)) {
            return Outcome.DEFERRED
        }
        return try {
            context.startActivity(intent)
            Outcome.LAUNCHED
        } catch (error: Throwable) {
            Outcome.DEFERRED
        }
    }

    private fun isInteractive(context: Context): Boolean = try {
        context.getSystemService(PowerManager::class.java)?.isInteractive == true
    } catch (error: Throwable) {
        false
    }

    private fun isResolvable(context: Context, intent: Intent): Boolean = try {
        context.packageManager.resolveActivity(intent, 0) != null
    } catch (error: Throwable) {
        false
    }
}
