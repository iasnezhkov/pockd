// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0
package dev.nonbiri.pockd.service

import android.content.Context
import android.content.Intent
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.content.pm.Signature
import android.net.Uri
import android.os.Build
import android.provider.Settings
import androidx.core.content.FileProvider
import java.io.File
import java.io.FileOutputStream
import java.net.HttpURLConnection
import java.net.URL
import java.security.MessageDigest
import org.json.JSONArray
import org.json.JSONObject

data class PockdRelease(
    val tag: String,
    val version: String,
    val prerelease: Boolean,
    val htmlUrl: String,
    val apkName: String?,
    val apkUrl: String?,
    val daemonName: String?,
    val daemonUrl: String?,
    val sumsUrl: String?,
)

sealed class AppInstallOutcome {
    object Launched : AppInstallOutcome()
    object PermissionRequested : AppInstallOutcome()
    data class Failed(val reason: String) : AppInstallOutcome()
}

data class UpdateState(
    val checking: Boolean = false,
    val downloading: Boolean = false,
    val includePrereleases: Boolean = false,
    val latestRelease: PockdRelease? = null,
    val appUpdateAvailable: Boolean = false,
    val daemonUpdateAvailable: Boolean = false,
    val message: String? = null,
)

object AppUpdater {
    private val ALLOWED_HOSTS = setOf(
        "api.github.com",
        "github.com",
        "objects.githubusercontent.com",
        "release-assets.githubusercontent.com",
        "dl.nonbiri.dev",
    )
    private const val CONNECT_TIMEOUT_MS = 8000
    private const val READ_TIMEOUT_MS = 20000
    private const val MAX_APK_BYTES = 128L * 1024L * 1024L
    private const val MAX_SUMS_BYTES = 256 * 1024
    private const val UPDATES_DIR = "updates"

    fun isAllowedReleaseUrl(rawUrl: String): Boolean {
        val parsed = runCatching { URL(rawUrl) }.getOrNull() ?: return false
        if (!parsed.protocol.equals("https", ignoreCase = true)) {
            return false
        }
        val host = parsed.host.lowercase()
        return ALLOWED_HOSTS.contains(host)
    }

    fun normalizeVersion(tagOrVersion: String): String =
        tagOrVersion.trim().removePrefix("v").removePrefix("V")

    fun compareVersions(leftRaw: String, rightRaw: String): Int {
        val leftClean = normalizeVersion(leftRaw)
        val rightClean = normalizeVersion(rightRaw)
        val leftMain = leftClean.substringBefore('-')
        val rightMain = rightClean.substringBefore('-')
        val leftParts = leftMain.split('.').map { it.toIntOrNull() ?: 0 }
        val rightParts = rightMain.split('.').map { it.toIntOrNull() ?: 0 }
        val maxLen = maxOf(leftParts.size, rightParts.size, 3)
        for (i in 0 until maxLen) {
            val l = leftParts.getOrElse(i) { 0 }
            val r = rightParts.getOrElse(i) { 0 }
            if (l != r) {
                return l.compareTo(r)
            }
        }
        val leftPre = leftClean.contains('-')
        val rightPre = rightClean.contains('-')
        return when {
            leftPre && !rightPre -> -1
            !leftPre && rightPre -> 1
            else -> leftClean.compareTo(rightClean)
        }
    }

    fun parseSha256Sums(content: String): Map<String, String> {
        val result = LinkedHashMap<String, String>()
        for (line in content.lineSequence()) {
            val trimmed = line.trim()
            if (trimmed.isEmpty() || trimmed.startsWith("#")) {
                continue
            }
            val parts = trimmed.split(Regex("\\s+"), limit = 2)
            if (parts.size < 2) {
                continue
            }
            val digest = parts[0].lowercase()
            if (digest.length != 64 || !digest.all { it in '0'..'9' || it in 'a'..'f' }) {
                continue
            }
            val name = parts[1].trim().removePrefix("*").substringAfterLast('/')
            if (name.isNotEmpty()) {
                result[name] = digest
            }
        }
        return result
    }

    fun parseGitHubReleases(jsonBody: String, includePrereleases: Boolean): List<PockdRelease> {
        val array = JSONArray(jsonBody)
        val out = mutableListOf<PockdRelease>()
        for (i in 0 until array.length()) {
            val entry = array.optJSONObject(i) ?: continue
            if (entry.optBoolean("draft", false)) {
                continue
            }
            val prerelease = entry.optBoolean("prerelease", false)
            if (prerelease && !includePrereleases) {
                continue
            }
            val tag = entry.optString("tag_name", "").trim()
            if (tag.isEmpty()) {
                continue
            }
            val htmlUrl = entry.optString("html_url", "").trim()
            val assets = entry.optJSONArray("assets") ?: JSONArray()
            var apkName: String? = null
            var apkUrl: String? = null
            var daemonName: String? = null
            var daemonUrl: String? = null
            var sumsUrl: String? = null
            for (j in 0 until assets.length()) {
                val asset = assets.optJSONObject(j) ?: continue
                val name = asset.optString("name", "").trim()
                val url = asset.optString("browser_download_url", "").trim()
                if (name.isEmpty() || !isAllowedReleaseUrl(url)) {
                    continue
                }
                val lower = name.lowercase()
                when {
                    lower.endsWith(".apk") && apkUrl == null -> {
                        apkName = name
                        apkUrl = url
                    }

                    lower.contains("sha256") && !lower.endsWith(".apk") && !lower.endsWith(".img") -> {
                        sumsUrl = url
                    }

                    lower.contains("arm64") && lower.contains("pockd") &&
                        !lower.endsWith(".apk") && !lower.endsWith(".img") &&
                        !lower.endsWith(".zst") && !lower.endsWith(".gz") &&
                        !lower.endsWith(".xz") && !lower.endsWith(".json") -> {
                        daemonName = name
                        daemonUrl = url
                    }
                }
            }
            out.add(
                PockdRelease(
                    tag = tag,
                    version = normalizeVersion(tag),
                    prerelease = prerelease,
                    htmlUrl = htmlUrl,
                    apkName = apkName,
                    apkUrl = apkUrl,
                    daemonName = daemonName,
                    daemonUrl = daemonUrl,
                    sumsUrl = sumsUrl,
                ),
            )
        }
        return out
    }

    fun fetchLatestRelease(repo: String, includePrereleases: Boolean): PockdRelease? {
        val url = "https://api.github.com/repos/$repo/releases?per_page=15"
        val body = httpGetText(url, maxBytes = 1024 * 1024, accept = "application/vnd.github+json")
        return parseGitHubReleases(body, includePrereleases).firstOrNull()
    }

    fun downloadVerifiedApk(context: Context, release: PockdRelease): File {
        val apkName = release.apkName ?: error("Release ${release.tag} has no APK asset")
        val apkUrl = release.apkUrl ?: error("Release ${release.tag} has no APK URL")
        val sumsUrl = release.sumsUrl ?: error("Release ${release.tag} has no SHA256SUMS asset")
        val sumsText = httpGetText(sumsUrl, maxBytes = MAX_SUMS_BYTES)
        val sums = parseSha256Sums(sumsText)
        val expectedSha = sums[apkName] ?: error("SHA256SUMS has no entry for $apkName")

        val updatesDir = File(context.cacheDir, UPDATES_DIR).apply { mkdirs() }
        val safeName = apkName.replace(Regex("[^A-Za-z0-9._-]"), "_")
        val destFile = File(updatesDir, safeName)
        val tmpFile = File(updatesDir, "$safeName.part")
        if (tmpFile.exists()) {
            tmpFile.delete()
        }
        val actualSha = httpDownloadWithSha256(apkUrl, tmpFile, MAX_APK_BYTES)
        if (!actualSha.equals(expectedSha, ignoreCase = true)) {
            tmpFile.delete()
            error("SHA-256 mismatch for $apkName")
        }
        if (destFile.exists()) {
            destFile.delete()
        }
        if (!tmpFile.renameTo(destFile)) {
            tmpFile.delete()
            error("Failed to stage verified APK")
        }
        return destFile
    }

    fun installApk(context: Context, apkFile: File): AppInstallOutcome {
        if (!apkFile.isFile) {
            return AppInstallOutcome.Failed("APK file missing")
        }
        val pm = context.packageManager
        val archive = getArchiveInfoCompat(pm, apkFile.path)
            ?: return AppInstallOutcome.Failed("Invalid APK archive")
        if (archive.packageName != context.packageName) {
            return AppInstallOutcome.Failed("Package mismatch: ${archive.packageName}")
        }
        val installed = getPackageInfoCompat(pm, context.packageName)
            ?: return AppInstallOutcome.Failed("Cannot read installed package info")
        val archiveSigners = archive.signingInfo?.apkContentsSigners
        val installedSigners = installed.signingInfo?.apkContentsSigners
        if (archiveSigners.isNullOrEmpty() || installedSigners.isNullOrEmpty() ||
            !signaturesMatch(archiveSigners, installedSigners)
        ) {
            return AppInstallOutcome.Failed("APK signing certificate mismatch")
        }
        if (archive.longVersionCode <= installed.longVersionCode) {
            return AppInstallOutcome.Failed("APK version is not newer than installed")
        }
        if (!pm.canRequestPackageInstalls()) {
            val perm = Intent(Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES).apply {
                data = Uri.parse("package:${context.packageName}")
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            }
            return if (runCatching { context.startActivity(perm) }.isSuccess) {
                AppInstallOutcome.PermissionRequested
            } else {
                AppInstallOutcome.Failed("Cannot open install permission settings")
            }
        }
        apkFile.setReadOnly()
        val uri = FileProvider.getUriForFile(context, "${context.packageName}.updates", apkFile)
        val intent = Intent(Intent.ACTION_VIEW).apply {
            setDataAndType(uri, "application/vnd.android.package-archive")
            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_ACTIVITY_NEW_TASK)
        }
        return if (runCatching { context.startActivity(intent) }.isSuccess) {
            AppInstallOutcome.Launched
        } else {
            AppInstallOutcome.Failed("Failed to launch package installer")
        }
    }

    @Suppress("DEPRECATION")
    private fun getArchiveInfoCompat(pm: PackageManager, path: String): PackageInfo? = runCatching {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            pm.getPackageArchiveInfo(
                path,
                PackageManager.PackageInfoFlags.of(PackageManager.GET_SIGNING_CERTIFICATES.toLong()),
            )
        } else {
            pm.getPackageArchiveInfo(path, PackageManager.GET_SIGNING_CERTIFICATES)
        }
    }.getOrNull()

    @Suppress("DEPRECATION")
    private fun getPackageInfoCompat(pm: PackageManager, pkg: String): PackageInfo? = runCatching {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            pm.getPackageInfo(
                pkg,
                PackageManager.PackageInfoFlags.of(PackageManager.GET_SIGNING_CERTIFICATES.toLong()),
            )
        } else {
            pm.getPackageInfo(pkg, PackageManager.GET_SIGNING_CERTIFICATES)
        }
    }.getOrNull()

    private fun signaturesMatch(a: Array<Signature>, b: Array<Signature>): Boolean {
        if (a.size != b.size) return false
        return a.map { it.toCharsString() }.toSet() == b.map { it.toCharsString() }.toSet()
    }

    private fun openVerifiedConnection(rawUrl: String, accept: String? = null): HttpURLConnection {
        var currentUrl = rawUrl
        for (hop in 0 until 5) {
            require(isAllowedReleaseUrl(currentUrl)) { "Disallowed release host: $currentUrl" }
            val conn = (URL(currentUrl).openConnection() as HttpURLConnection).apply {
                instanceFollowRedirects = false
                connectTimeout = CONNECT_TIMEOUT_MS
                readTimeout = READ_TIMEOUT_MS
                setRequestProperty("User-Agent", "pockd-android")
                if (accept != null) {
                    setRequestProperty("Accept", accept)
                }
            }
            val code = conn.responseCode
            if (code in 301..308) {
                val location = conn.getHeaderField("Location")
                conn.disconnect()
                require(!location.isNullOrBlank()) { "Redirect missing Location header" }
                currentUrl = URL(URL(currentUrl), location).toString()
                continue
            }
            if (code !in 200..299) {
                conn.disconnect()
                error("HTTP $code from ${URL(currentUrl).host}")
            }
            return conn
        }
        error("Too many redirects")
    }

    private fun httpGetText(rawUrl: String, maxBytes: Int, accept: String? = null): String {
        val conn = openVerifiedConnection(rawUrl, accept)
        return try {
            val out = java.io.ByteArrayOutputStream()
            val buf = ByteArray(8192)
            conn.inputStream.use { input ->
                var total = 0
                while (true) {
                    val n = input.read(buf)
                    if (n < 0) break
                    total += n
                    require(total <= maxBytes) { "Response exceeds size limit" }
                    out.write(buf, 0, n)
                }
            }
            out.toString("UTF-8")
        } finally {
            conn.disconnect()
        }
    }

    private fun httpDownloadWithSha256(rawUrl: String, target: File, maxBytes: Long): String {
        val conn = openVerifiedConnection(rawUrl)
        return try {
            val digest = MessageDigest.getInstance("SHA-256")
            val buf = ByteArray(16 * 1024)
            var total = 0L
            conn.inputStream.use { input ->
                FileOutputStream(target).use { output ->
                    while (true) {
                        val n = input.read(buf)
                        if (n < 0) break
                        total += n
                        require(total <= maxBytes) { "APK exceeds size limit" }
                        digest.update(buf, 0, n)
                        output.write(buf, 0, n)
                    }
                }
            }
            digest.digest().joinToString("") { "%02x".format(it) }
        } finally {
            conn.disconnect()
        }
    }
}
