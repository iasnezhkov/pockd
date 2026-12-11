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
import java.io.InputStream
import java.net.HttpURLConnection
import java.net.SocketTimeoutException
import java.net.URL
import java.net.UnknownHostException
import java.security.MessageDigest
import java.util.concurrent.atomic.AtomicBoolean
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
    val daemonSigName: String? = null,
    val daemonSigUrl: String? = null,
    val sumsUrl: String?,
    val title: String = tag,
    val publishedAt: String = "",
    val notes: String = "",
    val apkSizeBytes: Long = -1L,
    val daemonSizeBytes: Long = -1L,
)

data class VerifiedDaemonBundle(
    val binaryFile: File,
    val sigBytes: ByteArray,
)

class UpdateCancelledException : Exception("Download cancelled")

sealed class AppInstallOutcome {
    object Launched : AppInstallOutcome()
    object PermissionRequested : AppInstallOutcome()
    data class Failed(val reason: String) : AppInstallOutcome()
}

enum class UpdateAllStage {
    NONE,
    DAEMON,
    APP,
}

data class UpdateState(
    val checking: Boolean = false,
    val downloading: Boolean = false,
    val updatingDaemon: Boolean = false,
    val updateAllStage: UpdateAllStage = UpdateAllStage.NONE,
    val downloadBytes: Long = 0L,
    val downloadTotalBytes: Long = -1L,
    val includePrereleases: Boolean = false,
    val latestRelease: PockdRelease? = null,
    val releases: List<PockdRelease> = emptyList(),
    val appUpdateAvailable: Boolean = false,
    val daemonUpdateAvailable: Boolean = false,
    val cachedApkReady: Boolean = false,
    val lastCheckedAtMs: Long = 0L,
    val activeReleaseTag: String? = null,
    val message: String? = null,
    val isError: Boolean = false,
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
    private const val MAX_DAEMON_BYTES = 16L * 1024L * 1024L
    private const val MAX_DAEMON_SIG_BYTES = 2048
    private const val MAX_SUMS_BYTES = 256 * 1024
    private const val UPDATES_DIR = "updates"
    private const val DAEMON_UPDATE_NAME = "pockd-daemon-update.bin"
    internal const val PART_SUFFIX = ".part"
    internal const val STARTUP_KEEP_WINDOW_MS = 60L * 60L * 1000L
    private val cancelRequested = AtomicBoolean(false)

    fun cancelDownload() {
        cancelRequested.set(true)
    }

    fun resetCancellation() {
        cancelRequested.set(false)
    }

    fun isCancellationRequested(): Boolean = cancelRequested.get()

    fun isAllowedReleaseUrl(rawUrl: String): Boolean {
        val parsed = runCatching { URL(rawUrl) }.getOrNull() ?: return false
        if (!parsed.protocol.equals("https", ignoreCase = true)) {
            return false
        }
        if (parsed.userInfo != null || parsed.port != -1) {
            return false
        }
        val host = parsed.host.lowercase()
        return ALLOWED_HOSTS.contains(host)
    }

    fun normalizeVersion(tagOrVersion: String): String =
        tagOrVersion.trim().removePrefix("v").removePrefix("V")

    fun compareVersions(leftRaw: String, rightRaw: String): Int {
        val leftClean = normalizeVersion(leftRaw).substringBefore('+')
        val rightClean = normalizeVersion(rightRaw).substringBefore('+')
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
        val leftPre = leftClean.substringAfter('-', "")
        val rightPre = rightClean.substringAfter('-', "")
        return when {
            leftPre.isNotEmpty() && rightPre.isEmpty() -> -1
            leftPre.isEmpty() && rightPre.isNotEmpty() -> 1
            leftPre == rightPre -> 0
            else -> comparePrerelease(leftPre, rightPre)
        }
    }

    private fun comparePrerelease(left: String, right: String): Int {
        val leftIds = left.split('.')
        val rightIds = right.split('.')
        val count = maxOf(leftIds.size, rightIds.size)
        for (index in 0 until count) {
            val l = leftIds.getOrNull(index) ?: return -1
            val r = rightIds.getOrNull(index) ?: return 1
            val lNum = l.toIntOrNull()
            val rNum = r.toIntOrNull()
            val cmp = when {
                lNum != null && rNum != null -> lNum.compareTo(rNum)
                lNum != null -> -1
                rNum != null -> 1
                else -> l.compareTo(r)
            }
            if (cmp != 0) {
                return cmp
            }
        }
        return 0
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
            val title = entry.optString("name", "").trim().ifEmpty { tag }
            val publishedAt = entry.optString("published_at", "").trim()
            val notes = entry.optString("body", "").trim()
            val htmlUrl = entry.optString("html_url", "").trim()
            val assets = entry.optJSONArray("assets") ?: JSONArray()
            var apkName: String? = null
            var apkUrl: String? = null
            var apkSizeBytes = -1L
            var daemonName: String? = null
            var daemonUrl: String? = null
            var daemonSizeBytes = -1L
            var daemonSigName: String? = null
            var daemonSigUrl: String? = null
            var sumsUrl: String? = null
            for (j in 0 until assets.length()) {
                val asset = assets.optJSONObject(j) ?: continue
                val name = asset.optString("name", "").trim()
                val url = asset.optString("browser_download_url", "").trim()
                val size = asset.optLong("size", -1L)
                if (name.isEmpty() || !isAllowedReleaseUrl(url)) {
                    continue
                }
                val lower = name.lowercase()
                when {
                    lower.endsWith(".apk") && apkUrl == null -> {
                        apkName = name
                        apkUrl = url
                        apkSizeBytes = size
                    }

                    lower == "sha256sums" || lower == "sha256sums.txt" -> {
                        sumsUrl = url
                    }

                    sumsUrl == null && lower.contains("sha256") &&
                        !lower.endsWith(".apk") && !lower.endsWith(".img") &&
                        !lower.endsWith(".sig") && !lower.endsWith(".asc") -> {
                        sumsUrl = url
                    }

                    lower.endsWith(".sig") && lower.contains("arm64") && lower.contains("pockd") &&
                        daemonSigUrl == null -> {
                        daemonSigName = name
                        daemonSigUrl = url
                    }

                    lower.contains("arm64") && lower.contains("pockd") &&
                        !lower.endsWith(".apk") && !lower.endsWith(".img") &&
                        !lower.endsWith(".zst") && !lower.endsWith(".gz") &&
                        !lower.endsWith(".xz") && !lower.endsWith(".json") &&
                        !lower.endsWith(".sig") && !lower.endsWith(".asc") -> {
                        daemonName = name
                        daemonUrl = url
                        daemonSizeBytes = size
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
                    daemonSigName = daemonSigName,
                    daemonSigUrl = daemonSigUrl,
                    sumsUrl = sumsUrl,
                    title = title,
                    publishedAt = publishedAt,
                    notes = notes,
                    apkSizeBytes = apkSizeBytes,
                    daemonSizeBytes = daemonSizeBytes,
                ),
            )
        }
        return out
    }

    fun fetchReleases(repo: String, includePrereleases: Boolean): List<PockdRelease> {
        val url = "https://api.github.com/repos/$repo/releases?per_page=30"
        val body = httpGetText(url, maxBytes = 1024 * 1024, accept = "application/vnd.github+json")
        return parseGitHubReleases(body, includePrereleases)
            .sortedWith { a, b -> compareVersions(b.version, a.version) }
    }

    fun fetchLatestRelease(repo: String, includePrereleases: Boolean): PockdRelease? =
        fetchReleases(repo, includePrereleases).firstOrNull()

    fun hasCachedApk(context: Context, release: PockdRelease?): Boolean {
        val apkName = release?.apkName ?: return false
        val safeName = sanitizeApkFileName(apkName)
        val file = File(File(context.cacheDir, UPDATES_DIR), safeName)
        return file.isFile && file.length() > 0L
    }

    fun friendlyError(error: Throwable, fallback: String): String {
        val raw = error.message.orEmpty()
        return when {
            error is UnknownHostException || raw.contains("Unable to resolve host", ignoreCase = true) ->
                "No internet connection"

            error is SocketTimeoutException || raw.contains("timed out", ignoreCase = true) ->
                "Connection timed out"

            raw.contains("HTTP 403", ignoreCase = true) || raw.contains("HTTP 429", ignoreCase = true) ->
                "GitHub API rate limit reached; try again shortly"

            raw.contains("HTTP 404", ignoreCase = true) ->
                "Release asset not found on GitHub"

            raw.isNotBlank() -> raw
            else -> fallback
        }
    }

    fun downloadVerifiedApk(
        context: Context,
        release: PockdRelease,
        isCancelled: () -> Boolean = ::isCancellationRequested,
        onProgress: (Long, Long) -> Unit = { _, _ -> },
    ): File {
        if (isCancelled()) {
            throw UpdateCancelledException()
        }
        val apkName = release.apkName ?: error("Release ${release.tag} has no APK asset")
        val apkUrl = release.apkUrl ?: error("Release ${release.tag} has no APK URL")
        val sumsUrl = release.sumsUrl ?: error("Release ${release.tag} has no SHA256SUMS asset")
        val sumsText = httpGetText(sumsUrl, maxBytes = MAX_SUMS_BYTES)
        val sums = parseSha256Sums(sumsText)
        val expectedSha = sums[apkName] ?: error("SHA256SUMS has no entry for $apkName")

        val updatesDir = File(context.cacheDir, UPDATES_DIR).apply { mkdirs() }
        val safeName = sanitizeApkFileName(apkName)
        val destFile = File(updatesDir, safeName)
        if (cachedFileMatchesSha256(destFile, expectedSha, MAX_APK_BYTES)) {
            pruneUpdatesDir(updatesDir, keepName = safeName)
            val size = destFile.length()
            onProgress(size, size)
            return destFile
        }
        pruneUpdatesDir(updatesDir)
        val tmpFile = File(updatesDir, "$safeName$PART_SUFFIX")
        if (tmpFile.exists()) {
            tmpFile.setWritable(true)
            tmpFile.delete()
        }
        val actualSha = try {
            httpDownloadWithSha256(apkUrl, tmpFile, MAX_APK_BYTES, isCancelled, onProgress)
        } catch (error: Throwable) {
            tmpFile.delete()
            throw error
        }
        if (!actualSha.equals(expectedSha, ignoreCase = true)) {
            tmpFile.delete()
            error("SHA-256 mismatch for $apkName")
        }
        if (destFile.exists()) {
            destFile.setWritable(true)
            destFile.delete()
        }
        if (!tmpFile.renameTo(destFile)) {
            tmpFile.delete()
            error("Failed to stage verified APK")
        }
        return destFile
    }

    fun downloadVerifiedDaemonBundle(
        context: Context,
        release: PockdRelease,
        isCancelled: () -> Boolean = ::isCancellationRequested,
        onProgress: (Long, Long) -> Unit = { _, _ -> },
    ): VerifiedDaemonBundle {
        if (isCancelled()) {
            throw UpdateCancelledException()
        }
        val daemonName = release.daemonName ?: error("Release ${release.tag} has no daemon binary")
        val daemonUrl = release.daemonUrl ?: error("Release ${release.tag} has no daemon URL")
        val sigName = release.daemonSigName ?: error("Release ${release.tag} has no daemon signature")
        val sigUrl = release.daemonSigUrl ?: error("Release ${release.tag} has no daemon signature URL")
        val sumsUrl = release.sumsUrl ?: error("Release ${release.tag} has no SHA256SUMS asset")
        val sums = parseSha256Sums(httpGetText(sumsUrl, maxBytes = MAX_SUMS_BYTES))
        val expectedDaemonSha = sums[daemonName] ?: error("SHA256SUMS has no entry for $daemonName")
        val expectedSigSha = sums[sigName] ?: error("SHA256SUMS has no entry for $sigName")

        val sigBytes = httpGetBytes(sigUrl, maxBytes = MAX_DAEMON_SIG_BYTES)
        if (sigBytes.isEmpty()) {
            error("Daemon signature file is empty")
        }
        val actualSigSha = sha256Hex(sigBytes)
        if (!actualSigSha.equals(expectedSigSha, ignoreCase = true)) {
            error("SHA-256 mismatch for $sigName")
        }

        val updatesDir = File(context.cacheDir, UPDATES_DIR).apply { mkdirs() }
        val destFile = File(updatesDir, DAEMON_UPDATE_NAME)
        if (cachedFileMatchesSha256(destFile, expectedDaemonSha, MAX_DAEMON_BYTES)) {
            pruneUpdatesDir(updatesDir, keepName = DAEMON_UPDATE_NAME)
            val size = destFile.length()
            onProgress(size, size)
            return VerifiedDaemonBundle(destFile, sigBytes)
        }
        pruneUpdatesDir(updatesDir)
        val tmpFile = File(updatesDir, "$DAEMON_UPDATE_NAME$PART_SUFFIX")
        if (tmpFile.exists()) {
            tmpFile.setWritable(true)
            tmpFile.delete()
        }
        val actualDaemonSha = try {
            httpDownloadWithSha256(daemonUrl, tmpFile, MAX_DAEMON_BYTES, isCancelled, onProgress)
        } catch (error: Throwable) {
            tmpFile.delete()
            throw error
        }
        if (!actualDaemonSha.equals(expectedDaemonSha, ignoreCase = true)) {
            tmpFile.delete()
            error("SHA-256 mismatch for $daemonName")
        }
        if (destFile.exists()) {
            destFile.setWritable(true)
            destFile.delete()
        }
        if (!tmpFile.renameTo(destFile)) {
            tmpFile.delete()
            error("Failed to stage verified daemon binary")
        }
        return VerifiedDaemonBundle(destFile, sigBytes)
    }

    internal fun cachedFileMatchesSha256(file: File, expectedSha: String, maxBytes: Long): Boolean {
        if (!file.isFile) return false
        val len = file.length()
        if (len <= 0L || len > maxBytes) return false
        val actual = runCatching { fileSha256Hex(file) }.getOrNull() ?: return false
        return actual.equals(expectedSha, ignoreCase = true)
    }

    private fun fileSha256Hex(file: File): String {
        val digest = MessageDigest.getInstance("SHA-256")
        val buf = ByteArray(16 * 1024)
        file.inputStream().use { input ->
            while (true) {
                val n = input.read(buf)
                if (n < 0) break
                digest.update(buf, 0, n)
            }
        }
        return digest.digest().joinToString("") { "%02x".format(it) }
    }

    private fun sha256Hex(bytes: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }

    private fun sanitizeApkFileName(raw: String): String {
        val cleaned = raw.replace(Regex("[^A-Za-z0-9._-]"), "_").trim('.')
        val capped = if (cleaned.length > 120) cleaned.takeLast(120) else cleaned
        if (capped.isEmpty() || capped == "." || capped == ".." || !capped.endsWith(".apk", ignoreCase = true)) {
            return "pockd-update.apk"
        }
        return capped
    }

    internal fun pruneUpdatesDir(updatesDir: File, keepName: String? = null) {
        updatesDir.listFiles()?.forEach { child ->
            if (keepName != null && child.name == keepName) {
                return@forEach
            }
            runCatching {
                if (child.isDirectory) {
                    child.deleteRecursively()
                } else {
                    child.setWritable(true)
                    child.delete()
                }
            }
        }
    }

    internal fun isStaleUpdateArtifact(
        name: String,
        lastModifiedMs: Long,
        archiveVersionCode: Long?,
        installedVersionCode: Long,
        nowMs: Long,
        maxAgeMs: Long = STARTUP_KEEP_WINDOW_MS,
    ): Boolean {
        if (name.endsWith(PART_SUFFIX)) {
            return true
        }
        if (nowMs - lastModifiedMs > maxAgeMs || lastModifiedMs > nowMs + maxAgeMs) {
            return true
        }
        if (archiveVersionCode == null) {
            return false
        }
        return archiveVersionCode <= installedVersionCode
    }

    fun pruneUpdatesCacheOnStartup(context: Context) {
        val updatesDir = File(context.cacheDir, UPDATES_DIR)
        if (!updatesDir.isDirectory) {
            return
        }
        val pm = context.packageManager
        val installedVersionCode =
            getPackageInfoCompat(pm, context.packageName)?.longVersionCode ?: Long.MAX_VALUE
        val now = System.currentTimeMillis()
        updatesDir.listFiles()?.forEach { child ->
            val stale = if (child.isDirectory) {
                true
            } else {
                isStaleUpdateArtifact(
                    name = child.name,
                    lastModifiedMs = child.lastModified(),
                    archiveVersionCode = if (child.name.endsWith(".apk", ignoreCase = true)) {
                        getArchiveInfoCompat(pm, child.path)?.longVersionCode
                    } else {
                        null
                    },
                    installedVersionCode = installedVersionCode,
                    nowMs = now,
                )
            }
            if (!stale) {
                return@forEach
            }
            runCatching {
                if (child.isDirectory) {
                    child.deleteRecursively()
                } else {
                    child.setWritable(true)
                    child.delete()
                }
            }
        }
    }

    fun installApk(context: Context, apkFile: File): AppInstallOutcome {
        if (!apkFile.isFile) {
            return AppInstallOutcome.Failed("APK file missing")
        }
        val pm = context.packageManager
        val archive = getArchiveInfoCompat(pm, apkFile.path)
        if (archive == null) {
            apkFile.delete()
            return AppInstallOutcome.Failed("Invalid APK archive")
        }
        if (archive.packageName != context.packageName) {
            apkFile.delete()
            return AppInstallOutcome.Failed("Package mismatch: ${archive.packageName}")
        }
        val installed = getPackageInfoCompat(pm, context.packageName)
            ?: return AppInstallOutcome.Failed("Cannot read installed package info")
        val archiveSigners = archive.signingInfo?.apkContentsSigners
        val installedSigners = installed.signingInfo?.apkContentsSigners
        if (archiveSigners.isNullOrEmpty() || installedSigners.isNullOrEmpty() ||
            !signaturesMatch(archiveSigners, installedSigners)
        ) {
            apkFile.delete()
            return AppInstallOutcome.Failed("APK signing certificate mismatch")
        }
        if (archive.longVersionCode <= installed.longVersionCode) {
            apkFile.delete()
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
            val code = try {
                conn.responseCode
            } catch (error: Throwable) {
                conn.disconnect()
                throw error
            }
            if (code == 301 || code == 302 || code == 303 || code == 307 || code == 308) {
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

    private fun httpGetBytes(rawUrl: String, maxBytes: Int, accept: String? = null): ByteArray {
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
            out.toByteArray()
        } finally {
            conn.disconnect()
        }
    }

    private fun httpGetText(rawUrl: String, maxBytes: Int, accept: String? = null): String =
        String(httpGetBytes(rawUrl, maxBytes, accept), Charsets.UTF_8)

    private fun httpDownloadWithSha256(
        rawUrl: String,
        target: File,
        maxBytes: Long,
        isCancelled: () -> Boolean,
        onProgress: (Long, Long) -> Unit = { _, _ -> },
    ): String {
        val conn = openVerifiedConnection(rawUrl)
        return try {
            val contentLength = conn.contentLengthLong.takeIf { it in 1L..maxBytes } ?: -1L
            onProgress(0L, contentLength)
            conn.inputStream.use { input ->
                streamToFileWithSha256(input, target, maxBytes, contentLength, isCancelled, onProgress)
            }
        } finally {
            conn.disconnect()
        }
    }

    internal fun streamToFileWithSha256(
        input: InputStream,
        target: File,
        maxBytes: Long,
        contentLength: Long,
        isCancelled: () -> Boolean,
        onProgress: (Long, Long) -> Unit = { _, _ -> },
    ): String {
        val digest = MessageDigest.getInstance("SHA-256")
        val buf = ByteArray(16 * 1024)
        var total = 0L
        var lastReported = 0L
        try {
            FileOutputStream(target).use { output ->
                while (true) {
                    if (isCancelled()) {
                        throw UpdateCancelledException()
                    }
                    val n = input.read(buf)
                    if (n < 0) {
                        break
                    }
                    total += n
                    require(total <= maxBytes) { "Download exceeds size limit" }
                    digest.update(buf, 0, n)
                    output.write(buf, 0, n)
                    if (total - lastReported >= PROGRESS_STEP_BYTES) {
                        lastReported = total
                        onProgress(total, contentLength)
                    }
                }
            }
        } catch (error: Throwable) {
            runCatching { target.setWritable(true) }
            runCatching { target.delete() }
            throw error
        }
        onProgress(total, if (contentLength > 0L) contentLength else total)
        return digest.digest().joinToString("") { "%02x".format(it) }
    }

    private const val PROGRESS_STEP_BYTES = 64L * 1024L
}
