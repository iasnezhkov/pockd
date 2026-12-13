// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0
package dev.nonbiri.pockd.service

import org.json.JSONObject
import dev.nonbiri.pockd.R
import dev.nonbiri.pockd.protocol.DaemonStatus
import dev.nonbiri.pockd.protocol.ProtocolFrames

enum class KitMethod(val wire: String) {
    NPM_HOME("npm-home"),
    VENDOR_RELEASE("vendor-release"),
    NATIVE_TARBALL("native-tarball"),
    DISTRO_PACKAGES("distro-packages"),
}

data class Kit(
    val id: String,
    val titleRes: Int,
    val subtitleRes: Int,
    val sourceRes: Int,
    val method: KitMethod,
    val pinnedVersion: String,
    val distros: Set<String>,
    val requiresSudo: Boolean,
    val minFreeBytes: Long,
    val minFreeInodes: Long,
    val minNodeMajor: Int,
    val caveatRes: Int? = null,
    val experimental: Boolean = false,
    val enabled: Boolean = true,
)

sealed interface KitStatus {
    data object Unknown : KitStatus
    data object NotInstalled : KitStatus
    data class Installed(val version: String?) : KitStatus
    data class UpdateAvailable(val installed: String, val target: String) : KitStatus
}

sealed interface KitEligibility {
    data object Ok : KitEligibility
    data class Blocked(val reasonRes: Int, val arg: String? = null) : KitEligibility
}

data class KitEntry(
    val id: String,
    val installed: Boolean,
    val version: String? = null,
    val method: String = "",
    val path: String = "",
    val source: String = "",
)

data class KitProbe(
    val schema: Int,
    val helperVersion: Int,
    val catalogVersion: Int,
    val distro: String,
    val libc: String,
    val nodeMajor: Int,
    val npmPrefix: String,
    val freeBytes: Long,
    val freeInodes: Long,
    val sudoUsable: Boolean,
    val entries: List<KitEntry>,
    val handoffHelper: Boolean = false,
) {
    val kitIds: Set<String> get() = entries.map { it.id }.toSet()
    val helperOutdated: Boolean get() = catalogVersion < KitCatalog.CATALOG_VERSION
    val measured: Boolean get() = freeBytes >= 0L && freeInodes >= 0L

    fun entry(id: String): KitEntry? = entries.firstOrNull { it.id == id }
}

object KitCatalog {
    const val CATALOG_VERSION: Int = 4
    const val PROBE_SCHEMA: Int = 1
    const val SESSION_PREFIX: String = "kit-"
    const val DONE_TAG_PREFIX: String = "pockd-kit:done:"
    const val FAIL_TAG_PREFIX: String = "pockd-kit:fail:"
    const val PROGRESS_TAG_PREFIX: String = "pockd-kit:progress:"
    const val GLOBAL_MIN_FREE_BYTES: Long = 512L * MB
    const val GLOBAL_MIN_FREE_INODES: Long = 20_000L

    val ID_PATTERN: Regex = Regex("^[a-z][a-z0-9-]{1,18}$")

    val ALL: List<Kit> = listOf(
        Kit(
            id = "claude-code",
            titleRes = R.string.kit_claude_code,
            subtitleRes = R.string.kit_claude_code_sub,
            sourceRes = R.string.kit_source_claude,
            method = KitMethod.VENDOR_RELEASE,
            pinnedVersion = "",
            distros = setOf("debian", "alpine"),
            requiresSudo = false,
            minFreeBytes = 700L * MB,
            minFreeInodes = 10_000L,
            minNodeMajor = 0,
            caveatRes = R.string.kit_caveat_auth,
        ),
        Kit(
            id = "codex",
            titleRes = R.string.kit_codex,
            subtitleRes = R.string.kit_codex_sub,
            sourceRes = R.string.kit_source_codex,
            method = KitMethod.VENDOR_RELEASE,
            pinnedVersion = "",
            distros = setOf("debian", "alpine"),
            requiresSudo = false,
            minFreeBytes = 384L * MB,
            minFreeInodes = 5_000L,
            minNodeMajor = 0,
            caveatRes = R.string.kit_caveat_auth,
        ),
        Kit(
            id = "agy",
            titleRes = R.string.kit_agy,
            subtitleRes = R.string.kit_agy_sub,
            sourceRes = R.string.kit_source_agy,
            method = KitMethod.VENDOR_RELEASE,
            pinnedVersion = "",
            distros = setOf("debian", "alpine"),
            requiresSudo = false,
            minFreeBytes = 384L * MB,
            minFreeInodes = 5_000L,
            minNodeMajor = 0,
            caveatRes = R.string.kit_caveat_auth,
            enabled = true,
        ),
        Kit(
            id = "opencode",
            titleRes = R.string.kit_opencode,
            subtitleRes = R.string.kit_opencode_sub,
            sourceRes = R.string.kit_source_opencode,
            method = KitMethod.VENDOR_RELEASE,
            pinnedVersion = "",
            distros = setOf("debian", "alpine"),
            requiresSudo = false,
            minFreeBytes = 700L * MB,
            minFreeInodes = 5_000L,
            minNodeMajor = 0,
            caveatRes = R.string.kit_caveat_opencode,
        ),
        Kit(
            id = "zai-glm",
            titleRes = R.string.kit_zai_glm,
            subtitleRes = R.string.kit_zai_glm_sub,
            sourceRes = R.string.kit_source_npm,
            method = KitMethod.NPM_HOME,
            pinnedVersion = "0.2.1",
            distros = setOf("debian", "alpine"),
            requiresSudo = false,
            minFreeBytes = 200L * MB,
            minFreeInodes = 15_000L,
            minNodeMajor = 18,
            caveatRes = R.string.kit_caveat_zai_glm,
        ),
        Kit(
            id = "core-dev-stack",
            titleRes = R.string.kit_core,
            subtitleRes = R.string.kit_core_sub,
            sourceRes = R.string.kit_source_distro,
            method = KitMethod.DISTRO_PACKAGES,
            pinnedVersion = "1",
            distros = setOf("debian", "alpine"),
            requiresSudo = true,
            minFreeBytes = 1200L * MB,
            minFreeInodes = 30_000L,
            minNodeMajor = 0,
            caveatRes = R.string.kit_caveat_sudo,
        ),
    )

    fun sessionName(id: String): String = SESSION_PREFIX + id

    fun byId(id: String): Kit? = ALL.firstOrNull { it.id == id && it.enabled }

    fun installCommand(id: String): String? {
        val kit = byId(id) ?: return null
        if (!ID_PATTERN.matches(kit.id)) {
            return null
        }
        if (!ProtocolFrames.isValidSessionName(sessionName(kit.id))) {
            return null
        }
        return "pockd-kit install ${kit.id} --confirmed\n"
    }

    fun doneTagToId(tag: String?): String? = tagToId(tag, DONE_TAG_PREFIX)

    fun failTagToId(tag: String?): String? = tagToId(tag, FAIL_TAG_PREFIX)

    fun progressTagToId(tag: String?): String? = tagToId(tag, PROGRESS_TAG_PREFIX)

    fun isProgressTag(tag: String?): Boolean = tag != null && tag.startsWith(PROGRESS_TAG_PREFIX)

    fun kitIdForHandoffAgent(agent: String): String? = when (agent) {
        "claude" -> "claude-code"
        "codex" -> "codex"
        "agy" -> "agy"
        else -> null
    }

    fun defaultStepsFor(kit: Kit, needsNode22: Boolean): List<String> = when (kit.method) {
        KitMethod.VENDOR_RELEASE -> listOf(
            "Fetch release manifest",
            "Download archive",
            "Verify checksum",
            "Install binary & PATH",
        )

        KitMethod.NATIVE_TARBALL -> listOf(
            "Download archive",
            "Verify checksum",
            "Extract & install binary",
        )

        KitMethod.NPM_HOME -> if (needsNode22) {
            listOf("Install Node.js 22 LTS", "Install npm package")
        } else {
            listOf("Install npm package")
        }

        KitMethod.DISTRO_PACKAGES -> listOf(
            "Update package index",
            "Install build toolchain",
            "Clean package cache",
        )
    }

    private fun tagToId(tag: String?, prefix: String): String? {
        val raw = tag ?: return null
        if (!raw.startsWith(prefix)) {
            return null
        }
        val id = raw.removePrefix(prefix)
        return if (byId(id) != null) id else null
    }
}

enum class KitLaunchKind {
    STARTED,
    RESTARTED,
    ATTACHED,
}

data class KitLaunchOutcome(val session: String, val kind: KitLaunchKind)

object KitRules {
    const val IDLE_RERUN_MS: Long = 60_000L

    fun launchKind(
        sessionKnown: Boolean,
        lastOutputAtMs: Long,
        nowMs: Long,
        idleRerunMs: Long = IDLE_RERUN_MS,
    ): KitLaunchKind {
        if (!sessionKnown) {
            return KitLaunchKind.STARTED
        }
        if (lastOutputAtMs == TabActivitySignals.NEVER) {
            return KitLaunchKind.RESTARTED
        }
        return if (nowMs - lastOutputAtMs >= idleRerunMs) {
            KitLaunchKind.RESTARTED
        } else {
            KitLaunchKind.ATTACHED
        }
    }

    fun eligibility(kit: Kit, status: DaemonStatus, probe: KitProbe?): KitEligibility = when {
        !kit.enabled -> KitEligibility.Blocked(R.string.kit_block_unavailable)
        probe == null -> KitEligibility.Blocked(R.string.kit_block_helper)
        !probe.kitIds.contains(kit.id) -> KitEligibility.Blocked(R.string.kit_block_helper)
        !kit.distros.contains(resolveDistro(status, probe)) ->
            KitEligibility.Blocked(R.string.kit_block_musl)

        kit.minNodeMajor > 0 && probe.nodeMajor >= 0 && probe.nodeMajor < kit.minNodeMajor &&
            !canBootstrapNode22(kit, probe) ->
            KitEligibility.Blocked(R.string.kit_block_node, kit.minNodeMajor.toString())

        requiresSudo(kit, status, probe) && !probe.sudoUsable ->
            KitEligibility.Blocked(R.string.kit_block_sudo)

        !probe.measured -> KitEligibility.Blocked(R.string.kit_block_space, "")
        probe.freeBytes < requiredBytes(kit, probe) ->
            KitEligibility.Blocked(R.string.kit_block_space, "")

        probe.freeInodes < kit.minFreeInodes ||
            probe.freeInodes < KitCatalog.GLOBAL_MIN_FREE_INODES ->
            KitEligibility.Blocked(R.string.kit_block_inodes)

        else -> KitEligibility.Ok
    }

    fun isMusl(status: DaemonStatus, probe: KitProbe?): Boolean =
        probe?.libc == "musl" || resolveDistro(status, probe) == "alpine"

    fun requiresSudo(kit: Kit, status: DaemonStatus, probe: KitProbe?): Boolean =
        kit.requiresSudo

    fun requiredBytes(kit: Kit): Long = maxOf(kit.minFreeBytes, KitCatalog.GLOBAL_MIN_FREE_BYTES)

    fun requiredBytes(kit: Kit, probe: KitProbe?): Long {
        val extra = if (probe != null && canBootstrapNode22(kit, probe)) {
            NODE22_BOOTSTRAP_EXTRA_BYTES
        } else {
            0L
        }
        return maxOf(kit.minFreeBytes + extra, KitCatalog.GLOBAL_MIN_FREE_BYTES)
    }

    fun canBootstrapNode22(kit: Kit, probe: KitProbe): Boolean =
        kit.method == KitMethod.NPM_HOME &&
            probe.libc == "glibc" &&
            probe.nodeMajor in 20 until 22 &&
            kit.minNodeMajor in (probe.nodeMajor + 1)..22

    private const val NODE22_BOOTSTRAP_EXTRA_BYTES: Long = 200L * MB

    fun resolveDistro(status: DaemonStatus, probe: KitProbe?): String {
        val fromProbe = probe?.distro?.trim().orEmpty()
        if (fromProbe.isNotEmpty()) {
            return fromProbe.lowercase()
        }
        return status.distro.trim().lowercase()
    }

    fun status(kit: Kit, probe: KitProbe?): KitStatus {
        if (probe == null) {
            return KitStatus.Unknown
        }
        val entry = probe.entry(kit.id)
        if (entry == null || !entry.installed) {
            return KitStatus.NotInstalled
        }
        val installed = entry.version ?: return KitStatus.Installed(null)
        if (kit.method == KitMethod.VENDOR_RELEASE ||
            kit.pinnedVersion.isEmpty() ||
            kit.pinnedVersion == "latest"
        ) {
            return KitStatus.Installed(installed)
        }
        if (AppUpdater.compareVersions(kit.pinnedVersion, installed) > 0) {
            return KitStatus.UpdateAvailable(installed, kit.pinnedVersion)
        }
        return KitStatus.Installed(installed)
    }

    fun updateAvailable(probe: KitProbe?): Boolean =
        KitCatalog.ALL.any { status(it, probe) is KitStatus.UpdateAvailable }

    fun installedIds(probe: KitProbe?): List<String> {
        val current = probe ?: return emptyList()
        return KitCatalog.ALL.filter { kit ->
            when (status(kit, current)) {
                is KitStatus.Installed, is KitStatus.UpdateAvailable -> true
                else -> false
            }
        }.map { it.id }
    }
}

object KitProbeParser {
    fun parse(json: JSONObject): Result<KitProbe> {
        if (!json.has("schema")) {
            return Result.failure(IllegalArgumentException("kit probe has no schema"))
        }
        val schema = json.optInt("schema", 0)
        if (schema != KitCatalog.PROBE_SCHEMA) {
            return Result.failure(
                IllegalArgumentException("kit probe schema $schema is not supported"),
            )
        }
        val entries = mutableListOf<KitEntry>()
        val array = json.optJSONArray("kits")
        if (array != null) {
            for (index in 0 until array.length()) {
                val item = array.optJSONObject(index) ?: continue
                val id = item.optString("id", "")
                if (id.isEmpty() || !KitCatalog.ID_PATTERN.matches(id)) {
                    continue
                }
                entries.add(
                    KitEntry(
                        id = id,
                        installed = item.optBoolean("installed", false),
                        version = item.optString("version", "").takeIf { it.isNotEmpty() },
                        method = item.optString("method", ""),
                        path = item.optString("path", ""),
                        source = item.optString("source", ""),
                    ),
                )
            }
        }
        return Result.success(
            KitProbe(
                schema = schema,
                helperVersion = json.optInt("helper_version", 0),
                catalogVersion = json.optInt("catalog_version", 0),
                distro = json.optString("distro", ""),
                libc = json.optString("libc", ""),
                nodeMajor = json.optInt("node_major", -1),
                npmPrefix = json.optString("npm_prefix", ""),
                freeBytes = json.optLong("free_bytes", -1L),
                freeInodes = json.optLong("free_inodes", -1L),
                sudoUsable = json.optBoolean("sudo_usable", false),
                entries = entries.sortedBy { it.id },
                handoffHelper = json.optBoolean("handoff_helper", false),
            ),
        )
    }
}

private const val MB: Long = 1024L * 1024L
