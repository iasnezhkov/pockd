// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0
package dev.nonbiri.pockd.service.phone

import android.content.Context
import android.os.Build
import kotlin.math.roundToInt
import org.json.JSONArray
import org.json.JSONObject

object LocationPrecisionGuard {
    fun effectivePrecision(requested: String, leasePrecision: String): String? {
        val normReq = if (requested == "fine") "fine" else "coarse"
        val normLease = if (leasePrecision == "fine") "fine" else "coarse"
        if (normReq == "fine" && normLease != "fine") {
            return null
        }
        return normReq
    }

    fun sanitizeCoordinate(value: Double, precision: String): Double {
        if (precision == "fine") {
            return value
        }
        return (value * 100.0).roundToInt() / 100.0
    }
}

data class PhoneActionDescriptor(
    val providerId: String,
    val packageName: String,
    val functionId: String,
    val summary: String,
    val requiresApproval: Boolean,
) {
    fun toJson(): JSONObject = JSONObject()
        .put("provider", providerId)
        .put("package", packageName)
        .put("function_id", functionId)
        .put("summary", PhonePolicy.sanitizeDisplay(summary, 160, false))
        .put("requires_approval", requiresApproval)
}

interface PhoneActionProvider {
    val providerId: String
    fun isAvailable(context: Context): Boolean
    fun listActions(context: Context, allowedPackages: Set<String>, filterPackage: String?): List<PhoneActionDescriptor>
    fun executeAction(
        context: Context,
        allowedPackages: Set<String>,
        packageName: String,
        functionId: String,
        arguments: JSONObject,
        attestation: JSONObject?,
    ): PhoneRpcOutcome
}

class AppFunctionsActionProvider : PhoneActionProvider {
    override val providerId: String = "android_appfunctions"

    override fun isAvailable(context: Context): Boolean {
        if (Build.VERSION.SDK_INT < 36) {
            return false
        }
        return runCatching {
            val svc = context.getSystemService("app_function")
            svc != null
        }.getOrDefault(false)
    }

    override fun listActions(
        context: Context,
        allowedPackages: Set<String>,
        filterPackage: String?,
    ): List<PhoneActionDescriptor> {
        if (!isAvailable(context) || allowedPackages.isEmpty()) {
            return emptyList()
        }
        return emptyList()
    }

    override fun executeAction(
        context: Context,
        allowedPackages: Set<String>,
        packageName: String,
        functionId: String,
        arguments: JSONObject,
        attestation: JSONObject?,
    ): PhoneRpcOutcome {
        if (PhonePolicy.isTier4Forbidden(packageName)) {
            return PhoneRpcOutcome.denied("E_TIER4_FORBIDDEN", "package $packageName is forbidden")
        }
        if (!allowedPackages.contains(packageName)) {
            return PhoneRpcOutcome.denied("E_PACKAGE_NOT_ALLOWED", "package $packageName is not allow-listed")
        }
        if (!isAvailable(context)) {
            return PhoneRpcOutcome.unavailable(
                "E_APPFUNCTIONS_UNAVAILABLE",
                "Android AppFunctions execution requires Android 16+ system/assistant capability",
            )
        }
        return PhoneRpcOutcome.unavailable(
            "E_APPFUNCTIONS_PERMISSION",
            "EXECUTE_APP_FUNCTIONS privilege is not granted to non-system pockd app; use draft intents or UI lease",
        )
    }
}

class PhoneActionRegistry(
    private val providers: List<PhoneActionProvider> = listOf(AppFunctionsActionProvider()),
) {
    fun list(context: Context, allowedPackages: Set<String>, filterPackage: String?): JSONObject {
        val safeAllowed = allowedPackages.filterTo(LinkedHashSet()) { !PhonePolicy.isTier4Forbidden(it) }
        val actionsArr = JSONArray()
        val providersArr = JSONArray()
        for (provider in providers) {
            val avail = provider.isAvailable(context)
            providersArr.put(
                JSONObject()
                    .put("id", provider.providerId)
                    .put("available", avail),
            )
            if (avail) {
                for (desc in provider.listActions(context, safeAllowed, filterPackage)) {
                    if (safeAllowed.contains(desc.packageName) &&
                        !PhonePolicy.isTier4Forbidden(desc.packageName) &&
                        (filterPackage.isNullOrEmpty() || desc.packageName == filterPackage)
                    ) {
                        actionsArr.put(desc.toJson())
                    }
                }
            }
        }
        return JSONObject()
            .put("providers", providersArr)
            .put("actions", actionsArr)
            .put("android_sdk", Build.VERSION.SDK_INT)
    }

    fun execute(
        context: Context,
        allowedPackages: Set<String>,
        packageName: String,
        functionId: String,
        arguments: JSONObject,
        attestation: JSONObject?,
    ): PhoneRpcOutcome {
        if (PhonePolicy.isTier4Forbidden(packageName)) {
            return PhoneRpcOutcome.denied("E_TIER4_FORBIDDEN", "package $packageName is forbidden")
        }
        if (!allowedPackages.contains(packageName)) {
            return PhoneRpcOutcome.denied("E_PACKAGE_NOT_ALLOWED", "package $packageName is not allow-listed")
        }
        val first = providers.firstOrNull()
            ?: return PhoneRpcOutcome.unavailable("E_APPFUNCTIONS_UNAVAILABLE", "no action provider registered")
        return first.executeAction(context, allowedPackages, packageName, functionId, arguments, attestation)
    }
}
