// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0
package dev.nonbiri.pockd.service.phone

import android.Manifest
import android.app.PendingIntent
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageManager
import android.hardware.camera2.CameraCharacteristics
import android.hardware.camera2.CameraManager
import android.location.Location
import android.location.LocationManager
import android.media.AudioManager
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.Uri
import android.os.BatteryManager
import android.os.Build
import android.os.PowerManager
import android.os.SystemClock
import android.view.KeyEvent
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import androidx.core.content.ContextCompat
import dev.nonbiri.pockd.R
import dev.nonbiri.pockd.protocol.PhoneRpcRequestEvent
import dev.nonbiri.pockd.protocol.PhoneStageKind
import dev.nonbiri.pockd.protocol.PhoneStageWriteResult
import dev.nonbiri.pockd.service.BrowserLauncher
import dev.nonbiri.pockd.service.LinuxContainerService
import java.security.SecureRandom
import org.json.JSONArray
import org.json.JSONObject

data class PhoneRpcOutcome(
    val status: String,
    val code: String = "",
    val error: String = "",
    val data: JSONObject? = null,
    val attestation: JSONObject? = null,
) {
    companion object {
        fun approved(data: JSONObject = JSONObject(), attestation: JSONObject? = null): PhoneRpcOutcome =
            PhoneRpcOutcome(status = "approved", data = data, attestation = attestation)

        fun denied(code: String, error: String): PhoneRpcOutcome =
            PhoneRpcOutcome(status = "denied", code = code, error = error)

        fun unavailable(code: String, error: String): PhoneRpcOutcome =
            PhoneRpcOutcome(status = "unavailable", code = code, error = error)

        fun error(code: String, error: String): PhoneRpcOutcome =
            PhoneRpcOutcome(status = "error", code = code, error = error)
    }
}

class PhoneControlDispatcher(
    private val context: Context,
    private val stageArtifact: (String, PhoneStageKind, ByteArray) -> Result<PhoneStageWriteResult> = { _, _, _ ->
        Result.failure(IllegalStateException("stage writer unavailable"))
    },
) {
    private val appContext = context.applicationContext
    private val secureRandom = SecureRandom()
    private val actionRegistry = PhoneActionRegistry()

    fun execute(
        event: PhoneRpcRequestEvent,
        isAppForeground: Boolean,
        attestation: JSONObject? = null,
    ): PhoneRpcOutcome {
        val params = runCatching { JSONObject(event.paramsJson) }.getOrElse { JSONObject() }
        return when (event.op) {
            "device.state" -> readDeviceState()
            "device.battery" -> readBattery()
            "device.network" -> readNetwork()
            "device.volume" -> readVolume()
            "notify.rich" -> postRichNotification(params)
            "media.control" -> dispatchMediaControl(params)
            "flashlight.set" -> setFlashlight(params)
            "intent.open" -> openDraftIntent(params)
            "clipboard.read" -> readClipboardForeground(isAppForeground, attestation)
            "notify.list" -> listNotifications(event, params)
            "chat.list" -> listChats(event, params)
            "chat.read" -> readChat(event, params)
            "chat.reply" -> replyChat(event, params, attestation)
            "ui.tree" -> readUiTree(event, params)
            "ui.screenshot" -> captureUiScreenshot(event, params)
            "app.open" -> openAllowedApp(event, params, attestation)
            "ui.tap" -> tapUi(event, params, attestation)
            "ui.swipe" -> swipeUi(event, params, attestation)
            "ui.type" -> typeUi(event, params, attestation)
            "ui.back" -> backUi(event, params)
            "location.get" -> readLocation(event, params)
            "appfunction.list" -> listAppFunctions(event, params)
            "appfunction.execute" -> executeAppFunction(event, params, attestation)
            else -> PhoneRpcOutcome.unavailable("E_UNSUPPORTED", "op ${event.op} is not available on this build")
        }
    }

    private fun readDeviceState(): PhoneRpcOutcome {
        val power = appContext.getSystemService(PowerManager::class.java)
        val battery = readBatteryJson()
        val network = readNetworkJson()
        val data = JSONObject()
            .put("interactive", power?.isInteractive ?: false)
            .put("power_save_mode", power?.isPowerSaveMode ?: false)
            .put("android_sdk", Build.VERSION.SDK_INT)
            .put("battery", battery)
            .put("network", network)
        return PhoneRpcOutcome.approved(data)
    }

    private fun readBattery(): PhoneRpcOutcome = PhoneRpcOutcome.approved(readBatteryJson())

    private fun readBatteryJson(): JSONObject {
        val sticky = runCatching {
            ContextCompat.registerReceiver(
                appContext,
                null,
                IntentFilter(Intent.ACTION_BATTERY_CHANGED),
                ContextCompat.RECEIVER_NOT_EXPORTED,
            )
        }.getOrNull()
        val level = sticky?.getIntExtra(BatteryManager.EXTRA_LEVEL, -1) ?: -1
        val scale = sticky?.getIntExtra(BatteryManager.EXTRA_SCALE, 100)?.coerceAtLeast(1) ?: 100
        val percent = if (level >= 0) (level * 100) / scale else -1
        val status = sticky?.getIntExtra(BatteryManager.EXTRA_STATUS, BatteryManager.BATTERY_STATUS_UNKNOWN)
            ?: BatteryManager.BATTERY_STATUS_UNKNOWN
        val charging = status == BatteryManager.BATTERY_STATUS_CHARGING ||
            status == BatteryManager.BATTERY_STATUS_FULL
        val tempTenths = sticky?.getIntExtra(BatteryManager.EXTRA_TEMPERATURE, Int.MIN_VALUE)
            ?: Int.MIN_VALUE
        val tempC = if (tempTenths != Int.MIN_VALUE) tempTenths / 10.0 else -1.0
        val plugged = sticky?.getIntExtra(BatteryManager.EXTRA_PLUGGED, 0) ?: 0
        val powerSource = when {
            (plugged and BatteryManager.BATTERY_PLUGGED_AC) != 0 -> "ac"
            (plugged and BatteryManager.BATTERY_PLUGGED_USB) != 0 -> "usb"
            (plugged and BatteryManager.BATTERY_PLUGGED_WIRELESS) != 0 -> "wireless"
            else -> "battery"
        }
        return JSONObject()
            .put("percent", percent)
            .put("charging", charging)
            .put("temperature_c", tempC)
            .put("power_source", powerSource)
    }

    private fun readNetwork(): PhoneRpcOutcome = PhoneRpcOutcome.approved(readNetworkJson())

    private fun readNetworkJson(): JSONObject {
        val cm = appContext.getSystemService(ConnectivityManager::class.java)
        val network = cm?.activeNetwork
        val caps = if (network != null) cm.getNetworkCapabilities(network) else null
        val transport = when {
            caps == null -> "none"
            caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> "wifi"
            caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> "cellular"
            caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> "ethernet"
            caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN) -> "vpn"
            else -> "other"
        }
        val validated = caps?.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED) ?: false
        val metered = cm?.isActiveNetworkMetered ?: true
        val vpn = caps?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) ?: false
        val roaming = caps != null && !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_ROAMING)
        return JSONObject()
            .put("connected", caps != null)
            .put("transport", transport)
            .put("validated", validated)
            .put("metered", metered)
            .put("vpn", vpn)
            .put("roaming", roaming)
    }

    private fun readVolume(): PhoneRpcOutcome {
        val audio = appContext.getSystemService(AudioManager::class.java)
            ?: return PhoneRpcOutcome.unavailable("E_UNAVAILABLE", "audio manager unavailable")
        val ringerMode = when (audio.ringerMode) {
            AudioManager.RINGER_MODE_SILENT -> "silent"
            AudioManager.RINGER_MODE_VIBRATE -> "vibrate"
            else -> "normal"
        }
        val data = JSONObject()
            .put("media", audio.getStreamVolume(AudioManager.STREAM_MUSIC))
            .put("media_max", audio.getStreamMaxVolume(AudioManager.STREAM_MUSIC))
            .put("ring", audio.getStreamVolume(AudioManager.STREAM_RING))
            .put("ring_max", audio.getStreamMaxVolume(AudioManager.STREAM_RING))
            .put("alarm", audio.getStreamVolume(AudioManager.STREAM_ALARM))
            .put("alarm_max", audio.getStreamMaxVolume(AudioManager.STREAM_ALARM))
            .put("ringer_mode", ringerMode)
        return PhoneRpcOutcome.approved(data)
    }

    private fun postRichNotification(params: JSONObject): PhoneRpcOutcome {
        val title = PhonePolicy.sanitizeDisplay(params.optString("title", ""), 120, false)
        if (title.isEmpty()) {
            return PhoneRpcOutcome.error("E_INVALID_PARAMS", "title is empty")
        }
        val body = PhonePolicy.sanitizeDisplay(params.optString("body", ""), 500, true)
        val url = params.optString("url", "").takeIf { it.isNotEmpty() }
        val tag = params.optString("tag", "").takeIf { it.isNotEmpty() }
        val priority = when (params.optString("priority", "default")) {
            "low" -> NotificationCompat.PRIORITY_LOW
            "high" -> NotificationCompat.PRIORITY_HIGH
            else -> NotificationCompat.PRIORITY_DEFAULT
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            val granted = ContextCompat.checkSelfPermission(
                appContext,
                Manifest.permission.POST_NOTIFICATIONS,
            ) == PackageManager.PERMISSION_GRANTED
            if (!granted) {
                return PhoneRpcOutcome.unavailable("E_PERMISSION_DENIED", "POST_NOTIFICATIONS not granted")
            }
        }
        val builder = NotificationCompat.Builder(appContext, LinuxContainerService.CHANNEL_ALERTS)
            .setSmallIcon(R.drawable.ic_terminal)
            .setContentTitle(title)
            .setContentText(body.lineSequence().firstOrNull().orEmpty())
            .setStyle(NotificationCompat.BigTextStyle().bigText(body))
            .setPriority(priority)
            .setAutoCancel(true)
        if (url != null) {
            val intent = BrowserLauncher.resolvedIntent(appContext, url)
            if (intent != null) {
                val pending = android.app.PendingIntent.getActivity(
                    appContext,
                    (url.hashCode() and 0xFFFF) + 600000,
                    intent,
                    android.app.PendingIntent.FLAG_IMMUTABLE or android.app.PendingIntent.FLAG_UPDATE_CURRENT,
                )
                builder.setContentIntent(pending)
            }
        }
        val id = tag?.let { 250000 + (it.hashCode() and 0xFFFF) }
            ?: (260000 + ((SystemClock.elapsedRealtime() and 0x7FFF).toInt()))
        runCatching { NotificationManagerCompat.from(appContext).notify(id, builder.build()) }
            .onFailure { err ->
                return PhoneRpcOutcome.error("E_NOTIFY_FAILED", err.message ?: "notification failed")
            }
        return PhoneRpcOutcome.approved(JSONObject().put("notification_id", id))
    }

    private fun dispatchMediaControl(params: JSONObject): PhoneRpcOutcome {
        val action = params.optString("action", "")
        val keyCode = when (action) {
            "play" -> KeyEvent.KEYCODE_MEDIA_PLAY
            "pause" -> KeyEvent.KEYCODE_MEDIA_PAUSE
            "toggle" -> KeyEvent.KEYCODE_MEDIA_PLAY_PAUSE
            "next" -> KeyEvent.KEYCODE_MEDIA_NEXT
            "previous" -> KeyEvent.KEYCODE_MEDIA_PREVIOUS
            "stop" -> KeyEvent.KEYCODE_MEDIA_STOP
            else -> return PhoneRpcOutcome.error("E_INVALID_PARAMS", "unknown media action")
        }
        val audio = appContext.getSystemService(AudioManager::class.java)
            ?: return PhoneRpcOutcome.unavailable("E_UNAVAILABLE", "audio manager unavailable")
        val now = SystemClock.uptimeMillis()
        audio.dispatchMediaKeyEvent(KeyEvent(now, now, KeyEvent.ACTION_DOWN, keyCode, 0))
        audio.dispatchMediaKeyEvent(KeyEvent(now, now, KeyEvent.ACTION_UP, keyCode, 0))
        return PhoneRpcOutcome.approved(JSONObject().put("action", action))
    }

    private fun setFlashlight(params: JSONObject): PhoneRpcOutcome {
        val enabled = params.optBoolean("enabled", false)
        val cameraManager = appContext.getSystemService(CameraManager::class.java)
            ?: return PhoneRpcOutcome.unavailable("E_UNAVAILABLE", "camera manager unavailable")
        return runCatching {
            val cameraId = cameraManager.cameraIdList.firstOrNull { id ->
                val chars = cameraManager.getCameraCharacteristics(id)
                chars.get(CameraCharacteristics.FLASH_INFO_AVAILABLE) == true
            } ?: return PhoneRpcOutcome.unavailable("E_UNAVAILABLE", "no flashlight available")
            cameraManager.setTorchMode(cameraId, enabled)
            PhoneRpcOutcome.approved(JSONObject().put("enabled", enabled).put("camera_id", cameraId))
        }.getOrElse { err ->
            PhoneRpcOutcome.error("E_TORCH_FAILED", err.message ?: "torch toggle failed")
        }
    }

    private fun openDraftIntent(params: JSONObject): PhoneRpcOutcome {
        val action = params.optString("action", "view")
        val uri = params.optString("uri", "")
        val subject = params.optString("subject", "")
        val body = params.optString("body", "")
        val pkg = params.optString("package", "")
        val intentResult = PhonePolicy.buildSafeDraftIntent(action, uri, subject, body, pkg)
        val intent = intentResult.getOrElse { err ->
            return PhoneRpcOutcome.denied("E_INTENT_REJECTED", err.message ?: "intent rejected")
        }
        val lowerUri = uri.trim().lowercase()
        if (action == "view" && (lowerUri.startsWith("http://") || lowerUri.startsWith("https://"))) {
            val probe = Intent(Intent.ACTION_VIEW, Uri.parse("https://example.invalid"))
                .addCategory(Intent.CATEGORY_BROWSABLE)
            val pm = appContext.packageManager
            val installedBrowsers = pm.queryIntentActivities(probe, PackageManager.MATCH_ALL)
                .mapNotNull { it.activityInfo?.packageName }
            val defaultBrowser = pm.resolveActivity(probe, PackageManager.MATCH_DEFAULT_ONLY)
                ?.activityInfo?.packageName
            val browserPkg = PhonePolicy.selectBrowserPackage(installedBrowsers, defaultBrowser, pkg)
                .getOrElse { err ->
                    return PhoneRpcOutcome.denied("E_INTENT_REJECTED", err.message ?: "no allowed browser")
                }
            intent.setPackage(browserPkg)
        }
        return runCatching {
            val launchCtx: Context = PockdAccessibilityService.activeInstance() ?: appContext
            launchCtx.startActivity(intent)
            PhoneRpcOutcome.approved(
                JSONObject()
                    .put("action", action)
                    .put("uri", uri)
                    .put("draft_only", true),
            )
        }.getOrElse { err ->
            PhoneRpcOutcome.error("E_INTENT_FAILED", err.message ?: "cannot launch intent")
        }
    }

    private fun readClipboardForeground(
        isAppForeground: Boolean,
        attestation: JSONObject?,
    ): PhoneRpcOutcome {
        if (!isAppForeground) {
            return PhoneRpcOutcome.unavailable(
                "E_FOREGROUND_REQUIRED",
                "clipboard read requires pockd approval window in focus",
            )
        }
        val clipboard = appContext.getSystemService(ClipboardManager::class.java)
            ?: return PhoneRpcOutcome.unavailable("E_UNAVAILABLE", "clipboard unavailable")
        val text = runCatching {
            clipboard.primaryClip?.takeIf { it.itemCount > 0 }?.getItemAt(0)
                ?.coerceToText(appContext)?.toString().orEmpty()
        }.getOrDefault("")
        val sanitized = PhonePolicy.sanitizeDisplay(text, 4096, true)
        return PhoneRpcOutcome.approved(
            JSONObject()
                .put("text", sanitized)
                .put("untrusted_source", true)
                .put("package", "android.clipboard"),
            attestation = attestation,
        )
    }

    private fun listNotifications(
        event: PhoneRpcRequestEvent,
        params: JSONObject,
    ): PhoneRpcOutcome {
        if (!PockdNotificationListener.isConnected()) {
            return PhoneRpcOutcome.unavailable(
                "E_LISTENER_DISABLED",
                "notification access is not enabled for pockd",
            )
        }
        val allowed = event.allowedPackages.toSet()
        val filterPkg = params.optString("package", "").takeIf { it.isNotEmpty() }
        val limit = params.optInt("limit", 20).coerceIn(1, 50)
        val records = PockdNotificationListener.store.listNotifications(allowed, filterPkg, limit)
        val arr = JSONArray()
        for (rec in records) {
            arr.put(
                JSONObject()
                    .put("package", rec.packageName)
                    .put("conversation_id", rec.conversationId)
                    .put("title", rec.title)
                    .put("text", rec.text)
                    .put("timestamp_ms", rec.timestampMs)
                    .put("is_messaging", rec.isMessaging)
                    .put("has_remote_input", rec.hasRemoteInput),
            )
        }
        return PhoneRpcOutcome.approved(
            JSONObject()
                .put("notifications", arr)
                .put("count", records.size)
                .put("untrusted_source", true),
        )
    }

    private fun listChats(
        event: PhoneRpcRequestEvent,
        params: JSONObject,
    ): PhoneRpcOutcome {
        if (!PockdNotificationListener.isConnected()) {
            return PhoneRpcOutcome.unavailable(
                "E_LISTENER_DISABLED",
                "notification access is not enabled for pockd",
            )
        }
        val allowed = event.allowedPackages.toSet()
        val filterPkg = params.optString("package", "").takeIf { it.isNotEmpty() }
        val limit = params.optInt("limit", 20).coerceIn(1, 50)
        val threads = PockdNotificationListener.store.listChatThreads(allowed, filterPkg, limit)
        val arr = JSONArray()
        for (rec in threads) {
            val latest = rec.messages.lastOrNull()
            arr.put(
                JSONObject()
                    .put("package", rec.packageName)
                    .put("conversation_id", rec.conversationId)
                    .put("title", rec.title)
                    .put("preview", latest?.text ?: rec.text)
                    .put("last_sender", latest?.sender ?: rec.title)
                    .put("timestamp_ms", latest?.timestampMs ?: rec.timestampMs)
                    .put("message_count", rec.messages.size.coerceAtLeast(if (rec.text.isNotEmpty()) 1 else 0))
                    .put("has_remote_input", rec.hasRemoteInput),
            )
        }
        return PhoneRpcOutcome.approved(
            JSONObject()
                .put("threads", arr)
                .put("count", threads.size)
                .put("untrusted_source", true),
        )
    }

    private fun readChat(
        event: PhoneRpcRequestEvent,
        params: JSONObject,
    ): PhoneRpcOutcome {
        if (!PockdNotificationListener.isConnected()) {
            return PhoneRpcOutcome.unavailable(
                "E_LISTENER_DISABLED",
                "notification access is not enabled for pockd",
            )
        }
        val pkg = params.optString("package", "")
        val convId = params.optString("conversation_id", "")
        val limit = params.optInt("limit", 20).coerceIn(1, 50)
        val allowed = event.allowedPackages.toSet()
        val thread = PockdNotificationListener.store.readChatThread(allowed, pkg, convId, limit)
            ?: return PhoneRpcOutcome.unavailable(
                "E_THREAD_NOT_FOUND",
                "no active notification thread for $pkg:$convId",
            )
        val msgs = JSONArray()
        for (m in thread.messages) {
            msgs.put(
                JSONObject()
                    .put("sender", m.sender)
                    .put("text", m.text)
                    .put("timestamp_ms", m.timestampMs),
            )
        }
        return PhoneRpcOutcome.approved(
            JSONObject()
                .put("package", thread.packageName)
                .put("conversation_id", thread.conversationId)
                .put("title", thread.title)
                .put("has_remote_input", thread.hasRemoteInput)
                .put("messages", msgs)
                .put("untrusted_source", true),
        )
    }

    private fun replyChat(
        event: PhoneRpcRequestEvent,
        params: JSONObject,
        attestation: JSONObject?,
    ): PhoneRpcOutcome {
        if (!PockdNotificationListener.isConnected()) {
            return PhoneRpcOutcome.unavailable(
                "E_LISTENER_DISABLED",
                "notification access is not enabled for pockd",
            )
        }
        val pkg = params.optString("package", "")
        val convId = params.optString("conversation_id", "")
        val text = PhonePolicy.sanitizeDisplay(params.optString("text", ""), 1000, true)
        if (pkg.isEmpty() || convId.isEmpty() || text.isEmpty()) {
            return PhoneRpcOutcome.error("E_INVALID_PARAMS", "missing package, conversation_id, or text")
        }
        if (PhonePolicy.isTier4Forbidden(pkg)) {
            return PhoneRpcOutcome.denied("E_TIER4_FORBIDDEN", "package $pkg is forbidden")
        }
        if (event.allowedPackages.isNotEmpty() && !event.allowedPackages.contains(pkg)) {
            return PhoneRpcOutcome.denied("E_NO_LEASE", "package $pkg is not allow-listed")
        }
        val sendRes = PockdNotificationListener.sendRemoteInputReply(
            context = appContext,
            packageName = pkg,
            conversationId = convId,
            text = text,
            requireImmutableShortcut = event.autoReply,
        )
        return sendRes.fold(
            onSuccess = {
                if (event.autoReply) {
                    postAutoReplyNotice(pkg, convId, text)
                }
                PhoneRpcOutcome.approved(
                    JSONObject()
                        .put("sent", true)
                        .put("package", pkg)
                        .put("conversation_id", convId)
                        .put("auto_reply", event.autoReply),
                    attestation = attestation,
                )
            },
            onFailure = { err ->
                if (err.message == "E_IMMUTABLE_THREAD_REQUIRED") {
                    PhoneRpcOutcome.denied(
                        "E_IMMUTABLE_THREAD_REQUIRED",
                        "auto-reply requires an immutable conversation shortcut id",
                    )
                } else {
                    val code = when (err.message) {
                        "E_LISTENER_DISABLED" -> "E_LISTENER_DISABLED"
                        "E_TIER4_FORBIDDEN" -> "E_TIER4_FORBIDDEN"
                        "E_NO_REPLY_TARGET" -> "E_NO_REPLY_TARGET"
                        else -> "E_REPLY_FAILED"
                    }
                    PhoneRpcOutcome.unavailable(code, err.message ?: "failed to send remote input reply")
                }
            },
        )
    }

    private fun postAutoReplyNotice(pkg: String, convId: String, text: String) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            val granted = ContextCompat.checkSelfPermission(
                appContext,
                Manifest.permission.POST_NOTIFICATIONS,
            ) == PackageManager.PERMISSION_GRANTED
            if (!granted) {
                return
            }
        }
        val killIntent = Intent(appContext, LinuxContainerService::class.java).setAction(
            LinuxContainerService.ACTION_PHONE_KILL,
        )
        val killPending = PendingIntent.getService(
            appContext,
            702001,
            killIntent,
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
        val preview = PhonePolicy.sanitizeDisplay(text, 120, false)
        val title = appContext.getString(R.string.notification_phone_auto_reply_title, pkg)
        val body = appContext.getString(R.string.notification_phone_auto_reply_body, convId, preview)
        val notif = NotificationCompat.Builder(appContext, LinuxContainerService.CHANNEL_ALERTS)
            .setSmallIcon(R.drawable.ic_terminal)
            .setContentTitle(title)
            .setContentText(body)
            .setStyle(NotificationCompat.BigTextStyle().bigText(body))
            .setPriority(NotificationCompat.PRIORITY_DEFAULT)
            .setAutoCancel(true)
            .addAction(R.drawable.ic_stop, appContext.getString(R.string.phone_action_kill_short), killPending)
            .build()
        val id = 270000 + ((pkg.hashCode() xor convId.hashCode()) and 0x7FFF)
        runCatching { NotificationManagerCompat.from(appContext).notify(id, notif) }
    }

    private fun readUiTree(event: PhoneRpcRequestEvent, params: JSONObject): PhoneRpcOutcome {
        val svc = PockdAccessibilityService.activeInstance()
            ?: return PhoneRpcOutcome.unavailable(
                "E_ACCESSIBILITY_DISABLED",
                "accessibility service is not enabled for pockd",
            )
        val maxNodes = params.optInt("max_nodes", 120).coerceIn(1, 250)
        return svc.captureTree(event.allowedPackages.toSet(), maxNodes)
    }

    private fun captureUiScreenshot(event: PhoneRpcRequestEvent, params: JSONObject): PhoneRpcOutcome {
        val svc = PockdAccessibilityService.activeInstance()
            ?: return PhoneRpcOutcome.unavailable(
                "E_ACCESSIBILITY_DISABLED",
                "accessibility service is not enabled for pockd",
            )
        val format = params.optString("format", "png")
        val kind = when (format) {
            "jpg" -> PhoneStageKind.JPG
            "webp" -> PhoneStageKind.WEBP
            else -> PhoneStageKind.PNG
        }
        val maxWidth = params.optInt("max_width", 720).coerceIn(240, 1440)
        val captured = svc.captureScreenshotBytes(event.allowedPackages.toSet(), format, maxWidth)
            .getOrElse { err ->
                val raw = err.message.orEmpty()
                val code = raw.substringBefore(':', "E_SCREENSHOT_FAILED")
                val msg = raw.substringAfter(':', raw.ifEmpty { "screenshot failed" })
                return if (code == "E_PROTECTED_WINDOW" || code == "E_TIER4_FORBIDDEN" ||
                    code == "E_PACKAGE_NOT_ALLOWED" || code == "E_DEVICE_LOCKED" ||
                    code == "E_APPROVAL_ACTIVE"
                ) {
                    PhoneRpcOutcome.denied(code, msg)
                } else {
                    PhoneRpcOutcome.unavailable(code, msg)
                }
            }
        val stageId = randomStageHexId()
        val staged = stageArtifact(stageId, kind, captured.bytes).getOrElse { err ->
            return PhoneRpcOutcome.error("E_STAGE_FAILED", err.message ?: "failed to stage screenshot")
        }
        return PhoneRpcOutcome.approved(
            JSONObject()
                .put("path", staged.path)
                .put("bytes", staged.bytes)
                .put("format", kind.wire)
                .put("width", captured.width)
                .put("height", captured.height)
                .put("package", captured.activePackage)
                .put("window_generation", captured.windowGeneration)
                .put("secure", JSONObject.NULL)
                .put("untrusted_source", true),
        )
    }

    private fun openAllowedApp(
        event: PhoneRpcRequestEvent,
        params: JSONObject,
        attestation: JSONObject?,
    ): PhoneRpcOutcome {
        val pkg = params.optString("package", "")
        if (pkg.isEmpty() || !PhonePolicy.isValidPackageName(pkg)) {
            return PhoneRpcOutcome.error("E_INVALID_PARAMS", "invalid package name")
        }
        if (PhonePolicy.isTier4Forbidden(pkg)) {
            return PhoneRpcOutcome.denied("E_TIER4_FORBIDDEN", "package $pkg is forbidden")
        }
        if (!event.allowedPackages.contains(pkg)) {
            return PhoneRpcOutcome.denied("E_PACKAGE_NOT_ALLOWED", "package $pkg is not allow-listed")
        }
        val launch = appContext.packageManager.getLaunchIntentForPackage(pkg)
            ?: return PhoneRpcOutcome.unavailable("E_APP_NOT_INSTALLED", "app $pkg has no launch activity")
        launch.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        return runCatching {
            val launchCtx: Context = PockdAccessibilityService.activeInstance() ?: appContext
            launchCtx.startActivity(launch)
            PhoneRpcOutcome.approved(
                JSONObject()
                    .put("opened", true)
                    .put("package", pkg),
                attestation = attestation,
            )
        }.getOrElse { err ->
            PhoneRpcOutcome.error("E_APP_OPEN_FAILED", err.message ?: "cannot launch $pkg")
        }
    }

    private fun tapUi(
        event: PhoneRpcRequestEvent,
        params: JSONObject,
        attestation: JSONObject?,
    ): PhoneRpcOutcome {
        val svc = PockdAccessibilityService.activeInstance()
            ?: return PhoneRpcOutcome.unavailable(
                "E_ACCESSIBILITY_DISABLED",
                "accessibility service is not enabled for pockd",
            )
        val expectedPkg = params.optString("expected_package", "")
        val expectedGen = params.optLong("window_generation", 0L)
        val x = if (params.has("x") && !params.isNull("x")) params.optInt("x", -1) else null
        val y = if (params.has("y") && !params.isNull("y")) params.optInt("y", -1) else null
        val nodeId = params.optString("node_id", "").takeIf { it.isNotEmpty() }
        val text = params.optString("text", "").takeIf { it.isNotEmpty() }
        val confirmSensitive = params.optBoolean("confirm_sensitive", false)
        return svc.performTap(
            allowedPackages = event.allowedPackages.toSet(),
            expectedPkg = expectedPkg,
            expectedGen = expectedGen,
            x = x,
            y = y,
            nodeId = nodeId,
            textQuery = text,
            confirmSensitive = confirmSensitive,
            attestation = attestation,
        )
    }

    private fun swipeUi(
        event: PhoneRpcRequestEvent,
        params: JSONObject,
        attestation: JSONObject?,
    ): PhoneRpcOutcome {
        val svc = PockdAccessibilityService.activeInstance()
            ?: return PhoneRpcOutcome.unavailable(
                "E_ACCESSIBILITY_DISABLED",
                "accessibility service is not enabled for pockd",
            )
        return svc.performSwipe(
            allowedPackages = event.allowedPackages.toSet(),
            expectedPkg = params.optString("expected_package", ""),
            expectedGen = params.optLong("window_generation", 0L),
            x1 = params.optInt("x1", 0),
            y1 = params.optInt("y1", 0),
            x2 = params.optInt("x2", 0),
            y2 = params.optInt("y2", 0),
            durationMs = params.optLong("duration_ms", 300L),
            confirmSensitive = params.optBoolean("confirm_sensitive", false),
            attestation = attestation,
        )
    }

    private fun typeUi(
        event: PhoneRpcRequestEvent,
        params: JSONObject,
        attestation: JSONObject?,
    ): PhoneRpcOutcome {
        val svc = PockdAccessibilityService.activeInstance()
            ?: return PhoneRpcOutcome.unavailable(
                "E_ACCESSIBILITY_DISABLED",
                "accessibility service is not enabled for pockd",
            )
        val text = PhonePolicy.sanitizeDisplay(params.optString("text", ""), 1000, true)
        return svc.performType(
            allowedPackages = event.allowedPackages.toSet(),
            expectedPkg = params.optString("expected_package", ""),
            expectedGen = params.optLong("window_generation", 0L),
            nodeId = params.optString("node_id", "").takeIf { it.isNotEmpty() },
            text = text,
            clear = params.optBoolean("clear", false),
            attestation = attestation,
        )
    }

    private fun backUi(event: PhoneRpcRequestEvent, params: JSONObject): PhoneRpcOutcome {
        val svc = PockdAccessibilityService.activeInstance()
            ?: return PhoneRpcOutcome.unavailable(
                "E_ACCESSIBILITY_DISABLED",
                "accessibility service is not enabled for pockd",
            )
        val expectedPkg = params.optString("expected_package", "").takeIf { it.isNotEmpty() }
        val expectedGen = if (params.has("window_generation") && !params.isNull("window_generation")) {
            params.optLong("window_generation", 0L)
        } else {
            null
        }
        return svc.performBack(event.allowedPackages.toSet(), expectedPkg, expectedGen)
    }

    @android.annotation.SuppressLint("MissingPermission")
    private fun readLocation(event: PhoneRpcRequestEvent, params: JSONObject): PhoneRpcOutcome {
        val requested = params.optString("precision", "coarse")
        val leasePrec = event.locationPrecision.ifEmpty { "coarse" }
        val effective = LocationPrecisionGuard.effectivePrecision(requested, leasePrec)
            ?: return PhoneRpcOutcome.denied(
                "E_LOCATION_PRECISION_DENIED",
                "active location lease does not permit fine precision",
            )
        val hasCoarse = ContextCompat.checkSelfPermission(
            appContext,
            Manifest.permission.ACCESS_COARSE_LOCATION,
        ) == PackageManager.PERMISSION_GRANTED
        val hasFine = ContextCompat.checkSelfPermission(
            appContext,
            Manifest.permission.ACCESS_FINE_LOCATION,
        ) == PackageManager.PERMISSION_GRANTED
        if (effective == "fine" && !hasFine) {
            return PhoneRpcOutcome.unavailable(
                "E_PERMISSION_DENIED",
                "ACCESS_FINE_LOCATION permission is not granted to pockd",
            )
        }
        if (!hasCoarse && !hasFine) {
            return PhoneRpcOutcome.unavailable(
                "E_PERMISSION_DENIED",
                "location permission is not granted to pockd",
            )
        }
        val lm = appContext.getSystemService(LocationManager::class.java)
            ?: return PhoneRpcOutcome.unavailable("E_UNAVAILABLE", "location manager unavailable")
        val providers = if (effective == "fine") {
            listOf(LocationManager.FUSED_PROVIDER, LocationManager.GPS_PROVIDER, LocationManager.NETWORK_PROVIDER)
        } else {
            listOf(LocationManager.NETWORK_PROVIDER, LocationManager.FUSED_PROVIDER, LocationManager.PASSIVE_PROVIDER)
        }
        var best: Location? = null
        for (provider in providers) {
            val loc = runCatching { lm.getLastKnownLocation(provider) }.getOrNull() ?: continue
            if (best == null || loc.time > best.time) {
                best = loc
            }
        }
        val fix = best ?: return PhoneRpcOutcome.unavailable(
            "E_LOCATION_UNAVAILABLE",
            "no recent location fix available on device",
        )
        val lat = LocationPrecisionGuard.sanitizeCoordinate(fix.latitude, effective)
        val lon = LocationPrecisionGuard.sanitizeCoordinate(fix.longitude, effective)
        val accuracyM = if (effective == "fine") fix.accuracy.toDouble() else maxOf(fix.accuracy.toDouble(), 1100.0)
        return PhoneRpcOutcome.approved(
            JSONObject()
                .put("latitude", lat)
                .put("longitude", lon)
                .put("accuracy_m", accuracyM)
                .put("precision", effective)
                .put("timestamp_ms", fix.time),
        )
    }

    private fun listAppFunctions(event: PhoneRpcRequestEvent, params: JSONObject): PhoneRpcOutcome {
        val filterPkg = params.optString("package", "").takeIf { it.isNotEmpty() }
        val payload = actionRegistry.list(appContext, event.allowedPackages.toSet(), filterPkg)
        return PhoneRpcOutcome.approved(payload)
    }

    private fun executeAppFunction(
        event: PhoneRpcRequestEvent,
        params: JSONObject,
        attestation: JSONObject?,
    ): PhoneRpcOutcome {
        val pkg = params.optString("package", "")
        val fid = params.optString("function_id", "")
        val args = params.optJSONObject("arguments") ?: JSONObject()
        return actionRegistry.execute(
            context = appContext,
            allowedPackages = event.allowedPackages.toSet(),
            packageName = pkg,
            functionId = fid,
            arguments = args,
            attestation = attestation,
        )
    }

    private fun randomStageHexId(): String {
        val bytes = ByteArray(8)
        secureRandom.nextBytes(bytes)
        val hex = CharArray(16)
        val alphabet = "0123456789abcdef"
        for (i in bytes.indices) {
            val v = bytes[i].toInt() and 0xFF
            hex[i * 2] = alphabet[v ushr 4]
            hex[i * 2 + 1] = alphabet[v and 0x0F]
        }
        return String(hex)
    }
}
