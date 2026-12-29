// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0
package dev.nonbiri.pockd.service.phone

import android.accessibilityservice.AccessibilityService
import android.accessibilityservice.GestureDescription
import android.app.KeyguardManager
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.graphics.Bitmap
import android.graphics.Color
import android.graphics.Path
import android.graphics.PixelFormat
import android.graphics.Rect
import android.graphics.drawable.GradientDrawable
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.provider.Settings
import android.view.Display
import android.view.KeyEvent
import android.view.View
import android.view.WindowManager
import android.view.accessibility.AccessibilityEvent
import android.view.accessibility.AccessibilityNodeInfo
import android.view.accessibility.AccessibilityWindowInfo
import dev.nonbiri.pockd.service.LinuxContainerService
import java.io.ByteArrayOutputStream
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference
import org.json.JSONArray
import org.json.JSONObject

data class WindowInspection(
    val packageName: String,
    val isSecure: Boolean,
    val isFocused: Boolean,
    val isActive: Boolean,
    val isApplication: Boolean,
    val hasRoot: Boolean,
    val isSystemOrOverlay: Boolean = false,
)

sealed interface ForegroundVerdict {
    data class Allowed(val activePackage: String) : ForegroundVerdict
    data class Blocked(val code: String, val reason: String) : ForegroundVerdict
}

object AccessibilityGuard {
    const val MIN_SWIPE_DISTANCE_PX: Int = 24
    private const val SELF_PACKAGE = "dev.nonbiri.pockd"
    private val ALWAYS_BLOCKED_SYSTEM_DIALOGS = setOf(
        "com.android.permissioncontroller",
        "com.google.android.permissioncontroller",
        "com.android.packageinstaller",
        "com.google.android.packageinstaller",
        "com.android.vpndialogs",
        "com.android.keychain",
        "com.android.certinstaller",
    )

    fun evaluateForeground(
        deviceLocked: Boolean,
        approvalUiActive: Boolean,
        windows: List<WindowInspection>,
        allowedPackages: Set<String>,
    ): ForegroundVerdict {
        if (deviceLocked) {
            return ForegroundVerdict.Blocked("E_DEVICE_LOCKED", "device screen is locked")
        }
        if (approvalUiActive) {
            return ForegroundVerdict.Blocked("E_APPROVAL_ACTIVE", "approval prompt is active")
        }
        if (allowedPackages.isEmpty()) {
            return ForegroundVerdict.Blocked("E_NO_LEASE", "no packages allow-listed by active UI lease")
        }
        for (win in windows) {
            if (win.packageName == SELF_PACKAGE && (win.isFocused || win.isActive || win.isApplication)) {
                return ForegroundVerdict.Blocked(
                    "E_APPROVAL_ACTIVE",
                    "pockd itself is in the foreground",
                )
            }
            if (win.isSecure) {
                return ForegroundVerdict.Blocked(
                    "E_PROTECTED_WINDOW",
                    "a FLAG_SECURE window is currently visible",
                )
            }
            if (win.isSystemOrOverlay && (win.isFocused || win.isActive) && !win.hasRoot) {
                return ForegroundVerdict.Blocked(
                    "E_PROTECTED_WINDOW",
                    "protected or unreadable system/overlay window is active",
                )
            }
            if (ALWAYS_BLOCKED_SYSTEM_DIALOGS.contains(win.packageName.lowercase())) {
                return ForegroundVerdict.Blocked(
                    "E_TIER4_FORBIDDEN",
                    "system security dialog ${win.packageName} is visible",
                )
            }
            if ((win.isApplication || win.isFocused || win.isActive) &&
                win.packageName.isNotEmpty() &&
                PhonePolicy.isTier4Forbidden(win.packageName)
            ) {
                return ForegroundVerdict.Blocked(
                    "E_TIER4_FORBIDDEN",
                    "tier-4 protected app ${win.packageName} is visible",
                )
            }
        }
        val activeApp = windows.firstOrNull { it.isApplication && (it.isActive || it.isFocused) }
            ?: windows.firstOrNull { it.isApplication }
            ?: return ForegroundVerdict.Blocked("E_NO_ACTIVE_WINDOW", "no active application window")
        if (!activeApp.hasRoot) {
            return ForegroundVerdict.Blocked(
                "E_PROTECTED_WINDOW",
                "active window content is unavailable or protected",
            )
        }
        val pkg = activeApp.packageName
        if (pkg.isEmpty() || PhonePolicy.isTier4Forbidden(pkg)) {
            return ForegroundVerdict.Blocked("E_TIER4_FORBIDDEN", "active app $pkg is forbidden")
        }
        if (!allowedPackages.contains(pkg)) {
            return ForegroundVerdict.Blocked(
                "E_PACKAGE_NOT_ALLOWED",
                "active app $pkg is not in the active UI lease allow-list",
            )
        }
        return ForegroundVerdict.Allowed(pkg)
    }

    fun checkToctou(
        expectedPackage: String,
        expectedGeneration: Long,
        actualPackage: String,
        actualGeneration: Long,
    ): String? {
        if (expectedPackage != actualPackage || expectedGeneration != actualGeneration) {
            return "E_TOCTOU_WINDOW_CHANGED"
        }
        return null
    }

    fun sanitizeNodeText(text: String, isPassword: Boolean, isSensitive: Boolean): String {
        if (isPassword || isSensitive) {
            return "[MASKED]"
        }
        return PhonePolicy.sanitizeDisplay(text, 240, false)
    }

    fun checkNodeInteraction(
        label: String,
        isPassword: Boolean,
        isSensitive: Boolean,
        confirmSensitive: Boolean,
    ): String? {
        if (isPassword || isSensitive) {
            return "E_SENSITIVE_FIELD"
        }
        if (!confirmSensitive && PhonePolicy.matchesPaymentOrIrreversibleGuard(label)) {
            return "E_PAYMENT_GUARD"
        }
        return null
    }

    fun checkPointInteraction(
        x: Int,
        y: Int,
        nodes: Collection<UiHitTarget>,
        confirmSensitive: Boolean,
    ): String? {
        var paymentHit = false
        for (node in nodes) {
            if (x in node.left..node.right && y in node.top..node.bottom) {
                when (
                    checkNodeInteraction(
                        label = node.label,
                        isPassword = node.isPassword,
                        isSensitive = node.isSensitive,
                        confirmSensitive = confirmSensitive,
                    )
                ) {
                    "E_SENSITIVE_FIELD" -> return "E_SENSITIVE_FIELD"
                    "E_PAYMENT_GUARD" -> paymentHit = true
                }
            }
        }
        return if (paymentHit) "E_PAYMENT_GUARD" else null
    }

    fun checkSwipeDistance(x1: Int, y1: Int, x2: Int, y2: Int): String? {
        val dx = (x2 - x1).toLong()
        val dy = (y2 - y1).toLong()
        val minSq = MIN_SWIPE_DISTANCE_PX.toLong() * MIN_SWIPE_DISTANCE_PX.toLong()
        if (dx * dx + dy * dy < minSq) {
            return "E_INVALID_PARAMS"
        }
        return null
    }

    fun segmentIntersectsRect(
        x1: Int,
        y1: Int,
        x2: Int,
        y2: Int,
        left: Int,
        top: Int,
        right: Int,
        bottom: Int,
    ): Boolean {
        if (left > right || top > bottom) {
            return false
        }
        val dx = (x2 - x1).toDouble()
        val dy = (y2 - y1).toDouble()
        var t0 = 0.0
        var t1 = 1.0
        val p = doubleArrayOf(-dx, dx, -dy, dy)
        val q = doubleArrayOf(
            (x1 - left).toDouble(),
            (right - x1).toDouble(),
            (y1 - top).toDouble(),
            (bottom - y1).toDouble(),
        )
        for (i in 0 until 4) {
            val pi = p[i]
            val qi = q[i]
            if (pi == 0.0) {
                if (qi < 0.0) {
                    return false
                }
            } else {
                val r = qi / pi
                if (pi < 0.0) {
                    if (r > t1) return false
                    if (r > t0) t0 = r
                } else {
                    if (r < t0) return false
                    if (r < t1) t1 = r
                }
            }
        }
        return t0 <= t1
    }

    fun checkSwipeInteraction(
        x1: Int,
        y1: Int,
        x2: Int,
        y2: Int,
        nodes: Collection<UiHitTarget>,
        confirmSensitive: Boolean,
    ): String? {
        checkSwipeDistance(x1, y1, x2, y2)?.let { return it }
        var paymentHit = false
        for (node in nodes) {
            if (segmentIntersectsRect(x1, y1, x2, y2, node.left, node.top, node.right, node.bottom)) {
                when (
                    checkNodeInteraction(
                        label = node.label,
                        isPassword = node.isPassword,
                        isSensitive = node.isSensitive,
                        confirmSensitive = confirmSensitive,
                    )
                ) {
                    "E_SENSITIVE_FIELD" -> return "E_SENSITIVE_FIELD"
                    "E_PAYMENT_GUARD" -> paymentHit = true
                }
            }
        }
        return if (paymentHit) "E_PAYMENT_GUARD" else null
    }
}

data class UiHitTarget(
    val label: String,
    val left: Int,
    val top: Int,
    val right: Int,
    val bottom: Int,
    val isPassword: Boolean,
    val isSensitive: Boolean,
)

private data class CachedUiNode(
    val id: String,
    val label: String,
    val bounds: Rect,
    val isPassword: Boolean,
    val isSensitive: Boolean,
    val editable: Boolean,
)

data class CapturedScreenshot(
    val bytes: ByteArray,
    val width: Int,
    val height: Int,
    val activePackage: String,
    val windowGeneration: Long,
)

class PockdAccessibilityService : AccessibilityService() {
    private val mainHandler = Handler(Looper.getMainLooper())
    private var borderOverlayView: View? = null

    override fun onServiceConnected() {
        super.onServiceConnected()
        instanceRef.set(this)
        windowGeneration.incrementAndGet()
        if (leaseOverlayRequested.get()) {
            showPerimeterOverlay()
        }
    }

    override fun onAccessibilityEvent(event: AccessibilityEvent?) {
        val type = event?.eventType ?: return
        if (type == AccessibilityEvent.TYPE_WINDOW_STATE_CHANGED ||
            type == AccessibilityEvent.TYPE_WINDOWS_CHANGED
        ) {
            windowGeneration.incrementAndGet()
            cachedNodes.clear()
        }
    }

    override fun onInterrupt() {
        cachedNodes.clear()
    }

    override fun onKeyEvent(event: KeyEvent?): Boolean {
        if (event != null &&
            event.action == KeyEvent.ACTION_DOWN &&
            leaseOverlayRequested.get() &&
            (event.keyCode == KeyEvent.KEYCODE_VOLUME_UP ||
                event.keyCode == KeyEvent.KEYCODE_VOLUME_DOWN ||
                event.keyCode == KeyEvent.KEYCODE_POWER)
        ) {
            setLeaseOverlayVisible(false)
            runCatching {
                startService(
                    Intent(applicationContext, LinuxContainerService::class.java)
                        .setAction(LinuxContainerService.ACTION_PHONE_KILL),
                )
            }
        }
        return super.onKeyEvent(event)
    }

    override fun onDestroy() {
        hidePerimeterOverlay()
        cachedNodes.clear()
        instanceRef.compareAndSet(this, null)
        super.onDestroy()
    }

    private fun showPerimeterOverlay() {
        mainHandler.post {
            if (borderOverlayView != null) {
                return@post
            }
            val wm = getSystemService(WindowManager::class.java) ?: return@post
            val density = resources.displayMetrics.density
            val strokePx = (3f * density).toInt().coerceAtLeast(4)
            val drawable = GradientDrawable().apply {
                setColor(Color.TRANSPARENT)
                setStroke(strokePx, Color.argb(220, 239, 68, 68))
            }
            val view = View(this).apply {
                background = drawable
                isClickable = false
                isFocusable = false
            }
            val params = WindowManager.LayoutParams(
                WindowManager.LayoutParams.MATCH_PARENT,
                WindowManager.LayoutParams.MATCH_PARENT,
                WindowManager.LayoutParams.TYPE_ACCESSIBILITY_OVERLAY,
                WindowManager.LayoutParams.FLAG_NOT_FOCUSABLE or
                    WindowManager.LayoutParams.FLAG_NOT_TOUCHABLE or
                    WindowManager.LayoutParams.FLAG_LAYOUT_IN_SCREEN,
                PixelFormat.TRANSLUCENT,
            )
            runCatching {
                wm.addView(view, params)
                borderOverlayView = view
            }
        }
    }

    private fun hidePerimeterOverlay() {
        mainHandler.post {
            val view = borderOverlayView ?: return@post
            borderOverlayView = null
            val wm = getSystemService(WindowManager::class.java) ?: return@post
            runCatching { wm.removeViewImmediate(view) }
        }
    }

    private fun inspectWindows(): List<WindowInspection> {
        val raw = runCatching { windows }.getOrNull().orEmpty()
        if (raw.isEmpty()) {
            val root = runCatching { rootInActiveWindow }.getOrNull()
            return if (root != null) {
                listOf(
                    WindowInspection(
                        packageName = root.packageName?.toString().orEmpty(),
                        isSecure = false,
                        isFocused = true,
                        isActive = true,
                        isApplication = true,
                        hasRoot = true,
                    ),
                )
            } else {
                emptyList()
            }
        }
        return raw.map { win ->
            val root = runCatching { win.root }.getOrNull()
            val pkg = root?.packageName?.toString().orEmpty()
            val isApp = win.type == AccessibilityWindowInfo.TYPE_APPLICATION
            val isIme = win.type == AccessibilityWindowInfo.TYPE_INPUT_METHOD
            val isA11yOverlay = win.type == AccessibilityWindowInfo.TYPE_ACCESSIBILITY_OVERLAY
            WindowInspection(
                packageName = pkg,
                isSecure = false,
                isFocused = win.isFocused,
                isActive = win.isActive,
                isApplication = isApp,
                hasRoot = root != null,
                isSystemOrOverlay = !isApp && !isIme && !isA11yOverlay,
            )
        }
    }

    private fun isDeviceLocked(): Boolean {
        val km = getSystemService(KeyguardManager::class.java) ?: return true
        return km.isKeyguardLocked
    }

    private fun evaluateActiveWindow(allowedPackages: Set<String>): ForegroundVerdict =
        AccessibilityGuard.evaluateForeground(
            deviceLocked = isDeviceLocked(),
            approvalUiActive = approvalActiveFlag.get(),
            windows = inspectWindows(),
            allowedPackages = allowedPackages,
        )

    private fun isNodeSensitive(node: AccessibilityNodeInfo): Boolean {
        if (node.isPassword) {
            return true
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            if (node.isAccessibilityDataSensitive) {
                return true
            }
        }
        return false
    }

    private fun buildNodeGuardLabel(node: AccessibilityNodeInfo): String {
        val parts = ArrayList<String>(6)
        node.text?.toString()?.takeIf { it.isNotBlank() }?.let { parts.add(it) }
        node.contentDescription?.toString()?.takeIf { it.isNotBlank() }?.let { parts.add(it) }
        node.hintText?.toString()?.takeIf { it.isNotBlank() }?.let { parts.add(it) }
        node.paneTitle?.toString()?.takeIf { it.isNotBlank() }?.let { parts.add(it) }
        runCatching { node.labeledBy?.text?.toString() }.getOrNull()
            ?.takeIf { it.isNotBlank() }
            ?.let { parts.add(it) }
        node.viewIdResourceName
            ?.substringAfterLast('/')
            ?.replace('_', ' ')
            ?.replace('-', ' ')
            ?.takeIf { it.isNotBlank() }
            ?.let { parts.add(it) }
        return parts.joinToString(" ")
    }

    private fun collectLiveHitTargets(root: AccessibilityNodeInfo): List<UiHitTarget> {
        val targets = ArrayList<UiHitTarget>()
        val queue = ArrayDeque<AccessibilityNodeInfo>()
        queue.add(root)
        var visited = 0
        while (queue.isNotEmpty() && visited < MAX_LIVE_HIT_NODES) {
            val node = queue.removeFirst()
            visited += 1
            val rect = Rect()
            node.getBoundsInScreen(rect)
            if (rect.width() > 0 && rect.height() > 0) {
                val isPwd = node.isPassword
                val isSens = isNodeSensitive(node)
                val label = buildNodeGuardLabel(node)
                if (isPwd || isSens || label.isNotEmpty()) {
                    targets.add(
                        UiHitTarget(
                            label = label,
                            left = rect.left,
                            top = rect.top,
                            right = rect.right,
                            bottom = rect.bottom,
                            isPassword = isPwd,
                            isSensitive = isSens,
                        ),
                    )
                }
            }
            for (i in 0 until node.childCount) {
                node.getChild(i)?.let { queue.add(it) }
            }
        }
        return targets
    }

    fun captureTree(allowedPackages: Set<String>, maxNodes: Int): PhoneRpcOutcome {
        val verdict = evaluateActiveWindow(allowedPackages)
        if (verdict is ForegroundVerdict.Blocked) {
            return PhoneRpcOutcome.denied(verdict.code, verdict.reason)
        }
        val activePkg = (verdict as ForegroundVerdict.Allowed).activePackage
        val root = runCatching { rootInActiveWindow }.getOrNull()
            ?: return PhoneRpcOutcome.denied("E_PROTECTED_WINDOW", "active window root unavailable")
        val gen = windowGeneration.get()
        val limit = maxNodes.coerceIn(1, 250)
        val nodesJson = JSONArray()
        val cache = LinkedHashMap<String, CachedUiNode>()
        val queue = ArrayDeque<AccessibilityNodeInfo>()
        queue.add(root)
        var seq = 1
        while (queue.isNotEmpty() && seq <= limit) {
            val node = queue.removeFirst()
            val rect = Rect()
            node.getBoundsInScreen(rect)
            val maskedPass = node.isPassword
            val sensitive = isNodeSensitive(node)
            val rawText = node.text?.toString().orEmpty()
            val rawDesc = node.contentDescription?.toString().orEmpty()
            val text = AccessibilityGuard.sanitizeNodeText(rawText, maskedPass, sensitive)
            val desc = AccessibilityGuard.sanitizeNodeText(rawDesc, maskedPass, sensitive)
            val resId = PhonePolicy.sanitizeDisplay(node.viewIdResourceName.orEmpty(), 96, false)
            val cls = PhonePolicy.sanitizeDisplay(node.className?.toString().orEmpty(), 64, false)
            val interesting = text.isNotEmpty() || desc.isNotEmpty() || node.isClickable ||
                node.isEditable || node.isCheckable || resId.isNotEmpty()
            if (interesting && rect.width() > 0 && rect.height() > 0) {
                val id = "n$seq"
                seq += 1
                val boundsArr = JSONArray()
                    .put(rect.left)
                    .put(rect.top)
                    .put(rect.right)
                    .put(rect.bottom)
                nodesJson.put(
                    JSONObject()
                        .put("id", id)
                        .put("cls", cls.substringAfterLast('.'))
                        .put("text", text)
                        .put("desc", desc)
                        .put("res_id", resId.substringAfterLast('/'))
                        .put("bounds", boundsArr)
                        .put("clickable", node.isClickable)
                        .put("editable", node.isEditable)
                        .put("checked", node.isChecked)
                        .put("sensitive", sensitive),
                )
                cache[id] = CachedUiNode(
                    id = id,
                    label = text.ifEmpty { desc },
                    bounds = rect,
                    isPassword = maskedPass,
                    isSensitive = sensitive,
                    editable = node.isEditable,
                )
            }
            for (i in 0 until node.childCount) {
                val child = node.getChild(i)
                if (child != null) {
                    queue.add(child)
                }
            }
        }
        cachedNodesGeneration.set(gen)
        cachedNodes.clear()
        cachedNodes.putAll(cache)
        val dm = resources.displayMetrics
        return PhoneRpcOutcome.approved(
            JSONObject()
                .put("package", activePkg)
                .put("window_generation", gen)
                .put("secure", JSONObject.NULL)
                .put("width", dm.widthPixels)
                .put("height", dm.heightPixels)
                .put("nodes", nodesJson)
                .put("untrusted_source", true),
        )
    }

    fun captureScreenshotBytes(
        allowedPackages: Set<String>,
        format: String,
        maxWidth: Int,
    ): Result<CapturedScreenshot> {
        val verdict = evaluateActiveWindow(allowedPackages)
        if (verdict is ForegroundVerdict.Blocked) {
            return Result.failure(SecurityException("${verdict.code}:${verdict.reason}"))
        }
        val activePkg = (verdict as ForegroundVerdict.Allowed).activePackage
        val gen = windowGeneration.get()
        val latch = CountDownLatch(1)
        val resultRef = AtomicReference<Result<CapturedScreenshot>>()
        takeScreenshot(
            Display.DEFAULT_DISPLAY,
            mainExecutor,
            object : TakeScreenshotCallback {
                override fun onSuccess(screenshot: ScreenshotResult) {
                    val outcome = runCatching {
                        val buffer = screenshot.hardwareBuffer
                        val colorSpace = screenshot.colorSpace
                        val hw = Bitmap.wrapHardwareBuffer(buffer, colorSpace)
                            ?: throw IllegalStateException("E_SCREENSHOT_FAILED:bitmap wrap failed")
                        val sw = hw.copy(Bitmap.Config.ARGB_8888, false)
                        hw.recycle()
                        buffer.close()
                        val targetW = maxWidth.coerceIn(240, 1440)
                        val scaled = if (sw.width > targetW) {
                            val targetH = ((sw.height.toLong() * targetW) / sw.width).toInt().coerceAtLeast(1)
                            Bitmap.createScaledBitmap(sw, targetW, targetH, true).also { sw.recycle() }
                        } else {
                            sw
                        }
                        val out = ByteArrayOutputStream()
                        val compressFormat = when (format) {
                            "jpg" -> Bitmap.CompressFormat.JPEG
                            "webp" -> Bitmap.CompressFormat.WEBP_LOSSY
                            else -> Bitmap.CompressFormat.PNG
                        }
                        val quality = if (format == "png") 100 else 82
                        scaled.compress(compressFormat, quality, out)
                        val w = scaled.width
                        val h = scaled.height
                        scaled.recycle()
                        CapturedScreenshot(
                            bytes = out.toByteArray(),
                            width = w,
                            height = h,
                            activePackage = activePkg,
                            windowGeneration = gen,
                        )
                    }
                    resultRef.set(outcome)
                    latch.countDown()
                }

                override fun onFailure(errorCode: Int) {
                    val code = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
                        errorCode == ERROR_TAKE_SCREENSHOT_SECURE_WINDOW
                    ) {
                        "E_PROTECTED_WINDOW"
                    } else {
                        "E_SCREENSHOT_FAILED"
                    }
                    resultRef.set(Result.failure(SecurityException("$code:screenshot error $errorCode")))
                    latch.countDown()
                }
            },
        )
        if (!latch.await(10, TimeUnit.SECONDS)) {
            return Result.failure(IllegalStateException("E_TIMEOUT:screenshot timed out"))
        }
        return resultRef.get() ?: Result.failure(IllegalStateException("E_SCREENSHOT_FAILED:no result"))
    }

    fun performTap(
        allowedPackages: Set<String>,
        expectedPkg: String,
        expectedGen: Long,
        x: Int?,
        y: Int?,
        nodeId: String?,
        textQuery: String?,
        confirmSensitive: Boolean,
        attestation: JSONObject?,
    ): PhoneRpcOutcome {
        val verdict = evaluateActiveWindow(allowedPackages)
        if (verdict is ForegroundVerdict.Blocked) {
            return PhoneRpcOutcome.denied(verdict.code, verdict.reason)
        }
        val activePkg = (verdict as ForegroundVerdict.Allowed).activePackage
        val actualGen = windowGeneration.get()
        AccessibilityGuard.checkToctou(expectedPkg, expectedGen, activePkg, actualGen)?.let { code ->
            return PhoneRpcOutcome.denied(code, "foreground window changed before tap")
        }
        val root = runCatching { rootInActiveWindow }.getOrNull()
            ?: return PhoneRpcOutcome.denied("E_PROTECTED_WINDOW", "active window root unavailable")

        var tapX = x
        var tapY = y
        var matchedLabel = textQuery.orEmpty()
        var isSensitive = false
        var isPassword = false

        if (!nodeId.isNullOrEmpty()) {
            if (cachedNodesGeneration.get() != actualGen) {
                return PhoneRpcOutcome.unavailable("E_NODE_NOT_FOUND", "snapshot is stale for node $nodeId")
            }
            val cached = cachedNodes[nodeId]
                ?: return PhoneRpcOutcome.unavailable("E_NODE_NOT_FOUND", "node $nodeId not in current snapshot")
            tapX = cached.bounds.centerX()
            tapY = cached.bounds.centerY()
            matchedLabel = cached.label
            isSensitive = cached.isSensitive
            isPassword = cached.isPassword
        } else if (!textQuery.isNullOrEmpty()) {
            if (cachedNodesGeneration.get() != actualGen) {
                return PhoneRpcOutcome.unavailable("E_NODE_NOT_FOUND", "snapshot is stale for text $textQuery")
            }
            val cached = cachedNodes.values.firstOrNull {
                it.label.contains(textQuery, ignoreCase = true)
            } ?: return PhoneRpcOutcome.unavailable("E_NODE_NOT_FOUND", "no node matches text $textQuery")
            tapX = cached.bounds.centerX()
            tapY = cached.bounds.centerY()
            matchedLabel = cached.label
            isSensitive = cached.isSensitive
            isPassword = cached.isPassword
        }

        val confirmed = attestation != null &&
            (confirmSensitive || PhonePolicy.matchesPaymentOrIrreversibleGuard(textQuery.orEmpty()))
        AccessibilityGuard.checkNodeInteraction(
            label = matchedLabel,
            isPassword = isPassword,
            isSensitive = isSensitive,
            confirmSensitive = confirmed,
        )?.let { code ->
            return PhoneRpcOutcome.denied(code, "blocked interaction on protected or payment UI target")
        }

        val fx = tapX ?: return PhoneRpcOutcome.error("E_INVALID_PARAMS", "missing tap x coordinate")
        val fy = tapY ?: return PhoneRpcOutcome.error("E_INVALID_PARAMS", "missing tap y coordinate")
        val liveTargets = collectLiveHitTargets(root)
        AccessibilityGuard.checkPointInteraction(
            x = fx,
            y = fy,
            nodes = liveTargets,
            confirmSensitive = confirmed,
        )?.let { code ->
            return PhoneRpcOutcome.denied(
                code,
                "blocked coordinate tap overlapping protected or payment UI node",
            )
        }
        val ok = dispatchStroke(fx.toFloat(), fy.toFloat(), fx.toFloat(), fy.toFloat(), 60L)
        return if (ok) {
            PhoneRpcOutcome.approved(
                JSONObject()
                    .put("tapped", true)
                    .put("x", fx)
                    .put("y", fy)
                    .put("package", activePkg)
                    .put("window_generation", actualGen),
                attestation = attestation,
            )
        } else {
            PhoneRpcOutcome.error("E_GESTURE_FAILED", "accessibility tap gesture was cancelled")
        }
    }

    fun performSwipe(
        allowedPackages: Set<String>,
        expectedPkg: String,
        expectedGen: Long,
        x1: Int,
        y1: Int,
        x2: Int,
        y2: Int,
        durationMs: Long,
        confirmSensitive: Boolean = false,
        attestation: JSONObject? = null,
    ): PhoneRpcOutcome {
        AccessibilityGuard.checkSwipeDistance(x1, y1, x2, y2)?.let { code ->
            return PhoneRpcOutcome.error(code, "swipe distance below minimum threshold")
        }
        val verdict = evaluateActiveWindow(allowedPackages)
        if (verdict is ForegroundVerdict.Blocked) {
            return PhoneRpcOutcome.denied(verdict.code, verdict.reason)
        }
        val activePkg = (verdict as ForegroundVerdict.Allowed).activePackage
        val actualGen = windowGeneration.get()
        AccessibilityGuard.checkToctou(expectedPkg, expectedGen, activePkg, actualGen)?.let { code ->
            return PhoneRpcOutcome.denied(code, "foreground window changed before swipe")
        }
        val root = runCatching { rootInActiveWindow }.getOrNull()
            ?: return PhoneRpcOutcome.denied("E_PROTECTED_WINDOW", "active window root unavailable")
        val liveTargets = collectLiveHitTargets(root)
        AccessibilityGuard.checkSwipeInteraction(
            x1 = x1,
            y1 = y1,
            x2 = x2,
            y2 = y2,
            nodes = liveTargets,
            confirmSensitive = confirmSensitive && attestation != null,
        )?.let { code ->
            return PhoneRpcOutcome.denied(
                code,
                "blocked swipe overlapping protected or payment UI node",
            )
        }
        val ok = dispatchStroke(
            x1.toFloat(),
            y1.toFloat(),
            x2.toFloat(),
            y2.toFloat(),
            durationMs.coerceIn(50L, 2000L),
        )
        return if (ok) {
            PhoneRpcOutcome.approved(
                JSONObject()
                    .put("swiped", true)
                    .put("package", activePkg)
                    .put("window_generation", actualGen),
                attestation = attestation,
            )
        } else {
            PhoneRpcOutcome.error("E_GESTURE_FAILED", "accessibility swipe gesture was cancelled")
        }
    }

    fun performType(
        allowedPackages: Set<String>,
        expectedPkg: String,
        expectedGen: Long,
        nodeId: String?,
        text: String,
        clear: Boolean,
        attestation: JSONObject?,
    ): PhoneRpcOutcome {
        val verdict = evaluateActiveWindow(allowedPackages)
        if (verdict is ForegroundVerdict.Blocked) {
            return PhoneRpcOutcome.denied(verdict.code, verdict.reason)
        }
        val activePkg = (verdict as ForegroundVerdict.Allowed).activePackage
        val actualGen = windowGeneration.get()
        AccessibilityGuard.checkToctou(expectedPkg, expectedGen, activePkg, actualGen)?.let { code ->
            return PhoneRpcOutcome.denied(code, "foreground window changed before text input")
        }
        val root = runCatching { rootInActiveWindow }.getOrNull()
            ?: return PhoneRpcOutcome.denied("E_PROTECTED_WINDOW", "active window root unavailable")
        val target = findEditableNode(root, nodeId, actualGen)
            ?: return PhoneRpcOutcome.unavailable("E_NODE_NOT_FOUND", "no editable input node found")
        AccessibilityGuard.checkNodeInteraction(
            label = buildNodeGuardLabel(target),
            isPassword = target.isPassword,
            isSensitive = isNodeSensitive(target),
            confirmSensitive = attestation != null,
        )?.let { code ->
            val reason = if (code == "E_SENSITIVE_FIELD") {
                "refused typing into password or sensitive input"
            } else {
                "blocked typing into protected or payment input field"
            }
            return PhoneRpcOutcome.denied(code, reason)
        }
        val finalText = if (clear) {
            text
        } else {
            val existing = target.text?.toString().orEmpty()
            if (existing.isEmpty()) text else "$existing$text"
        }
        val args = Bundle().apply {
            putCharSequence(AccessibilityNodeInfo.ACTION_ARGUMENT_SET_TEXT_CHARSEQUENCE, finalText)
        }
        val ok = target.performAction(AccessibilityNodeInfo.ACTION_SET_TEXT, args)
        return if (ok) {
            PhoneRpcOutcome.approved(
                JSONObject()
                    .put("typed", true)
                    .put("length", text.length)
                    .put("package", activePkg)
                    .put("window_generation", actualGen),
                attestation = attestation,
            )
        } else {
            PhoneRpcOutcome.error("E_TYPE_FAILED", "ACTION_SET_TEXT failed on target input")
        }
    }

    fun performBack(
        allowedPackages: Set<String>,
        expectedPkg: String?,
        expectedGen: Long?,
    ): PhoneRpcOutcome {
        val verdict = evaluateActiveWindow(allowedPackages)
        if (verdict is ForegroundVerdict.Blocked) {
            return PhoneRpcOutcome.denied(verdict.code, verdict.reason)
        }
        val activePkg = (verdict as ForegroundVerdict.Allowed).activePackage
        val actualGen = windowGeneration.get()
        if (!expectedPkg.isNullOrEmpty() && expectedGen != null && expectedGen > 0L) {
            AccessibilityGuard.checkToctou(expectedPkg, expectedGen, activePkg, actualGen)?.let { code ->
                return PhoneRpcOutcome.denied(code, "foreground window changed before back")
            }
        }
        val ok = performGlobalAction(GLOBAL_ACTION_BACK)
        return if (ok) {
            PhoneRpcOutcome.approved(
                JSONObject()
                    .put("back", true)
                    .put("package", activePkg)
                    .put("window_generation", actualGen),
            )
        } else {
            PhoneRpcOutcome.error("E_GESTURE_FAILED", "GLOBAL_ACTION_BACK failed")
        }
    }

    private fun findEditableNode(
        root: AccessibilityNodeInfo,
        nodeId: String?,
        actualGen: Long,
    ): AccessibilityNodeInfo? {
        if (!nodeId.isNullOrEmpty()) {
            if (cachedNodesGeneration.get() != actualGen) {
                return null
            }
            val targetBounds = cachedNodes[nodeId]?.bounds ?: return null
            val queue = ArrayDeque<AccessibilityNodeInfo>()
            queue.add(root)
            while (queue.isNotEmpty()) {
                val node = queue.removeFirst()
                if (node.isEditable) {
                    val r = Rect()
                    node.getBoundsInScreen(r)
                    if (r == targetBounds) {
                        return node
                    }
                }
                for (i in 0 until node.childCount) {
                    node.getChild(i)?.let { queue.add(it) }
                }
            }
            return null
        }
        val focused = root.findFocus(AccessibilityNodeInfo.FOCUS_INPUT)
        if (focused != null && focused.isEditable) {
            return focused
        }
        val queue = ArrayDeque<AccessibilityNodeInfo>()
        queue.add(root)
        while (queue.isNotEmpty()) {
            val node = queue.removeFirst()
            if (node.isEditable) {
                return node
            }
            for (i in 0 until node.childCount) {
                node.getChild(i)?.let { queue.add(it) }
            }
        }
        return null
    }

    private fun dispatchStroke(x1: Float, y1: Float, x2: Float, y2: Float, durationMs: Long): Boolean {
        val path = Path().apply {
            moveTo(x1, y1)
            lineTo(x2, y2)
        }
        val gesture = GestureDescription.Builder()
            .addStroke(GestureDescription.StrokeDescription(path, 0L, durationMs))
            .build()
        val latch = CountDownLatch(1)
        val ok = AtomicBoolean(false)
        val dispatched = dispatchGesture(
            gesture,
            object : GestureResultCallback() {
                override fun onCompleted(gestureDescription: GestureDescription?) {
                    ok.set(true)
                    latch.countDown()
                }

                override fun onCancelled(gestureDescription: GestureDescription?) {
                    ok.set(false)
                    latch.countDown()
                }
            },
            null,
        )
        if (!dispatched) {
            return false
        }
        latch.await(5, TimeUnit.SECONDS)
        return ok.get()
    }

    companion object {
        private const val MAX_LIVE_HIT_NODES = 4096
        private val instanceRef = AtomicReference<PockdAccessibilityService?>(null)
        private val windowGeneration = AtomicLong(1L)
        private val cachedNodesGeneration = AtomicLong(0L)
        private val cachedNodes = java.util.concurrent.ConcurrentHashMap<String, CachedUiNode>()
        private val approvalActiveFlag = AtomicBoolean(false)
        private val leaseOverlayRequested = AtomicBoolean(false)

        fun activeInstance(): PockdAccessibilityService? = instanceRef.get()

        fun isConnected(): Boolean = instanceRef.get() != null

        fun isEnabledInSettings(context: Context): Boolean {
            val flat = Settings.Secure.getString(
                context.contentResolver,
                Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES,
            ).orEmpty()
            val expected = ComponentName(context, PockdAccessibilityService::class.java).flattenToString()
            return flat.split(':').any { it.equals(expected, ignoreCase = true) }
        }

        fun setApprovalUiActive(active: Boolean) {
            approvalActiveFlag.set(active)
        }

        fun isSelfWindowForeground(): Boolean {
            val svc = instanceRef.get() ?: return false
            return svc.inspectWindows().any {
                it.packageName == "dev.nonbiri.pockd" && (it.isFocused || it.isActive || it.isApplication)
            }
        }

        fun setLeaseOverlayVisible(visible: Boolean) {
            leaseOverlayRequested.set(visible)
            val svc = instanceRef.get() ?: return
            if (visible) {
                svc.showPerimeterOverlay()
            } else {
                svc.hidePerimeterOverlay()
            }
        }

        fun onKillSwitch() {
            leaseOverlayRequested.set(false)
            cachedNodes.clear()
            windowGeneration.incrementAndGet()
            instanceRef.get()?.hidePerimeterOverlay()
        }
    }
}
