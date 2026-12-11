// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0
package dev.nonbiri.pockd.terminal

import android.annotation.SuppressLint
import android.content.Context
import android.content.res.Configuration
import android.graphics.Canvas
import android.graphics.Typeface
import android.text.InputType
import android.view.GestureDetector
import android.view.HapticFeedbackConstants
import android.view.KeyEvent
import android.view.MotionEvent
import android.view.View
import android.view.accessibility.AccessibilityNodeInfo
import android.view.inputmethod.BaseInputConnection
import android.view.inputmethod.EditorInfo
import android.view.inputmethod.InputConnection
import android.view.inputmethod.InputMethodManager
import kotlin.math.abs
import kotlin.math.floor

@SuppressLint("ViewConstructor")
class TerminalSurfaceView(context: Context) : View(context) {
    private val nerdTypeface: Typeface = runCatching {
        Typeface.createFromAsset(context.assets, "fonts/MesloLGSNerdFontMono-Regular.ttf")
    }.getOrDefault(Typeface.MONOSPACE)

    private var fontSizePx: Float = DEFAULT_FONT_PX
    private var terminalFont: TerminalFont = TerminalFont.NERD
    private var renderContext: TerminalRenderContext = buildRenderContext(fontSizePx, nerdTypeface)
    private var cursorOn: Boolean = true
    private var stickyCtrl: Boolean = false
    private var stickyAlt: Boolean = false
    private var interactive: Boolean = true
    private var appCursorKeys: () -> Boolean = { false }
    private var accessibilityLabel: String = ""
    private var onGeometry: (Int, Int) -> Unit = { _, _ -> }
    private var onKeyPayload: (ByteArray) -> Unit = {}
    private var onScrollCallback: (Int, Int, Int) -> Unit = { _, _, _ -> }
    private var onStickyConsumed: () -> Unit = {}
    private var onPasteCallback: () -> Unit = {}
    private var onLongPressCallback: (Float, Float, Int, Int) -> Unit = { _, _, _, _ -> }
    private var onSingleTapCallback: (Int, Int, Int) -> Boolean = { _, _, _ -> false }
    private var onTabShortcutCallback: (TabShortcut) -> Unit = {}
    private var drawCallback: ((Canvas, TerminalRenderContext, Int, Boolean) -> Unit)? = null

    private var dragCarry: Float = 0f
    private var lastReportedCols: Int = 0
    private var lastReportedRows: Int = 0
    private val consumedKeys = HashSet<Int>()

    private val gestureDetector = GestureDetector(
        context,
        object : GestureDetector.SimpleOnGestureListener() {
            override fun onDown(e: MotionEvent): Boolean = true

            override fun onSingleTapUp(e: MotionEvent): Boolean {
                val col = floor(e.x / renderContext.cellWidth).toInt()
                val visibleRow = floor(e.y / renderContext.cellHeight).toInt()
                val visibleRows = if (height > 0) rowsFor(height, renderContext) else 0
                if (visibleRows > 0 && onSingleTapCallback(visibleRow, col, visibleRows)) {
                    return true
                }
                if (!interactive) {
                    return true
                }
                requestFocus()
                val imm = context.getSystemService(InputMethodManager::class.java)
                if (resources.configuration.keyboard == Configuration.KEYBOARD_NOKEYS) {
                    imm?.showSoftInput(this@TerminalSurfaceView, 0)
                }
                return true
            }

            override fun onLongPress(e: MotionEvent) {
                performHapticFeedback(HapticFeedbackConstants.LONG_PRESS)
                val visibleRow = floor(e.y / renderContext.cellHeight).toInt().coerceAtLeast(0)
                val visibleRows = if (height > 0) rowsFor(height, renderContext) else 0
                onLongPressCallback(e.x, e.y, visibleRow, visibleRows)
            }

            override fun onScroll(
                e1: MotionEvent?,
                e2: MotionEvent,
                distanceX: Float,
                distanceY: Float,
            ): Boolean {
                if (abs(distanceY) < abs(distanceX) * 0.7f) {
                    return false
                }
                dragCarry -= distanceY
                val stepHeight = renderContext.cellHeight * SCROLL_STEP_MULTIPLIER
                val steps = (dragCarry / stepHeight).toInt()
                if (steps != 0) {
                    dragCarry -= steps * stepHeight
                    val col = (floor(e2.x / renderContext.cellWidth).toInt() + 1).coerceAtLeast(1)
                    val row = (floor(e2.y / renderContext.cellHeight).toInt() + 1).coerceAtLeast(1)
                    onScrollCallback(steps, col, row)
                }
                return true
            }
        },
    )

    init {
        isFocusable = true
        isFocusableInTouchMode = true
        isClickable = true
        isLongClickable = true
        defaultFocusHighlightEnabled = false
        importantForAccessibility = IMPORTANT_FOR_ACCESSIBILITY_YES
    }

    fun setCursorOn(on: Boolean) {
        if (this.cursorOn != on) {
            this.cursorOn = on
            postInvalidateOnAnimation()
        }
    }

    fun requestTerminalFocus() {
        if (interactive) {
            requestFocus()
        }
    }

    fun updateState(
        fontSizePx: Float,
        terminalFont: TerminalFont = TerminalFont.NERD,
        stickyCtrl: Boolean,
        stickyAlt: Boolean,
        interactive: Boolean = true,
        appCursorKeys: () -> Boolean,
        accessibilityLabel: String,
        onGeometry: (Int, Int) -> Unit,
        onKeyPayload: (ByteArray) -> Unit,
        onScroll: (Int, Int, Int) -> Unit,
        onStickyConsumed: () -> Unit,
        onPaste: () -> Unit,
        onLongPress: (Float, Float, Int, Int) -> Unit,
        onSingleTap: (Int, Int, Int) -> Boolean,
        onTabShortcut: (TabShortcut) -> Unit = {},
        drawCallback: (Canvas, TerminalRenderContext, Int, Boolean) -> Unit,
    ) {
        val fontChanged = abs(this.fontSizePx - fontSizePx) > 0.25f || this.terminalFont != terminalFont
        val wasInteractive = this.interactive
        this.stickyCtrl = stickyCtrl
        this.stickyAlt = stickyAlt
        this.interactive = interactive
        if (!interactive) {
            if (isFocused) {
                clearFocus()
            }
            if (wasInteractive) {
                windowToken?.let { token ->
                    context.getSystemService(InputMethodManager::class.java)
                        ?.hideSoftInputFromWindow(token, 0)
                }
            }
        }
        this.appCursorKeys = appCursorKeys
        this.accessibilityLabel = accessibilityLabel
        this.contentDescription = accessibilityLabel
        this.onGeometry = onGeometry
        this.onKeyPayload = onKeyPayload
        this.onScrollCallback = onScroll
        this.onTabShortcutCallback = onTabShortcut
        this.onStickyConsumed = onStickyConsumed
        this.onPasteCallback = onPaste
        this.onLongPressCallback = onLongPress
        this.onSingleTapCallback = onSingleTap
        this.drawCallback = drawCallback
        if (fontChanged) {
            this.fontSizePx = fontSizePx
            this.terminalFont = terminalFont
            val typeface = if (terminalFont == TerminalFont.SYSTEM) Typeface.MONOSPACE else nerdTypeface
            this.renderContext = buildRenderContext(fontSizePx, typeface)
        }
        reportGeometryIfNeeded()
        postInvalidateOnAnimation()
    }

    override fun onAttachedToWindow() {
        super.onAttachedToWindow()
        post { requestTerminalFocus() }
    }

    override fun onFocusChanged(gainFocus: Boolean, direction: Int, previouslyFocusedRect: android.graphics.Rect?) {
        super.onFocusChanged(gainFocus, direction, previouslyFocusedRect)
        if (gainFocus && hasWindowFocus()) {
            post {
                context.getSystemService(InputMethodManager::class.java)?.restartInput(this)
            }
        }
    }

    override fun onWindowFocusChanged(hasWindowFocus: Boolean) {
        super.onWindowFocusChanged(hasWindowFocus)
        if (hasWindowFocus && isFocused) {
            post {
                context.getSystemService(InputMethodManager::class.java)?.restartInput(this)
            }
        }
    }

    override fun onCheckIsTextEditor(): Boolean = true

    override fun onInitializeAccessibilityNodeInfo(info: AccessibilityNodeInfo) {
        super.onInitializeAccessibilityNodeInfo(info)
        info.isEditable = true
        if (accessibilityLabel.isNotEmpty()) {
            info.contentDescription = accessibilityLabel
        }
    }

    override fun onCreateInputConnection(outAttrs: EditorInfo): InputConnection {
        outAttrs.inputType = InputType.TYPE_CLASS_TEXT or
            InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD or
            InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
        outAttrs.imeOptions = EditorInfo.IME_FLAG_NO_FULLSCREEN or
            EditorInfo.IME_FLAG_NO_EXTRACT_UI or
            EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING or
            EditorInfo.IME_ACTION_NONE
        return TerminalInputConnection()
    }

    override fun onKeyDown(keyCode: Int, event: KeyEvent): Boolean {
        if (handleTerminalKeyEvent(event)) {
            return true
        }
        return super.onKeyDown(keyCode, event)
    }

    override fun onKeyUp(keyCode: Int, event: KeyEvent): Boolean {
        if (consumedKeys.remove(keyCode)) {
            return true
        }
        return super.onKeyUp(keyCode, event)
    }

    @Suppress("DEPRECATION")
    override fun onKeyMultiple(keyCode: Int, repeatCount: Int, event: KeyEvent): Boolean {
        if (keyCode == KeyEvent.KEYCODE_UNKNOWN) {
            val chars = event.characters
            if (!chars.isNullOrEmpty()) {
                val (payload, consumedSticky) = TerminalInputLogic.formatCommittedText(
                    chars,
                    stickyCtrl,
                    stickyAlt,
                )
                if (payload != null) {
                    onKeyPayload(payload)
                    if (consumedSticky) {
                        onStickyConsumed()
                    }
                    return true
                }
            }
        }
        return super.onKeyMultiple(keyCode, repeatCount, event)
    }

    @SuppressLint("ClickableViewAccessibility")
    override fun onTouchEvent(event: MotionEvent): Boolean {
        if (event.actionMasked == MotionEvent.ACTION_UP || event.actionMasked == MotionEvent.ACTION_CANCEL) {
            dragCarry = 0f
        }
        val handled = gestureDetector.onTouchEvent(event)
        return handled || super.onTouchEvent(event)
    }

    override fun onSizeChanged(w: Int, h: Int, oldw: Int, oldh: Int) {
        super.onSizeChanged(w, h, oldw, oldh)
        reportGeometryIfNeeded()
    }

    private fun reportGeometryIfNeeded() {
        if (width <= 0 || height <= 0) {
            return
        }
        val cols = columnsFor(width, renderContext)
        val rows = rowsFor(height, renderContext)
        if (cols != lastReportedCols || rows != lastReportedRows) {
            lastReportedCols = cols
            lastReportedRows = rows
            onGeometry(cols, rows)
        }
    }

    override fun onDraw(canvas: Canvas) {
        super.onDraw(canvas)
        val callback = drawCallback ?: return
        if (width <= 0 || height <= 0) {
            return
        }
        val save = canvas.save()
        canvas.clipRect(0, 0, width, height)
        try {
            callback(canvas, renderContext, rowsFor(height, renderContext), cursorOn)
        } finally {
            canvas.restoreToCount(save)
        }
    }

    private fun handleTerminalKeyEvent(event: KeyEvent): Boolean {
        val action = event.action
        if (action == KeyEvent.ACTION_UP) {
            return consumedKeys.remove(event.keyCode)
        }
        @Suppress("DEPRECATION")
        if (action == KeyEvent.ACTION_MULTIPLE) {
            @Suppress("DEPRECATION")
            val chars = event.characters
            if (event.keyCode == KeyEvent.KEYCODE_UNKNOWN && !chars.isNullOrEmpty()) {
                val (payload, consumedSticky) = TerminalInputLogic.formatCommittedText(
                    chars,
                    stickyCtrl,
                    stickyAlt,
                )
                if (payload != null) {
                    onKeyPayload(payload)
                    if (consumedSticky) {
                        onStickyConsumed()
                    }
                    return true
                }
            }
            return false
        }
        if (action != KeyEvent.ACTION_DOWN) {
            return false
        }
        if (!interactive) {
            return false
        }
        if (isSystemPassThroughKey(event.keyCode)) {
            return false
        }
        val ctrl = event.isCtrlPressed || stickyCtrl
        val leftAltOnly = (event.metaState and KeyEvent.META_ALT_LEFT_ON) != 0 &&
            (event.metaState and KeyEvent.META_ALT_RIGHT_ON) == 0
        val altChord = event.isAltPressed || stickyAlt
        if (TerminalInputLogic.isPasteShortcut(
                keyCode = event.keyCode,
                ctrl = ctrl,
                shift = event.isShiftPressed,
                meta = event.isMetaPressed,
            )
        ) {
            onPasteCallback()
            if (stickyCtrl || stickyAlt) {
                onStickyConsumed()
            }
            consumedKeys.add(event.keyCode)
            return true
        }
        var layoutMeta = event.metaState and (UNICODE_META_MASK or KeyEvent.META_ALT_MASK)
        if (altChord) {
            layoutMeta = layoutMeta and KeyEvent.META_ALT_MASK.inv()
        }
        val stroke = KeyStroke(
            keyCode = event.keyCode,
            unicodeChar = event.getUnicodeChar(layoutMeta),
            ctrl = ctrl,
            alt = altChord,
            shift = event.isShiftPressed,
        )
        val shortcutStroke = if (!event.isMetaPressed) {
            stroke.copy(alt = leftAltOnly || stickyAlt)
        } else {
            null
        }
        val tabShortcut = shortcutStroke?.let { HardwareKeyMapper.mapTabShortcut(it) }
        if (tabShortcut != null) {
            val allowRepeat = tabShortcut is TabShortcut.PreviousTab || tabShortcut is TabShortcut.NextTab
            if (event.repeatCount == 0 || allowRepeat) {
                onTabShortcutCallback(tabShortcut)
            }
            if (stickyCtrl || stickyAlt) {
                onStickyConsumed()
            }
            consumedKeys.add(event.keyCode)
            return true
        }
        val payload = HardwareKeyMapper.map(stroke, appCursorKeys()) ?: return false
        onKeyPayload(payload)
        if (stickyCtrl || stickyAlt) {
            onStickyConsumed()
        }
        consumedKeys.add(event.keyCode)
        return true
    }

    private inner class TerminalInputConnection : BaseInputConnection(this, false) {
        private var composing: String = ""

        override fun commitText(text: CharSequence?, newCursorPosition: Int): Boolean {
            if (composing.isNotEmpty()) {
                onKeyPayload(TerminalInputLogic.backspaceBytes(composing.length))
                composing = ""
            }
            val raw = text?.toString().orEmpty()
            val (payload, consumedSticky) = TerminalInputLogic.formatCommittedText(
                raw,
                stickyCtrl,
                stickyAlt,
            )
            if (payload != null) {
                onKeyPayload(payload)
                if (consumedSticky) {
                    onStickyConsumed()
                }
            }
            return true
        }

        override fun setComposingText(text: CharSequence?, newCursorPosition: Int): Boolean {
            val next = text?.toString().orEmpty()
            val diff = TerminalInputLogic.diffComposing(composing, next)
            composing = next
            if (diff.isNotEmpty()) {
                onKeyPayload(diff)
            }
            return true
        }

        override fun finishComposingText(): Boolean {
            composing = ""
            return true
        }

        override fun deleteSurroundingText(beforeLength: Int, afterLength: Int): Boolean {
            if (beforeLength > 0) {
                if (composing.isNotEmpty()) {
                    val drop = minOf(beforeLength, composing.length)
                    composing = composing.dropLast(drop)
                }
                onKeyPayload(TerminalInputLogic.backspaceBytes(beforeLength))
            }
            return true
        }

        override fun sendKeyEvent(event: KeyEvent): Boolean {
            if (handleTerminalKeyEvent(event)) {
                return true
            }
            return super.sendKeyEvent(event)
        }

        override fun performEditorAction(actionCode: Int): Boolean {
            onKeyPayload(byteArrayOf(0x0D))
            return true
        }
    }

    companion object {
        private const val DEFAULT_FONT_PX = 36f
        private const val SCROLL_STEP_MULTIPLIER = 1.45f
        private val UNICODE_META_MASK = KeyEvent.META_SHIFT_MASK or
            KeyEvent.META_CAPS_LOCK_ON or
            KeyEvent.META_SYM_ON or
            KeyEvent.META_FUNCTION_ON or
            KeyEvent.META_NUM_LOCK_ON

        private fun isSystemPassThroughKey(keyCode: Int): Boolean = when (keyCode) {
            KeyEvent.KEYCODE_VOLUME_UP,
            KeyEvent.KEYCODE_VOLUME_DOWN,
            KeyEvent.KEYCODE_VOLUME_MUTE,
            KeyEvent.KEYCODE_POWER,
            KeyEvent.KEYCODE_HOME,
            KeyEvent.KEYCODE_APP_SWITCH,
            KeyEvent.KEYCODE_BACK,
            -> true

            else -> false
        }
    }
}
