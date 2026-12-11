// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0
package dev.nonbiri.pockd.terminal

import android.graphics.Paint
import android.graphics.Typeface
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.gestures.awaitEachGesture
import androidx.compose.foundation.gestures.awaitFirstDown
import androidx.compose.foundation.gestures.waitForUpOrCancellation
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clipToBounds
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.viewinterop.AndroidView
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.repeatOnLifecycle
import kotlin.math.floor
import kotlin.math.max
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.launch
import dev.nonbiri.pockd.R

object TerminalPalette {
    const val DEFAULT_FOREGROUND: Int = 0xFFE6E6E6.toInt()
    const val DEFAULT_BACKGROUND: Int = 0xFF000000.toInt()
    const val CURSOR: Int = 0xFF7FD6C8.toInt()

    private val CUBE = intArrayOf(0, 95, 135, 175, 215, 255)

    fun resolve(value: Int, fallback: Int, theme: TerminalTheme = TerminalTheme.OLED): Int {
        if (TerminalColor.isDefault(value)) {
            return fallback
        }
        if (TerminalColor.isTrueColor(value)) {
            return argb(TerminalColor.red(value), TerminalColor.green(value), TerminalColor.blue(value))
        }
        val index = value and 0xFF
        if (index < 16) {
            return theme.ansiColor(index)
        }
        if (index < 232) {
            val offset = index - 16
            return argb(CUBE[offset / 36], CUBE[(offset / 6) % 6], CUBE[offset % 6])
        }
        val grey = 8 + (index - 232) * 10
        return argb(grey, grey, grey)
    }

    private fun argb(red: Int, green: Int, blue: Int): Int =
        (0xFF shl 24) or (red shl 16) or (green shl 8) or blue
}

class TerminalRenderContext(
    val paint: Paint,
    val cellWidth: Float,
    val cellHeight: Float,
    val baseline: Float,
    val bgPaint: Paint = Paint(),
    var charBuf: CharArray = CharArray(256),
)

fun buildRenderContext(
    fontSizePx: Float,
    typeface: Typeface = Typeface.MONOSPACE,
): TerminalRenderContext {
    val paint = Paint()
    paint.isAntiAlias = true
    paint.typeface = typeface
    paint.textSize = fontSizePx
    val fontMetrics = paint.fontMetrics
    return TerminalRenderContext(
        paint = paint,
        cellWidth = max(paint.measureText("M"), 1f),
        cellHeight = max(fontMetrics.descent - fontMetrics.ascent, 1f),
        baseline = -fontMetrics.ascent,
    )
}

fun columnsFor(widthPx: Int, context: TerminalRenderContext): Int =
    floor(widthPx / context.cellWidth).toInt().coerceAtLeast(1)

fun rowsFor(heightPx: Int, context: TerminalRenderContext): Int =
    floor(heightPx / context.cellHeight).toInt().coerceAtLeast(1)

@Composable
fun TerminalCanvas(
    revisionFlow: StateFlow<Long>,
    fontSizeSp: Int,
    terminalFont: TerminalFont = TerminalFont.NERD,
    appCursorKeys: () -> Boolean,
    accessibilityLabel: String,
    modifier: Modifier = Modifier,
    stickyCtrl: Boolean = false,
    stickyAlt: Boolean = false,
    interactive: Boolean = true,
    focusTicket: Int = 0,
    onGeometry: (Int, Int) -> Unit,
    onKeyPayload: (ByteArray) -> Unit,
    onScroll: (Int, Int, Int) -> Unit,
    onStickyConsumed: () -> Unit,
    onPaste: () -> Unit,
    onLongPress: (Float, Float, Int, Int) -> Unit,
    onSingleTap: (Int, Int, Int) -> Boolean = { _, _, _ -> false },
    onTabShortcut: (TabShortcut) -> Unit = {},
    draw: (android.graphics.Canvas, TerminalRenderContext, Int, Boolean) -> Unit,
) {
    val density = LocalDensity.current
    val lifecycleOwner = LocalLifecycleOwner.current
    var surfaceRef by remember { mutableStateOf<TerminalSurfaceView?>(null) }
    val fontSizePx = with(density) { fontSizeSp.sp.toPx() }

    LaunchedEffect(focusTicket) {
        surfaceRef?.let { view -> view.post { view.requestTerminalFocus() } }
    }

    LaunchedEffect(surfaceRef, revisionFlow) {
        val view = surfaceRef ?: return@LaunchedEffect
        revisionFlow.collect {
            view.postInvalidateOnAnimation()
        }
    }

    LaunchedEffect(surfaceRef, lifecycleOwner) {
        val view = surfaceRef ?: return@LaunchedEffect
        lifecycleOwner.lifecycle.repeatOnLifecycle(Lifecycle.State.RESUMED) {
            var on = true
            view.setCursorOn(true)
            while (true) {
                delay(CURSOR_BLINK_MS)
                on = !on
                view.setCursorOn(on)
            }
        }
    }

    AndroidView(
        modifier = modifier.fillMaxSize().clipToBounds(),
        factory = { context ->
            TerminalSurfaceView(context).also { view ->
                surfaceRef = view
            }
        },
        update = { view ->
            view.updateState(
                fontSizePx = fontSizePx,
                terminalFont = terminalFont,
                stickyCtrl = stickyCtrl,
                stickyAlt = stickyAlt,
                interactive = interactive,
                appCursorKeys = appCursorKeys,
                accessibilityLabel = accessibilityLabel,
                onGeometry = onGeometry,
                onKeyPayload = onKeyPayload,
                onScroll = onScroll,
                onStickyConsumed = onStickyConsumed,
                onPaste = onPaste,
                onLongPress = onLongPress,
                onSingleTap = onSingleTap,
                onTabShortcut = onTabShortcut,
                drawCallback = draw,
            )
        },
    )
}

@Composable
fun QuickKeyStrip(
    ctrlActive: Boolean,
    appCursorKeys: () -> Boolean,
    modifier: Modifier = Modifier,
    onToggleCtrl: () -> Unit,
    onPayload: (ByteArray) -> Unit,
    onVoiceInput: () -> Unit,
    onPaste: () -> Unit,
    onKeyTapped: () -> Unit,
) {
    val emit: (ByteArray?) -> Unit = { payload ->
        if (payload != null) {
            onPayload(payload)
        }
        onKeyTapped()
    }
    val stroke: (Int) -> ByteArray? = { keyCode ->
        HardwareKeyMapper.map(
            KeyStroke(keyCode = keyCode, ctrl = ctrlActive, alt = false),
            appCursorKeys(),
        )
    }
    Row(
        modifier = modifier
            .fillMaxWidth()
            .height(QUICK_KEY_HEIGHT),
        horizontalArrangement = Arrangement.spacedBy(4.dp),
    ) {
        QuickKey("ESC", modifier = Modifier.weight(1.0f)) { emit(stroke(AndroidKeyCodes.ESCAPE)) }
        QuickKey("TAB", modifier = Modifier.weight(1.0f)) { emit(stroke(AndroidKeyCodes.TAB)) }
        QuickKey("CTRL", active = ctrlActive, modifier = Modifier.weight(1.15f), onClick = onToggleCtrl)
        RepeatableQuickKey("↑", modifier = Modifier.weight(0.8f)) { emit(stroke(AndroidKeyCodes.DPAD_UP)) }
        RepeatableQuickKey("↓", modifier = Modifier.weight(0.8f)) { emit(stroke(AndroidKeyCodes.DPAD_DOWN)) }
        RepeatableQuickKey("←", modifier = Modifier.weight(0.8f)) { emit(stroke(AndroidKeyCodes.DPAD_LEFT)) }
        RepeatableQuickKey("→", modifier = Modifier.weight(0.8f)) { emit(stroke(AndroidKeyCodes.DPAD_RIGHT)) }
        QuickKeyIcon(
            iconRes = R.drawable.ic_mic,
            contentDescription = stringResource(R.string.cd_voice_input),
            modifier = Modifier.weight(0.95f),
            onClick = onVoiceInput,
        )
        QuickKey(
            stringResource(R.string.action_paste),
            modifier = Modifier.weight(1.55f),
        ) {
            onPaste()
            onKeyTapped()
        }
    }
}

@Composable
private fun QuickKeyIcon(
    iconRes: Int,
    contentDescription: String,
    modifier: Modifier = Modifier,
    onClick: () -> Unit,
) {
    val colors = MaterialTheme.colorScheme
    Surface(
        onClick = onClick,
        modifier = modifier.fillMaxSize(),
        shape = RoundedCornerShape(10.dp),
        color = colors.surfaceContainerHigh,
        contentColor = colors.onSurfaceVariant,
        border = BorderStroke(1.dp, colors.outlineVariant),
    ) {
        Box(contentAlignment = Alignment.Center) {
            Icon(
                painter = painterResource(iconRes),
                contentDescription = contentDescription,
                modifier = Modifier.size(18.dp),
            )
        }
    }
}

@Composable
private fun QuickKey(
    label: String,
    modifier: Modifier = Modifier,
    active: Boolean = false,
    onClick: () -> Unit,
) {
    val colors = MaterialTheme.colorScheme
    Surface(
        onClick = onClick,
        modifier = modifier.fillMaxSize(),
        shape = RoundedCornerShape(10.dp),
        color = if (active) colors.secondaryContainer else colors.surfaceContainerHigh,
        contentColor = if (active) colors.onSecondaryContainer else colors.onSurfaceVariant,
        border = BorderStroke(
            1.dp,
            if (active) colors.secondary.copy(alpha = 0.42f) else colors.outlineVariant,
        ),
    ) {
        Box(contentAlignment = Alignment.Center, modifier = Modifier.padding(horizontal = 2.dp)) {
            Text(
                text = label,
                style = MaterialTheme.typography.labelMedium,
                textAlign = TextAlign.Center,
                maxLines = 1,
                softWrap = false,
                overflow = TextOverflow.Ellipsis,
            )
        }
    }
}

@Composable
private fun RepeatableQuickKey(
    label: String,
    modifier: Modifier = Modifier,
    onStep: () -> Unit,
) {
    val colors = MaterialTheme.colorScheme
    val scope = rememberCoroutineScope()
    val currentStep by rememberUpdatedState(onStep)
    Surface(
        shape = RoundedCornerShape(10.dp),
        color = colors.surfaceContainerHigh,
        contentColor = colors.onSurfaceVariant,
        border = BorderStroke(1.dp, colors.outlineVariant),
        modifier = modifier
            .fillMaxSize()
            .pointerInput(Unit) {
                awaitEachGesture {
                    awaitFirstDown(requireUnconsumed = false)
                    currentStep()
                    val repeatJob = scope.launch {
                        delay(KEY_REPEAT_DELAY_MS)
                        while (true) {
                            currentStep()
                            delay(KEY_REPEAT_INTERVAL_MS)
                        }
                    }
                    try {
                        waitForUpOrCancellation()
                    } finally {
                        repeatJob.cancel()
                    }
                }
            },
    ) {
        Box(contentAlignment = Alignment.Center, modifier = Modifier.padding(horizontal = 2.dp)) {
            Text(
                text = label,
                style = MaterialTheme.typography.labelMedium,
                textAlign = TextAlign.Center,
                maxLines = 1,
            )
        }
    }
}

fun visibleRowStart(bufferRows: Int, visibleRows: Int, viewOffset: Int): Int =
    if (viewOffset == 0 && bufferRows > visibleRows) bufferRows - visibleRows else 0

fun renderTerminal(
    canvas: android.graphics.Canvas,
    buffer: TerminalBuffer,
    context: TerminalRenderContext,
    rows: Int,
    cursorOn: Boolean,
    theme: TerminalTheme = TerminalTheme.OLED,
    cursorStyle: TerminalCursorStyle = TerminalCursorStyle.BLOCK,
) {
    val bgPaint = context.bgPaint
    bgPaint.color = theme.background
    bgPaint.alpha = 255
    val bounds = canvas.clipBounds
    canvas.drawRect(
        bounds.left.toFloat(),
        bounds.top.toFloat(),
        bounds.right.toFloat(),
        bounds.bottom.toFloat(),
        bgPaint,
    )
    val visibleRows = minOf(rows, buffer.rows)
    val startRow = visibleRowStart(buffer.rows, visibleRows, buffer.viewOffset)
    for (row in 0 until visibleRows) {
        val line = buffer.lineAt(startRow + row)
        val top = row * context.cellHeight
        drawBackgrounds(canvas, line, context, top, theme)
        drawForegrounds(canvas, line, context, top, theme)
    }
    if (buffer.cursorVisible && buffer.viewOffset == 0 && cursorOn &&
        buffer.cursorRow in startRow until (startRow + visibleRows)
    ) {
        val cursorLine = buffer.lineAt(buffer.cursorRow)
        val cursorCol = buffer.cursorCol
        val cellBg = if (cursorCol in 0 until cursorLine.cols) {
            cellBackground(cursorLine, cursorCol, theme)
        } else {
            theme.background
        }
        val cursorColor = when {
            cellBg == theme.cursor -> theme.foreground
            cursorStyle != TerminalCursorStyle.BLOCK && cellBg == theme.foreground -> theme.background
            else -> theme.cursor
        }
        bgPaint.color = cursorColor
        bgPaint.alpha = 255
        val left = cursorCol * context.cellWidth
        val top = (buffer.cursorRow - startRow) * context.cellHeight
        when (cursorStyle) {
            TerminalCursorStyle.BLOCK -> {
                canvas.drawRect(left, top, left + context.cellWidth, top + context.cellHeight, bgPaint)
                if (cursorCol in 0 until cursorLine.cols) {
                    val attrs = cursorLine.attributes[cursorCol]
                    val raw = cursorLine.codes[cursorCol]
                    if (attrs and CellAttr.HIDDEN == 0 && raw > 0 && raw != TerminalLine.BLANK) {
                        val outLen = Character.toChars(raw, context.charBuf, 0)
                        val paint = context.paint
                        paint.color = theme.background
                        paint.alpha = 255
                        paint.isFakeBoldText = attrs and CellAttr.BOLD != 0
                        paint.textSkewX = if (attrs and CellAttr.ITALIC != 0) ITALIC_SKEW else 0f
                        paint.isUnderlineText = attrs and CellAttr.UNDERLINE != 0
                        paint.isStrikeThruText = attrs and CellAttr.STRIKE != 0
                        canvas.drawText(
                            context.charBuf,
                            0,
                            outLen,
                            left,
                            top + context.baseline,
                            paint,
                        )
                    }
                }
            }

            TerminalCursorStyle.BAR -> {
                val barWidth = max(2f, context.cellWidth * CURSOR_BAR_FRACTION)
                canvas.drawRect(left, top, left + barWidth, top + context.cellHeight, bgPaint)
            }

            TerminalCursorStyle.UNDERLINE -> {
                val lineHeight = max(2f, context.cellHeight * CURSOR_UNDERLINE_FRACTION)
                canvas.drawRect(
                    left,
                    top + context.cellHeight - lineHeight,
                    left + context.cellWidth,
                    top + context.cellHeight,
                    bgPaint,
                )
            }
        }
    }
}

private fun drawBackgrounds(
    canvas: android.graphics.Canvas,
    line: TerminalLine,
    context: TerminalRenderContext,
    top: Float,
    theme: TerminalTheme,
) {
    val paint = context.bgPaint
    var column = 0
    while (column < line.cols) {
        val color = cellBackground(line, column, theme)
        var span = 1
        while (column + span < line.cols && cellBackground(line, column + span, theme) == color) {
            span += 1
        }
        if (color != theme.background) {
            paint.color = color
            canvas.drawRect(
                column * context.cellWidth,
                top,
                (column + span) * context.cellWidth,
                top + context.cellHeight,
                paint,
            )
        }
        column += span
    }
}

private fun drawForegrounds(
    canvas: android.graphics.Canvas,
    line: TerminalLine,
    context: TerminalRenderContext,
    top: Float,
    theme: TerminalTheme,
) {
    val paint = context.paint
    var column = 0
    while (column < line.cols) {
        val attrs = line.attributes[column]
        val color = cellForeground(line, column, theme)
        var span = 1
        while (column + span < line.cols &&
            line.attributes[column + span] == attrs &&
            cellForeground(line, column + span, theme) == color
        ) {
            span += 1
        }
        if (attrs and CellAttr.HIDDEN == 0) {
            val needed = span * 2
            if (context.charBuf.size < needed) {
                context.charBuf = CharArray(max(needed, context.charBuf.size * 2))
            }
            val buf = context.charBuf
            var outLen = 0
            var blank = true
            for (index in column until column + span) {
                val raw = line.codes[index]
                val code = if (raw <= 0) TerminalLine.BLANK else raw
                if (code != TerminalLine.BLANK) {
                    blank = false
                }
                outLen += Character.toChars(code, buf, outLen)
            }
            val decorated = attrs and (CellAttr.UNDERLINE or CellAttr.STRIKE) != 0
            if (!blank || decorated) {
                paint.color = color
                paint.alpha = if (attrs and CellAttr.DIM != 0) DIM_ALPHA else 255
                paint.isFakeBoldText = attrs and CellAttr.BOLD != 0
                paint.textSkewX = if (attrs and CellAttr.ITALIC != 0) ITALIC_SKEW else 0f
                paint.isUnderlineText = attrs and CellAttr.UNDERLINE != 0
                paint.isStrikeThruText = attrs and CellAttr.STRIKE != 0
                canvas.drawText(
                    buf,
                    0,
                    outLen,
                    column * context.cellWidth,
                    top + context.baseline,
                    paint,
                )
            }
        }
        column += span
    }
}

private fun cellForeground(line: TerminalLine, column: Int, theme: TerminalTheme): Int {
    val inverse = line.attributes[column] and CellAttr.INVERSE != 0
    return if (inverse) {
        TerminalPalette.resolve(line.background[column], theme.background, theme)
    } else {
        TerminalPalette.resolve(line.foreground[column], theme.foreground, theme)
    }
}

private fun cellBackground(line: TerminalLine, column: Int, theme: TerminalTheme): Int {
    val inverse = line.attributes[column] and CellAttr.INVERSE != 0
    return if (inverse) {
        TerminalPalette.resolve(line.foreground[column], theme.foreground, theme)
    } else {
        TerminalPalette.resolve(line.background[column], theme.background, theme)
    }
}

fun csi(final: Char): ByteArray = byteArrayOf(0x1B, 0x5B, final.code.toByte())

private const val CURSOR_BLINK_MS = 520L
private const val CURSOR_BAR_FRACTION = 0.16f
private const val CURSOR_UNDERLINE_FRACTION = 0.14f
private const val DIM_ALPHA = 165
private const val ITALIC_SKEW = -0.22f
private const val KEY_REPEAT_DELAY_MS = 350L
private const val KEY_REPEAT_INTERVAL_MS = 75L
private val QUICK_KEY_HEIGHT = 38.dp
