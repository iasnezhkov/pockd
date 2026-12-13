// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0
package dev.nonbiri.pockd.service

import java.util.concurrent.atomic.AtomicLong
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import dev.nonbiri.pockd.protocol.DaemonClient
import dev.nonbiri.pockd.protocol.ProtocolFrames
import dev.nonbiri.pockd.protocol.PtyAttachment
import dev.nonbiri.pockd.terminal.AnsiParser
import dev.nonbiri.pockd.terminal.TerminalBuffer
import dev.nonbiri.pockd.terminal.TerminalUrlDetector
import dev.nonbiri.pockd.terminal.visibleRowStart

sealed class TapAction {
    data class OpenUrl(val url: String) : TapAction()
    class MouseClick(val payload: ByteArray) : TapAction()
    object FocusOnly : TapAction()
}

sealed class PtyState {
    object Detached : PtyState()
    object Attaching : PtyState()
    data class Attached(val session: String) : PtyState()
    data class Exited(val session: String, val code: Int) : PtyState()
    data class Failed(val reason: String) : PtyState()
}

class PtySessionController(
    private val scope: CoroutineScope,
    private val clientProvider: () -> DaemonClient,
    private val onClipboardWrite: ((String) -> Unit)? = null,
    private val onOutputActivity: ((String, Long) -> Unit)? = null,
) {
    private val lock = Any()
    private val buffer = TerminalBuffer(DEFAULT_COLS, DEFAULT_ROWS)
    private val parser = AnsiParser(
        buffer = buffer,
        responder = { payload -> sendBytes(payload) },
        onClipboardWrite = onClipboardWrite,
    )

    private val stateFlow = MutableStateFlow<PtyState>(PtyState.Detached)
    private val revisionFlow = MutableStateFlow(0L)
    private val sessionFlow = MutableStateFlow(DEFAULT_SESSION)
    private val geometryFlow = MutableStateFlow(TerminalGeometry(DEFAULT_COLS, DEFAULT_ROWS))

    private val attachEpoch = AtomicLong(0L)

    @Volatile
    private var attachment: PtyAttachment? = null

    @Volatile
    private var readerJob: Job? = null

    @Volatile
    private var writerJob: Job? = null

    @Volatile
    private var outbound: Channel<ByteArray>? = null

    val state: StateFlow<PtyState> = stateFlow.asStateFlow()
    val revision: StateFlow<Long> = revisionFlow.asStateFlow()
    val session: StateFlow<String> = sessionFlow.asStateFlow()
    val geometry: StateFlow<TerminalGeometry> = geometryFlow.asStateFlow()

    val isAttached: Boolean get() = attachment != null

    fun <T> withBuffer(block: (TerminalBuffer) -> T): T = synchronized(lock) { block(buffer) }

    fun attach(
        session: String,
        cols: Int = currentCols(),
        rows: Int = currentRows(),
        initialPreviewBytes: ByteArray? = null,
    ) {
        if (!ProtocolFrames.isValidSessionName(session)) {
            stateFlow.value = PtyState.Failed("invalid session name")
            return
        }
        detach()
        val myEpoch = attachEpoch.incrementAndGet()
        sessionFlow.value = session
        stateFlow.value = PtyState.Attaching
        val queue = Channel<ByteArray>(OUTBOUND_CAPACITY)
        outbound = queue
        geometryFlow.value = TerminalGeometry(
            cols.coerceIn(MIN_COLS, ProtocolFrames.MAX_TERMINAL_COLS),
            rows.coerceIn(MIN_ROWS, ProtocolFrames.MAX_TERMINAL_ROWS),
        )
        readerJob = scope.launch(Dispatchers.IO) {
            val requested = geometryFlow.value
            val safeCols = requested.cols
            val safeRows = requested.rows
            var resetRevision = -1L
            synchronized(lock) {
                if (attachEpoch.get() != myEpoch || !isActive) {
                    return@launch
                }
                buffer.resize(safeCols, safeRows)
                buffer.reset()
                parser.reset()
                if (initialPreviewBytes != null && initialPreviewBytes.isNotEmpty()) {
                    parser.beginFrame()
                    var previewOffset = 0
                    while (previewOffset < initialPreviewBytes.size) {
                        val slice = minOf(FEED_CHUNK_BYTES, initialPreviewBytes.size - previewOffset)
                        parser.feedSlice(initialPreviewBytes, previewOffset, slice)
                        previewOffset += slice
                    }
                }
                resetRevision = buffer.revision
            }
            revisionFlow.value = resetRevision
            val opened = runCatching {
                clientProvider().attach(session, safeCols, safeRows)
            }
            val active = opened.getOrElse { error ->
                queue.close()
                if (attachEpoch.get() == myEpoch) {
                    if (outbound === queue) {
                        outbound = null
                    }
                    stateFlow.value = PtyState.Failed(error.message ?: "attach failed")
                }
                return@launch
            }
            if (attachEpoch.get() != myEpoch || !isActive) {
                queue.close()
                withContext(NonCancellable) {
                    runCatching { active.close() }
                }
                return@launch
            }
            attachment = active
            var activeWriter: Job? = null
            try {
                activeWriter = launch(Dispatchers.IO) {
                    for (frame in queue) {
                        if (attachEpoch.get() != myEpoch) {
                            break
                        }
                        val written = runCatching { active.writeFrame(frame) }
                        if (written.isFailure) {
                            runCatching { active.close() }
                            break
                        }
                    }
                }
                writerJob = activeWriter
                stateFlow.value = PtyState.Attached(session)
                flushPendingGeometry(safeCols, safeRows)
                var lastHeartbeatSent = MonotonicClock.nowMs()
                var lastReceived = lastHeartbeatSent
                var lastActivityReported = 0L
                while (isActive && attachEpoch.get() == myEpoch && attachment === active) {
                    val frame = active.nextFrame()
                    if (attachEpoch.get() != myEpoch || attachment !== active) {
                        break
                    }
                    val now = MonotonicClock.nowMs()
                    if (frame == null) {
                        if (now - lastReceived >= IDLE_TIMEOUT_MS) {
                            throw java.io.IOException("pty stream timed out")
                        }
                        if (now - lastHeartbeatSent >= HEARTBEAT_INTERVAL_MS) {
                            lastHeartbeatSent = now
                            enqueue(ProtocolFrames.encodeHeartbeat())
                        }
                        continue
                    }
                    lastReceived = now
                    lastHeartbeatSent = now
                    when (frame.type) {
                        ProtocolFrames.TYPE_DATA -> {
                            if (attachEpoch.get() != myEpoch || attachment !== active) {
                                break
                            }
                            if (now - lastActivityReported >= ACTIVITY_REPORT_INTERVAL_MS) {
                                lastActivityReported = now
                                onOutputActivity?.invoke(session, now)
                            }
                            synchronized(lock) { parser.beginFrame() }
                            var offset = 0
                            while (offset < frame.payload.size) {
                                if (attachEpoch.get() != myEpoch || attachment !== active) {
                                    break
                                }
                                val slice = minOf(FEED_CHUNK_BYTES, frame.payload.size - offset)
                                val rev = synchronized(lock) {
                                    parser.feedSlice(frame.payload, offset, slice)
                                    buffer.revision
                                }
                                revisionFlow.value = rev
                                offset += slice
                            }
                        }

                        ProtocolFrames.TYPE_HEARTBEAT -> Unit

                        ProtocolFrames.TYPE_EXIT -> {
                            if (attachEpoch.get() == myEpoch && attachment === active) {
                                stateFlow.value =
                                    PtyState.Exited(session, runCatching { frame.exitCode() }.getOrDefault(0))
                            }
                            break
                        }

                        ProtocolFrames.TYPE_ERROR -> {
                            if (attachEpoch.get() == myEpoch && attachment === active) {
                                stateFlow.value = PtyState.Failed(frame.text())
                            }
                            break
                        }

                        else -> Unit
                    }
                }
            } catch (error: Throwable) {
                if (attachEpoch.get() == myEpoch && attachment === active && stateFlow.value is PtyState.Attached) {
                    stateFlow.value = PtyState.Failed(error.message ?: "pty stream ended")
                }
            } finally {
                if (attachEpoch.get() == myEpoch && attachment === active) {
                    attachment = null
                    if (outbound === queue) {
                        outbound = null
                    }
                }
                activeWriter?.cancel()
                queue.close()
                withContext(NonCancellable) {
                    runCatching { active.close() }
                }
            }
        }
    }

    fun detach() {
        attachEpoch.incrementAndGet()
        readerJob?.cancel()
        readerJob = null
        writerJob?.cancel()
        writerJob = null
        outbound?.close()
        outbound = null
        val active = attachment
        attachment = null
        if (active != null) {
            scope.launch(Dispatchers.IO) {
                runCatching { active.close() }
            }
        }
        if (stateFlow.value is PtyState.Attached || stateFlow.value is PtyState.Attaching) {
            stateFlow.value = PtyState.Detached
        }
    }

    fun sendBytes(payload: ByteArray) {
        if (payload.isEmpty()) {
            return
        }
        var offset = 0
        while (offset < payload.size) {
            val end = minOf(offset + SEND_CHUNK_BYTES, payload.size)
            val chunk = if (offset == 0 && end == payload.size) {
                payload
            } else {
                payload.copyOfRange(offset, end)
            }
            enqueue(ProtocolFrames.encodeData(chunk))
            offset = end
        }
    }

    fun sendText(text: String) {
        sendBytes(text.toByteArray(Charsets.UTF_8))
    }

    fun resize(cols: Int, rows: Int) {
        val safeCols = cols.coerceIn(MIN_COLS, ProtocolFrames.MAX_TERMINAL_COLS)
        val safeRows = rows.coerceIn(MIN_ROWS, ProtocolFrames.MAX_TERMINAL_ROWS)
        val current = geometryFlow.value
        if (current.cols == safeCols && current.rows == safeRows) {
            return
        }
        geometryFlow.value = TerminalGeometry(safeCols, safeRows)
        synchronized(lock) { buffer.resize(safeCols, safeRows) }
        revisionFlow.value = withBuffer { it.revision }
        enqueue(ProtocolFrames.encodeResize(safeCols, safeRows))
    }

    fun scrollBy(lines: Int, col: Int = 1, row: Int = 1) {
        if (lines == 0) {
            return
        }
        val payload = synchronized(lock) {
            val encoded = encodeScrollInput(
                lines = lines,
                col = col,
                row = row,
                cols = buffer.cols,
                rows = buffer.rows,
                mouseReporting = parser.mouseReporting,
                sgrMouseMode = parser.sgrMouseMode,
                alternateScreen = buffer.alternateScreen,
                applicationCursorKeys = buffer.applicationCursorKeys,
            )
            if (encoded == null) {
                buffer.scrollView(lines)
            }
            encoded
        }
        if (payload != null) {
            sendBytes(payload)
        } else {
            revisionFlow.value = withBuffer { it.revision }
        }
    }

    fun scrollToBottom() {
        synchronized(lock) { buffer.setViewOffset(0) }
        revisionFlow.value = withBuffer { it.revision }
    }

    fun handleSingleTap(visibleRow: Int, col: Int, visibleRows: Int): String? {
        val action = synchronized(lock) {
            resolveSingleTap(
                buffer = buffer,
                visibleRow = visibleRow,
                col = col,
                visibleRows = visibleRows,
                mouseReporting = parser.mouseReporting,
                sgrMouseMode = parser.sgrMouseMode,
            )
        }
        return when (action) {
            is TapAction.OpenUrl -> action.url
            is TapAction.MouseClick -> {
                sendBytes(action.payload)
                null
            }

            TapAction.FocusOnly -> null
        }
    }

    fun currentCols(): Int = geometryFlow.value.cols

    fun currentRows(): Int = geometryFlow.value.rows

    private fun flushPendingGeometry(attachedCols: Int, attachedRows: Int) {
        val pending = geometryFlow.value
        if (pending.cols == attachedCols && pending.rows == attachedRows) {
            return
        }
        synchronized(lock) { buffer.resize(pending.cols, pending.rows) }
        revisionFlow.value = withBuffer { it.revision }
        enqueue(ProtocolFrames.encodeResize(pending.cols, pending.rows))
    }

    private fun enqueue(frame: ByteArray) {
        val queue = outbound ?: return
        val result = queue.trySend(frame)
        if (!result.isSuccess && !result.isClosed) {
            queue.close()
            if (outbound === queue) {
                outbound = null
            }
            val current = attachment
            attachment = null
            if (current != null) {
                scope.launch(Dispatchers.IO) { runCatching { current.close() } }
            }
            stateFlow.value = PtyState.Failed("terminal input backlog overflow")
        }
    }

    companion object {
        const val DEFAULT_SESSION: String = "main"
        const val DEFAULT_COLS: Int = 80
        const val DEFAULT_ROWS: Int = 24
        const val MIN_COLS: Int = 20
        const val MIN_ROWS: Int = 2
        const val HEARTBEAT_INTERVAL_MS: Long = 20000L
        const val IDLE_TIMEOUT_MS: Long = 60000L
        const val SEND_CHUNK_BYTES: Int = 32768
        const val FEED_CHUNK_BYTES: Int = 8192
        const val OUTBOUND_CAPACITY: Int = 256
        const val ACTIVITY_REPORT_INTERVAL_MS: Long = 250L
        const val MAX_SCROLL_EVENTS_PER_GESTURE: Int = 8

        fun encodeTapInput(
            col: Int,
            row: Int,
            cols: Int,
            rows: Int,
            mouseReporting: Boolean,
            sgrMouseMode: Boolean,
        ): ByteArray? {
            if (!mouseReporting) {
                return null
            }
            val safeCol = col.coerceIn(1, cols.coerceAtLeast(1))
            val safeRow = row.coerceIn(1, rows.coerceAtLeast(1))
            if (sgrMouseMode) {
                return "\u001b[<0;$safeCol;${safeRow}M\u001b[<0;$safeCol;${safeRow}m"
                    .toByteArray(Charsets.UTF_8)
            }
            val cx = (32 + safeCol.coerceAtMost(223)).toByte()
            val cy = (32 + safeRow.coerceAtMost(223)).toByte()
            return byteArrayOf(
                0x1B,
                '['.code.toByte(),
                'M'.code.toByte(),
                32.toByte(),
                cx,
                cy,
                0x1B,
                '['.code.toByte(),
                'M'.code.toByte(),
                35.toByte(),
                cx,
                cy,
            )
        }

        fun resolveSingleTap(
            buffer: TerminalBuffer,
            visibleRow: Int,
            col: Int,
            visibleRows: Int,
            mouseReporting: Boolean,
            sgrMouseMode: Boolean,
        ): TapAction {
            val matchedUrl = TerminalUrlDetector.findUrlAt(buffer, visibleRow, col, visibleRows)
            if (matchedUrl != null) {
                return TapAction.OpenUrl(matchedUrl)
            }
            val count = minOf(visibleRows, buffer.rows)
            if (count <= 0 || buffer.viewOffset != 0 || visibleRow < 0 || col < 0) {
                return TapAction.FocusOnly
            }
            val startRow = visibleRowStart(buffer.rows, count, buffer.viewOffset)
            val payload = encodeTapInput(
                col = col + 1,
                row = startRow + visibleRow + 1,
                cols = buffer.cols,
                rows = buffer.rows,
                mouseReporting = mouseReporting,
                sgrMouseMode = sgrMouseMode,
            ) ?: return TapAction.FocusOnly
            return TapAction.MouseClick(payload)
        }

        fun encodeScrollInput(
            lines: Int,
            col: Int,
            row: Int,
            cols: Int,
            rows: Int,
            mouseReporting: Boolean,
            sgrMouseMode: Boolean,
            alternateScreen: Boolean,
            applicationCursorKeys: Boolean,
        ): ByteArray? {
            if (lines == 0) {
                return null
            }
            val count = minOf(kotlin.math.abs(lines), MAX_SCROLL_EVENTS_PER_GESTURE)
            if (mouseReporting) {
                val safeCol = col.coerceIn(1, cols.coerceAtLeast(1))
                val safeRow = row.coerceIn(1, rows.coerceAtLeast(1))
                val button = if (lines > 0) 64 else 65
                if (sgrMouseMode) {
                    val event = "\u001b[<$button;$safeCol;${safeRow}M"
                    return event.repeat(count).toByteArray(Charsets.UTF_8)
                }
                val single = byteArrayOf(
                    0x1B,
                    '['.code.toByte(),
                    'M'.code.toByte(),
                    (32 + button).toByte(),
                    (32 + safeCol.coerceAtMost(223)).toByte(),
                    (32 + safeRow.coerceAtMost(223)).toByte(),
                )
                val combined = ByteArray(single.size * count)
                for (index in 0 until count) {
                    single.copyInto(combined, destinationOffset = index * single.size)
                }
                return combined
            }
            if (alternateScreen) {
                val seq = when {
                    lines > 0 && applicationCursorKeys -> "\u001bOA"
                    lines > 0 -> "\u001b[A"
                    applicationCursorKeys -> "\u001bOB"
                    else -> "\u001b[B"
                }
                return seq.repeat(count).toByteArray(Charsets.UTF_8)
            }
            return null
        }
    }
}

data class TerminalGeometry(val cols: Int, val rows: Int)
