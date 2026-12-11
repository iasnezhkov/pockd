// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0
package dev.nonbiri.pockd.ui

import android.graphics.ImageFormat
import androidx.camera.core.ImageAnalysis
import androidx.camera.core.ImageProxy
import com.google.zxing.BinaryBitmap
import com.google.zxing.DecodeHintType
import com.google.zxing.PlanarYUVLuminanceSource
import com.google.zxing.ReaderException
import com.google.zxing.common.HybridBinarizer
import com.google.zxing.qrcode.QRCodeReader
import com.google.zxing.qrcode.decoder.ErrorCorrectionLevel
import com.google.zxing.qrcode.encoder.Encoder
import java.util.EnumMap

object QrMatrix {
    const val MAX_PAYLOAD_CHARS: Int = 2800

    fun encode(payload: String): Array<BooleanArray> {
        if (payload.isEmpty() || payload.length > MAX_PAYLOAD_CHARS) {
            throw IllegalArgumentException("payload length is out of range")
        }
        val hints = EnumMap<com.google.zxing.EncodeHintType, Any>(
            com.google.zxing.EncodeHintType::class.java,
        )
        hints[com.google.zxing.EncodeHintType.CHARACTER_SET] = "UTF-8"
        val code = Encoder.encode(payload, ErrorCorrectionLevel.M, hints)
        val matrix = code.matrix ?: throw IllegalArgumentException("the encoder produced no matrix")
        val out = Array(matrix.height) { BooleanArray(matrix.width) }
        for (row in 0 until matrix.height) {
            for (column in 0 until matrix.width) {
                out[row][column] = matrix.get(column, row).toInt() == 1
            }
        }
        return out
    }
}

class QrFrameAnalyzer(private val onPayload: (String) -> Unit) : ImageAnalysis.Analyzer {
    private val reader = QRCodeReader()
    private val hints = EnumMap<DecodeHintType, Any>(DecodeHintType::class.java).apply {
        put(DecodeHintType.TRY_HARDER, true)
        put(DecodeHintType.CHARACTER_SET, "UTF-8")
    }

    @Volatile
    private var stopped = false

    fun stop() {
        stopped = true
    }

    override fun analyze(image: ImageProxy) {
        try {
            if (stopped) {
                return
            }
            decode(image)?.let { payload ->
                stopped = true
                onPayload(payload)
            }
        } finally {
            image.close()
        }
    }

    private fun decode(image: ImageProxy): String? {
        if (image.format != ImageFormat.YUV_420_888) {
            return null
        }
        val plane = image.planes.firstOrNull() ?: return null
        val buffer = plane.buffer
        val width = image.width
        val height = image.height
        if (width <= 0 || height <= 0) {
            return null
        }
        val stride = plane.rowStride
        val luminance = ByteArray(width * height)
        val row = ByteArray(stride)
        buffer.rewind()
        for (index in 0 until height) {
            val available = minOf(stride, buffer.remaining())
            if (available < width) {
                break
            }
            buffer.get(row, 0, available)
            System.arraycopy(row, 0, luminance, index * width, width)
        }
        val source = PlanarYUVLuminanceSource(luminance, width, height, 0, 0, width, height, false)
        return try {
            reader.decode(BinaryBitmap(HybridBinarizer(source)), hints).text
        } catch (error: ReaderException) {
            null
        } finally {
            reader.reset()
        }
    }
}
