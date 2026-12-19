package network.conet.chat.media

/**
 * Colour label of a decoded picture: full or limited range, BT.709 or BT.601 matrix. Read from the decoder's output format.
 * When the format carries no label, the picture is limited range, BT.601 (plan V9; not proven against iOS output).
 */
internal data class YuvColorSpec(val fullRange: Boolean, val bt709: Boolean) {
    companion object {
        val DEFAULT = YuvColorSpec(fullRange = false, bt709 = false)

        /** [rangeKey] is MediaFormat.KEY_COLOR_RANGE (1 full, 2 limited), [standardKey] is KEY_COLOR_STANDARD (1 BT.709). Null means no label. */
        fun from(rangeKey: Int?, standardKey: Int?): YuvColorSpec =
            YuvColorSpec(fullRange = rangeKey == 1, bt709 = standardKey == 1)
    }
}

/**
 * Pure YUV 4:2:0 to ARGB conversion for the decoder output (plan V1, V9). The layout is read with stride, slice height and crop
 * from the output format; a buffer that is too short or a colour format that is not NV12 or I420 is a decode failure (null).
 * Fixed-point arithmetic with 10 fraction bits.
 */
internal object YuvConvert {
    /** MediaCodecInfo.CodecCapabilities.COLOR_FormatYUV420SemiPlanar (NV12). */
    const val CF_NV12: Int = 21
    /** MediaCodecInfo.CodecCapabilities.COLOR_FormatYUV420Planar (I420). */
    const val CF_I420: Int = 19
    /** MediaCodecInfo.CodecCapabilities.COLOR_FormatYUV420Flexible. Requested only; a flexible output is not decoded. */
    const val CF_FLEXIBLE: Int = 0x7F420888

    /** Colour format to request from the decoder: NV12, then I420, then Flexible. */
    fun preferredDecoderFormat(supported: Set<Int>): Int = when {
        CF_NV12 in supported -> CF_NV12
        CF_I420 in supported -> CF_I420
        else -> CF_FLEXIBLE
    }

    /** One pixel, Y/U/V 8-bit, to opaque ARGB. */
    fun pixelToArgb(y: Int, u: Int, v: Int, spec: YuvColorSpec): Int {
        val cb = u - 128
        val cr = v - 128
        val r: Int
        val g: Int
        val b: Int
        if (spec.fullRange) {
            val yy = (y shl 10) + 512          // +512: round to nearest on the shift
            if (spec.bt709) {
                r = (yy + 1613 * cr) shr 10
                g = (yy - 192 * cb - 479 * cr) shr 10
                b = (yy + 1900 * cb) shr 10
            } else {
                r = (yy + 1436 * cr) shr 10
                g = (yy - 352 * cb - 731 * cr) shr 10
                b = (yy + 1814 * cb) shr 10
            }
        } else {
            val yy = 1192 * (y - 16) + 512     // +512: round to nearest on the shift
            if (spec.bt709) {
                r = (yy + 1836 * cr) shr 10
                g = (yy - 218 * cb - 546 * cr) shr 10
                b = (yy + 2163 * cb) shr 10
            } else {
                r = (yy + 1634 * cr) shr 10
                g = (yy - 401 * cb - 833 * cr) shr 10
                b = (yy + 2066 * cb) shr 10
            }
        }
        return (0xFF shl 24) or (clamp(r) shl 16) or (clamp(g) shl 8) or clamp(b)
    }

    /** K4: a stride or slice height of zero or less is missing; the frame size stands in for it. */
    fun frameLayout(width: Int, height: Int, stride: Int, sliceHeight: Int): Pair<Int, Int> =
        (if (stride > 0) stride else width) to (if (sliceHeight > 0) sliceHeight else height)

    /**
     * K7: converts the visible [width]x[height] area of a YUV_420_888 Image, given as three planes (bytes from each plane start, with
     * its row and pixel stride). Each sample is read at row * rowStride + column * pixelStride; the crop is in frame coordinates.
     * Returns null when a plane is too short for the last sample the visible area reads.
     */
    fun planesToArgb(
        y: YuvPlane,
        u: YuvPlane,
        v: YuvPlane,
        width: Int,
        height: Int,
        cropLeft: Int,
        cropTop: Int,
        spec: YuvColorSpec,
    ): IntArray? {
        if (width <= 0 || height <= 0 || cropLeft < 0 || cropTop < 0) return null
        for (p in listOf(y, u, v)) if (p.rowStride <= 0 || p.pixelStride <= 0) return null
        val lastRow = cropTop + height - 1
        val lastCol = cropLeft + width - 1
        val lastCRow = lastRow / 2
        val lastCCol = lastCol / 2
        fun need(p: YuvPlane, row: Int, col: Int): Int = row * p.rowStride + col * p.pixelStride + 1
        if (y.bytes.size < need(y, lastRow, lastCol)) return null
        if (u.bytes.size < need(u, lastCRow, lastCCol)) return null
        if (v.bytes.size < need(v, lastCRow, lastCCol)) return null
        val out = IntArray(width * height)
        for (row in 0 until height) {
            val sy = cropTop + row
            for (col in 0 until width) {
                val sx = cropLeft + col
                val yy = y.bytes[sy * y.rowStride + sx * y.pixelStride].toInt() and 0xFF
                val cr = sy / 2
                val cc = sx / 2
                val uu = u.bytes[cr * u.rowStride + cc * u.pixelStride].toInt() and 0xFF
                val vv = v.bytes[cr * v.rowStride + cc * v.pixelStride].toInt() and 0xFF
                out[row * width + col] = pixelToArgb(yy, uu, vv, spec)
            }
        }
        return out
    }

    /**
     * Converts the visible [width]x[height] area starting at ([cropLeft], [cropTop]) of a decoder output buffer. [stride] and
     * [sliceHeight] come from the output format (the caller uses the frame size when a key is missing). Returns null when the
     * format is not NV12 or I420, the geometry is inconsistent, or the buffer [len] is shorter than the layout needs.
     */
    fun toArgb(
        src: ByteArray,
        len: Int,
        colorFormat: Int,
        width: Int,
        height: Int,
        stride: Int,
        sliceHeight: Int,
        cropLeft: Int,
        cropTop: Int,
        spec: YuvColorSpec,
    ): IntArray? {
        val semiPlanar = when (colorFormat) {
            CF_NV12 -> true
            CF_I420 -> false
            else -> return null
        }
        if (width <= 0 || height <= 0 || cropLeft < 0 || cropTop < 0) return null
        if (stride < cropLeft + width || sliceHeight < cropTop + height) return null
        val chromaRows = (sliceHeight + 1) / 2
        val uvOffset = stride * sliceHeight
        // K4: the buffer must hold the last byte the visible area reads, not the padding after the last row.
        val lastChromaRow = (cropTop + height - 1) / 2
        val lastChromaCol = (cropLeft + width - 1) / 2
        val needed = if (semiPlanar) {
            // Interleaved U,V: the V byte of the last chroma pair is the last one read.
            uvOffset + lastChromaRow * stride + lastChromaCol * 2 + 2
        } else {
            val chromaStride = stride / 2
            val vStart = uvOffset + chromaStride * chromaRows
            maxOf(
                uvOffset + lastChromaRow * chromaStride + lastChromaCol + 1,
                vStart + lastChromaRow * chromaStride + lastChromaCol + 1,
            )
        }
        if (len < needed || len > src.size) return null
        val out = IntArray(width * height)
        val chromaStride = if (semiPlanar) stride else stride / 2
        val vPlane = uvOffset + chromaStride * chromaRows
        for (row in 0 until height) {
            val sy = cropTop + row
            for (col in 0 until width) {
                val sx = cropLeft + col
                val y = src[sy * stride + sx].toInt() and 0xFF
                val cRow = sy / 2
                val cCol = sx / 2
                val u: Int
                val v: Int
                if (semiPlanar) {
                    val at = uvOffset + cRow * chromaStride + cCol * 2
                    u = src[at].toInt() and 0xFF
                    v = src[at + 1].toInt() and 0xFF
                } else {
                    val at = cRow * chromaStride + cCol
                    u = src[uvOffset + at].toInt() and 0xFF
                    v = src[vPlane + at].toInt() and 0xFF
                }
                out[row * width + col] = pixelToArgb(y, u, v, spec)
            }
        }
        return out
    }

    private fun clamp(x: Int): Int = if (x < 0) 0 else if (x > 255) 255 else x
}

/** One plane of a YUV_420_888 Image: the bytes from the plane start, with its row and pixel stride. */
internal data class YuvPlane(val bytes: ByteArray, val rowStride: Int, val pixelStride: Int)
