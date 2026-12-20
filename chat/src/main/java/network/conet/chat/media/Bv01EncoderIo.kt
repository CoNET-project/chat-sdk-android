package network.conet.chat.media

import java.nio.ByteBuffer

/**
 * Where one plane of a raw frame lives in an encoder input buffer. The sample at (row, column) is the byte at
 * [base] + row * [rowStride] + column * [pixelStride]. Two planes may share one buffer (interleaved chroma).
 */
internal class EncoderPlane(val buffer: ByteBuffer, val base: Int, val rowStride: Int, val pixelStride: Int)

/** The three planes of a raw frame and the number of bytes to queue for this layout, counted from the start of the buffer. */
internal class EncoderByteLayout(val y: EncoderPlane, val u: EncoderPlane, val v: EncoderPlane, val sizeBytes: Int)

/**
 * Writes an I420 frame into the layout the encoder reports. Pure java.nio, no platform classes. A layout that is unknown or does
 * not fit throws [IllegalArgumentException] before anything is written: it is an encode failure, never a guess.
 */
internal object EncoderInput {
    /**
     * A plane of a YUV_420_888 Image. [buffer] starts at the first sample of the plane (its position), and the visible area starts at
     * ([left], [top]) in samples of this plane.
     */
    fun imagePlane(buffer: ByteBuffer, rowStride: Int, pixelStride: Int, left: Int, top: Int): EncoderPlane {
        require(left >= 0 && top >= 0) { "crop $left,$top" }
        return EncoderPlane(buffer, buffer.position() + top * rowStride + left * pixelStride, rowStride, pixelStride)
    }

    /**
     * The layout of a plain byte buffer, for a codec that offers no Image. Only I420 and NV12 are known. A [stride] or [sliceHeight]
     * of zero means the format does not report one, and the frame size stands in for it.
     */
    fun byteLayout(buffer: ByteBuffer, colorFormat: Int, width: Int, height: Int, stride: Int, sliceHeight: Int): EncoderByteLayout {
        val rowBytes = if (stride == 0) width else stride
        val rows = if (sliceHeight == 0) height else sliceHeight
        require(rowBytes >= width && rows >= height) { "stride $rowBytes slice $rows for ${width}x$height" }
        val chroma = rowBytes * rows
        val chromaRows = (rows + 1) / 2
        val y = EncoderPlane(buffer, 0, rowBytes, 1)
        val u: EncoderPlane
        val v: EncoderPlane
        val end: Int
        when (colorFormat) {
            YuvConvert.CF_NV12 -> {
                u = EncoderPlane(buffer, chroma, rowBytes, 2)
                v = EncoderPlane(buffer, chroma + 1, rowBytes, 2)
                end = chroma + rowBytes * chromaRows
            }
            YuvConvert.CF_I420 -> {
                // Vendors differ on the chroma stride and the V offset of an odd stride or slice height.
                require(rowBytes % 2 == 0 && rows % 2 == 0) { "odd planar layout $rowBytes x $rows" }
                val half = rowBytes / 2
                u = EncoderPlane(buffer, chroma, half, 1)
                v = EncoderPlane(buffer, chroma + half * chromaRows, half, 1)
                end = chroma + 2 * half * chromaRows
            }
            else -> throw IllegalArgumentException("input color format $colorFormat")
        }
        // Padding after the last row may be missing from the buffer; the samples themselves are checked by [writeI420].
        return EncoderByteLayout(y, u, v, minOf(end, buffer.capacity()))
    }

    /** Copies [i420] (tightly packed Y, U, V) into the three planes. Touches only the bytes of the samples, never the bytes between them. */
    fun writeI420(i420: ByteArray, width: Int, height: Int, y: EncoderPlane, u: EncoderPlane, v: EncoderPlane) {
        require(width > 0 && height > 0 && width % 2 == 0 && height % 2 == 0) { "size ${width}x$height" }
        val ySize = width * height
        val cSize = ySize / 4
        require(i420.size >= ySize + 2 * cSize) { "i420 too short" }
        requireFits(y, width, height)
        requireFits(u, width / 2, height / 2)
        requireFits(v, width / 2, height / 2)
        writePlane(i420, 0, width, height, y)
        writePlane(i420, ySize, width / 2, height / 2, u)
        writePlane(i420, ySize + cSize, width / 2, height / 2, v)
    }

    /** The last row may end at its last sample, so the limit is compared with that sample and not with a whole row. */
    private fun requireFits(p: EncoderPlane, cols: Int, rows: Int) {
        require(p.base >= 0 && p.pixelStride > 0 && p.rowStride > (cols - 1) * p.pixelStride) { "plane stride ${p.rowStride}/${p.pixelStride}" }
        val last = p.base.toLong() + (rows - 1).toLong() * p.rowStride + (cols - 1).toLong() * p.pixelStride
        require(last < p.buffer.limit()) { "plane needs byte $last of ${p.buffer.limit()}" }
    }

    private fun writePlane(src: ByteArray, offset: Int, cols: Int, rows: Int, p: EncoderPlane) {
        val dst = p.buffer.duplicate()
        for (row in 0 until rows) {
            val from = offset + row * cols
            val at = p.base + row * p.rowStride
            if (p.pixelStride == 1) {
                dst.position(at)
                dst.put(src, from, cols)
            } else {
                for (col in 0 until cols) dst.put(at + col * p.pixelStride, src[from + col])
            }
        }
    }
}

/**
 * Presentation times of one encoder instance. The first frame is 0 and later frames are (captureMs - base) * 1000. When the capture clock
 * stands still or steps back, the frame is placed one nominal frame after the previous one and the base moves with it, so the times
 * stay strictly increasing and keep the real frame spacing afterwards.
 */
internal class EncoderClock(fps: Int) {
    private class Entry(val ptsUs: Long, val captureMs: Long)

    private val stepMs: Long = maxOf(1L, 1000L / maxOf(1, fps))
    private val entries = ArrayDeque<Entry>()
    private var baseMs = 0L
    private var lastMs = -1L

    /** Starts over for a new encoder. */
    fun reset() {
        entries.clear()
        lastMs = -1L
    }

    /** The presentation time of the frame captured at [captureMs]. */
    fun next(captureMs: Long): Long {
        if (lastMs < 0L) baseMs = captureMs
        else if (captureMs - baseMs <= lastMs) baseMs = captureMs - lastMs - stepMs
        lastMs = captureMs - baseMs
        if (entries.size == MAX_ENTRIES) entries.removeFirst()
        entries.addLast(Entry(lastMs * 1000L, captureMs))
        return lastMs * 1000L
    }

    /**
     * The capture time of the frame an encoded unit belongs to, which may be an earlier frame than the last one submitted. Units arrive in
     * presentation order, so older entries are forgotten. A time that was never issued maps to the frame just before it.
     */
    fun captureMsOf(ptsUs: Long): Long {
        while (entries.size > 1 && entries[1].ptsUs <= ptsUs) entries.removeFirst()
        return entries.first().captureMs
    }

    private companion object {
        /** Frames an encoder may hold back; far above what a real-time encoder does. */
        const val MAX_ENTRIES = 64
    }
}

/** Result of asking the encoder for one output buffer. */
internal sealed class EncoderPoll {
    /** Nothing became ready within the timeout. */
    object Empty : EncoderPoll()

    /** A buffer or notice that carries no frame: format change or codec config. */
    object NoFrame : EncoderPoll()

    class Frame(val unit: EncodedUnit) : EncoderPoll()
}

/** Collects encoder output after one frame was submitted. */
internal object EncoderDrain {
    /** Total time spent waiting for the output of the frame just submitted. */
    const val BUDGET_US: Long = 20_000L

    /**
     * Takes the frames that are ready. With [awaitPtsUs] set, waits for the frame of that time, for at most [BUDGET_US] in total on the
     * monotonic clock [nowNs]; format changes, codec config and late frames neither end nor extend the wait. After that frame, when the
     * budget is spent, or when nothing was submitted ([awaitPtsUs] null), only buffers that are ready at once are taken.
     */
    fun collect(awaitPtsUs: Long?, nowNs: () -> Long, poll: (timeoutUs: Long) -> EncoderPoll): List<EncodedUnit> {
        val out = ArrayList<EncodedUnit>()
        val startNs = nowNs()
        var waiting = awaitPtsUs != null
        while (true) {
            val timeoutUs = if (waiting) maxOf(0L, BUDGET_US - (nowNs() - startNs) / 1000L) else 0L
            when (val p = poll(timeoutUs)) {
                is EncoderPoll.Empty -> return out
                is EncoderPoll.NoFrame -> Unit
                is EncoderPoll.Frame -> {
                    out.add(p.unit)
                    if (awaitPtsUs != null && p.unit.ptsUs >= awaitPtsUs) waiting = false
                }
            }
        }
    }
}
