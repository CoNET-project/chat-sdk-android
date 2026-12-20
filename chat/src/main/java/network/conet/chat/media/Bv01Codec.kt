package network.conet.chat.media

import android.graphics.ImageFormat
import android.media.Image
import android.media.MediaCodec
import android.media.MediaCodecInfo
import android.media.MediaCodecList
import android.media.MediaFormat
import android.os.Build
import android.os.Bundle
import java.nio.ByteBuffer

/** Encoded video unit. [annexB] holds start-code NAL units with SPS and PPS inline on H.264 keyframes. */
internal class EncodedUnit(val annexB: ByteArray, val keyframe: Boolean, val ptsUs: Long)

/** Frame encoder: [VideoEncoder] is the MediaCodec implementation. */
internal interface FrameEncoder {
    fun encode(i420: ByteArray, ptsUs: Long, forceKeyframe: Boolean): List<EncodedUnit>
    fun release()
}

/** Frame decoder: [VideoDecoder] is the MediaCodec implementation. */
internal interface FrameDecoder {
    fun decode(payload: ByteArray, ptsUs: Long): Boolean
    fun release()
}

/**
 * MediaCodec encoder for the BV01 send path. H.264 is Constrained Baseline with no B-frames and inline SPS/PPS on
 * keyframes; VP8 is the secondary codec. [softwareOnly] reports whether the selected codec is a software
 * implementation, which the interop meta file records.
 *
 * Parameters come from [Bv01EncoderParams] (iOS 134 values). If the configuration is refused, the codec is reset and
 * configured again with the configuration used before 0.2.55, so a refused setting never leaves the call without video.
 *
 * The flexible colour format does not say how the planes are laid out, so each frame is written through the planes of the input Image.
 */
internal class VideoEncoder(mime: String, private val width: Int, private val height: Int, fps: Int, bitrateBps: Int, keyIntervalSec: Int = 2) : FrameEncoder {
    private val codec: MediaCodec = MediaCodec.createEncoderByType(mime)
    private var configNal: ByteArray? = null
    val codecName: String = codec.codecInfo.name
    val softwareOnly: Boolean = Build.VERSION.SDK_INT >= 29 && codec.codecInfo.isSoftwareOnly

    init {
        val isH264 = mime == Bv01.mimeFor(Bv01.CODEC_H264)
        val primary = Bv01EncoderParams.h264(bitrateBps, Build.VERSION.SDK_INT).copy(keyIntervalSec = keyIntervalSec)
        val wanted = if (isH264) primary else primary.copy(profile = null, level = null, maxBFrames = null)
        try {
            configureAndStart(mime, width, height, fps, wanted)
        } catch (e: IllegalArgumentException) {
            codec.reset()
            configureAndStart(mime, width, height, fps, Bv01EncoderParams.legacy(bitrateBps).copy(keyIntervalSec = keyIntervalSec))
        } catch (e: IllegalStateException) {
            codec.reset()
            configureAndStart(mime, width, height, fps, Bv01EncoderParams.legacy(bitrateBps).copy(keyIntervalSec = keyIntervalSec))
        }
    }

    private fun configureAndStart(mime: String, width: Int, height: Int, fps: Int, p: Bv01EncoderParams) {
        val format = MediaFormat.createVideoFormat(mime, width, height)
        format.setInteger(MediaFormat.KEY_COLOR_FORMAT, MediaCodecInfo.CodecCapabilities.COLOR_FormatYUV420Flexible)
        format.setInteger(MediaFormat.KEY_FRAME_RATE, fps)
        format.setInteger(MediaFormat.KEY_BIT_RATE, p.bitrateBps)
        format.setInteger(MediaFormat.KEY_BITRATE_MODE, p.bitrateMode)
        format.setInteger(MediaFormat.KEY_I_FRAME_INTERVAL, p.keyIntervalSec)
        p.profile?.let { format.setInteger(MediaFormat.KEY_PROFILE, it) }
        p.level?.let { format.setInteger(MediaFormat.KEY_LEVEL, it) }
        p.maxBFrames?.let { format.setInteger("max-bframes", it) }
        if (p.realtime) format.setInteger(MediaFormat.KEY_PRIORITY, 0)
        if (p.lowLatency) format.setInteger(MediaFormat.KEY_LOW_LATENCY, 1)
        // No "prepend-sps-pps-to-idr-frames" key: some encoders refuse it (configure fails). The drain path below
        // caches the codec-config NAL and prepends it to every keyframe that lacks SPS, so the output is the same.
        codec.configure(format, null, null, MediaCodec.CONFIGURE_FLAG_ENCODE)
        codec.start()
    }

    override fun encode(i420: ByteArray, ptsUs: Long, forceKeyframe: Boolean): List<EncodedUnit> {
        if (forceKeyframe) {
            val params = Bundle()
            params.putInt(MediaCodec.PARAMETER_KEY_REQUEST_SYNC_FRAME, 0)
            codec.setParameters(params)
        }
        val inIdx = codec.dequeueInputBuffer(TIMEOUT_US)
        if (inIdx < 0) return drain(null)
        codec.queueInputBuffer(inIdx, 0, fillInput(inIdx, i420), ptsUs, 0)
        return drain(ptsUs)
    }

    /** Writes the frame in the codec's own layout and returns the number of bytes to queue. An unknown layout throws. */
    private fun fillInput(index: Int, i420: ByteArray): Int {
        // Asking for the Image invalidates the byte buffer of this index and the other way round, so the capacity is read first.
        val capacity = codec.getInputBuffer(index)!!.capacity()
        val image = codec.getInputImage(index)
        if (image != null) {
            fillImage(image, i420)
            // The Image does not tell where its planes lie in the buffer; the whole buffer always covers them.
            return capacity
        }
        val buf: ByteBuffer = codec.getInputBuffer(index)!!
        buf.clear()
        val fmt = codec.inputFormat
        val layout = EncoderInput.byteLayout(
            buf, intOr(fmt, "color-format", -1), width, height, intOr(fmt, "stride", 0), intOr(fmt, "slice-height", 0),
        )
        EncoderInput.writeI420(i420, width, height, layout.y, layout.u, layout.v)
        return layout.sizeBytes
    }

    private fun fillImage(image: Image, i420: ByteArray) {
        val planes = image.planes
        require(image.format == ImageFormat.YUV_420_888 && planes.size == 3) { "input image format ${image.format}" }
        val crop = image.cropRect
        require(crop.width() >= width && crop.height() >= height) { "input image crop $crop" }
        require(crop.left % 2 == 0 && crop.top % 2 == 0) { "input image crop $crop" }
        fun plane(i: Int, shift: Int): EncoderPlane =
            EncoderInput.imagePlane(planes[i].buffer, planes[i].rowStride, planes[i].pixelStride, crop.left shr shift, crop.top shr shift)
        EncoderInput.writeI420(i420, width, height, plane(0, 0), plane(1, 1), plane(2, 1))
    }

    private fun intOr(fmt: MediaFormat, key: String, default: Int): Int = if (fmt.containsKey(key)) fmt.getInteger(key) else default

    override fun release() {
        runCatching { codec.stop() }
        codec.release()
    }

    /** [awaitPtsUs] is the time of the frame just queued, or null when no input buffer was free. */
    private fun drain(awaitPtsUs: Long?): List<EncodedUnit> {
        val info = MediaCodec.BufferInfo()
        return EncoderDrain.collect(awaitPtsUs, System::nanoTime) { timeoutUs -> poll(info, timeoutUs) }
    }

    private fun poll(info: MediaCodec.BufferInfo, timeoutUs: Long): EncoderPoll {
        val idx = codec.dequeueOutputBuffer(info, timeoutUs)
        if (idx == MediaCodec.INFO_TRY_AGAIN_LATER) return EncoderPoll.Empty
        if (idx < 0) return EncoderPoll.NoFrame
        val buf = codec.getOutputBuffer(idx)!!
        val bytes = ByteArray(info.size)
        buf.position(info.offset)
        buf.get(bytes)
        codec.releaseOutputBuffer(idx, false)
        if ((info.flags and MediaCodec.BUFFER_FLAG_CODEC_CONFIG) != 0) {
            configNal = bytes
            return EncoderPoll.NoFrame
        }
        if (bytes.isEmpty()) return EncoderPoll.NoFrame
        val keyframe = (info.flags and MediaCodec.BUFFER_FLAG_KEY_FRAME) != 0
        val config = configNal
        val unit = if (keyframe && config != null && !hasSps(bytes)) config + bytes else bytes
        return EncoderPoll.Frame(EncodedUnit(unit, keyframe, info.presentationTimeUs))
    }

    private fun hasSps(annexB: ByteArray): Boolean {
        var i = 0
        while (i + 3 < annexB.size) {
            if (annexB[i].toInt() == 0 && annexB[i + 1].toInt() == 0) {
                val nal = when {
                    annexB[i + 2].toInt() == 1 -> i + 3
                    annexB[i + 2].toInt() == 0 && annexB[i + 3].toInt() == 1 -> i + 4
                    else -> -1
                }
                if (nal in annexB.indices && (annexB[nal].toInt() and 0x1F) == 7) return true
            }
            i++
        }
        return false
    }

    private companion object {
        const val TIMEOUT_US = 10_000L
    }
}

/**
 * MediaCodec decoder for the BV01 receive path (plan V1). No ImageReader and no output surface: the decoder returns
 * byte buffers, read with the stride, slice height and crop of the output format, and converted to ARGB by [YuvConvert]
 * (range and matrix from the format). Output buffers are released in a finally block. [decode] and [release] are
 * serialised, so a release that races a decode never touches a released codec, and release can be called again.
 */
internal class VideoDecoder(
    mime: String,
    private val width: Int,
    private val height: Int,
    private val onImage: (argb: IntArray, width: Int, height: Int) -> Unit,
) : FrameDecoder {
    private val lock = Any()
    private var released = false
    private val codec: MediaCodec = MediaCodec.createDecoderByType(mime)
    val codecName: String = codec.codecInfo.name
    private var outputFormat: MediaFormat? = null
    private var scratch = ByteArray(0)

    init {
        // K6: a codec that fails while it is being set up is released before the exception leaves the constructor.
        try {
            val supported = codec.codecInfo.getCapabilitiesForType(mime).colorFormats.toSet()
            val format = MediaFormat.createVideoFormat(mime, width, height)
            format.setInteger(MediaFormat.KEY_COLOR_FORMAT, YuvConvert.preferredDecoderFormat(supported))
            try {
                codec.configure(format, null, null, 0)
            } catch (e: IllegalArgumentException) {
                // A decoder that refuses the requested colour format keeps its own output format.
                codec.reset()
                codec.configure(MediaFormat.createVideoFormat(mime, width, height), null, null, 0)
            }
            codec.start()
        } catch (t: Throwable) {
            runCatching { codec.release() }
            throw t
        }
    }

    override fun decode(payload: ByteArray, ptsUs: Long): Boolean = synchronized(lock) {
        if (released) return false
        var inIdx = codec.dequeueInputBuffer(TIMEOUT_US)
        var ok = true
        if (inIdx < 0) {
            // K7: no input buffer yet: take the outputs already waiting, then ask once more; still none is a failure.
            ok = drainOutputs()
            inIdx = codec.dequeueInputBuffer(TIMEOUT_US)
            if (inIdx < 0) return false
        }
        val buf = codec.getInputBuffer(inIdx) ?: return false
        if (payload.size > buf.capacity()) {
            codec.queueInputBuffer(inIdx, 0, 0, ptsUs, 0)
            return false
        }
        buf.clear()
        buf.put(payload)
        codec.queueInputBuffer(inIdx, 0, payload.size, ptsUs, 0)
        val tail = drainOutputs()
        ok && tail
    }

    /** Takes every output buffer that is ready. False when one of them cannot be converted. */
    private fun drainOutputs(): Boolean {
        var ok = true
        val info = MediaCodec.BufferInfo()
        while (true) {
            val out = codec.dequeueOutputBuffer(info, 0)
            if (out == MediaCodec.INFO_TRY_AGAIN_LATER) break
            if (out == MediaCodec.INFO_OUTPUT_FORMAT_CHANGED) {
                outputFormat = codec.outputFormat
                continue
            }
            if (out < 0) continue
            try {
                if (!deliver(out, info)) ok = false
            } finally {
                codec.releaseOutputBuffer(out, false)
            }
        }
        return ok
    }

    override fun release() {
        synchronized(lock) {
            if (released) return
            released = true
            runCatching { codec.stop() }
            runCatching { codec.release() }
        }
    }

    /**
     * Converts one output buffer. False when it cannot be read: a decode failure. An empty buffer is skipped (K4). NV12 and I420
     * are read as bytes (V1); any other format (vendor or flexible) as YUV_420_888 planes from [MediaCodec.getOutputImage] (K7).
     */
    private fun deliver(index: Int, info: MediaCodec.BufferInfo): Boolean {
        if (info.size <= 0) return true
        val fmt = outputFormat ?: codec.outputFormat
        val colorFormat = intOr(fmt, "color-format", -1)
        return if (colorFormat == YuvConvert.CF_NV12 || colorFormat == YuvConvert.CF_I420) {
            deliverBytes(index, info, fmt, colorFormat)
        } else {
            deliverImage(index, fmt)
        }
    }

    private fun deliverBytes(index: Int, info: MediaCodec.BufferInfo, fmt: MediaFormat, colorFormat: Int): Boolean {
        val buf = codec.getOutputBuffer(index) ?: return false
        if (scratch.size < info.size) scratch = ByteArray(info.size)
        buf.position(info.offset)
        buf.get(scratch, 0, info.size)
        val w = intOr(fmt, "width", width)
        val h = intOr(fmt, "height", height)
        // K4: a missing, zero or negative stride or slice height is taken from the frame size.
        val (stride, slice) = YuvConvert.frameLayout(w, h, intOr(fmt, "stride", 0), intOr(fmt, "slice-height", 0))
        val cropLeft = intOr(fmt, "crop-left", 0)
        val cropTop = intOr(fmt, "crop-top", 0)
        val cropW = if (fmt.containsKey("crop-right")) fmt.getInteger("crop-right") - cropLeft + 1 else w
        val cropH = if (fmt.containsKey("crop-bottom")) fmt.getInteger("crop-bottom") - cropTop + 1 else h
        val spec = YuvColorSpec.from(optInt(fmt, "color-range"), optInt(fmt, "color-standard"))
        val argb = YuvConvert.toArgb(scratch, info.size, colorFormat, cropW, cropH, stride, slice, cropLeft, cropTop, spec) ?: return false
        deliverPicture(argb, cropW, cropH)
        return true
    }

    /** K7: reads the planes of the output Image (its own cropRect). The byte buffer of this index is not touched on this path. */
    private fun deliverImage(index: Int, fmt: MediaFormat): Boolean {
        val image = codec.getOutputImage(index) ?: return false
        try {
            val planes = image.planes
            if (planes.size < 3) return false
            val crop = image.cropRect
            val spec = YuvColorSpec.from(optInt(fmt, "color-range"), optInt(fmt, "color-standard"))
            val argb = YuvConvert.planesToArgb(
                planeOf(planes[0]), planeOf(planes[1]), planeOf(planes[2]),
                crop.width(), crop.height(), crop.left, crop.top, spec,
            ) ?: return false
            deliverPicture(argb, crop.width(), crop.height())
            return true
        } finally {
            image.close()
        }
    }

    private fun planeOf(p: Image.Plane): YuvPlane {
        val bb = p.buffer.duplicate()
        bb.rewind()
        val bytes = ByteArray(bb.remaining())
        bb.get(bytes)
        return YuvPlane(bytes, p.rowStride, p.pixelStride)
    }

    /** K6: a picture consumer that throws does not make the decoder bad, and the exception does not leave the receive thread. */
    private fun deliverPicture(argb: IntArray, w: Int, h: Int) {
        try {
            onImage(argb, w, h)
        } catch (e: Exception) {
            android.util.Log.w("BeamioVideoDecoder", "picture consumer failed")
        }
    }

    private fun intOr(fmt: MediaFormat, key: String, default: Int): Int = if (fmt.containsKey(key)) fmt.getInteger(key) else default

    private fun optInt(fmt: MediaFormat, key: String): Int? = if (fmt.containsKey(key)) fmt.getInteger(key) else null

    private companion object {
        const val TIMEOUT_US = 10_000L
    }
}

/** Codecs that have both an encoder and a decoder on this device (section 3A.4 advertisement gate). */
internal object VideoCaps {
    fun available(): Set<Int> {
        val infos = MediaCodecList(MediaCodecList.REGULAR_CODECS).codecInfos
        val out = HashSet<Int>()
        for (codec in listOf(Bv01.CODEC_H264, Bv01.CODEC_VP8)) {
            val mime = Bv01.mimeFor(codec) ?: continue
            val enc = infos.any { it.isEncoder && it.supportedTypes.any { t -> t.equals(mime, true) } }
            val dec = infos.any { !it.isEncoder && it.supportedTypes.any { t -> t.equals(mime, true) } }
            if (enc && dec) out.add(codec)
        }
        return out
    }
}
