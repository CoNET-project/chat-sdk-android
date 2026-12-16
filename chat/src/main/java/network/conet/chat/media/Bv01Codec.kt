package network.conet.chat.media

import android.graphics.ImageFormat
import android.media.Image
import android.media.ImageReader
import android.media.MediaCodec
import android.media.MediaCodecInfo
import android.media.MediaCodecList
import android.media.MediaFormat
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.HandlerThread
import android.view.Surface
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
 */
internal class VideoEncoder(mime: String, width: Int, height: Int, fps: Int, bitrateBps: Int, keyIntervalSec: Int = 2) : FrameEncoder {
    private val codec: MediaCodec = MediaCodec.createEncoderByType(mime)
    private var configNal: ByteArray? = null
    val codecName: String = codec.codecInfo.name
    val softwareOnly: Boolean = Build.VERSION.SDK_INT >= 29 && codec.codecInfo.isSoftwareOnly

    init {
        val format = MediaFormat.createVideoFormat(mime, width, height)
        format.setInteger(MediaFormat.KEY_COLOR_FORMAT, MediaCodecInfo.CodecCapabilities.COLOR_FormatYUV420Flexible)
        format.setInteger(MediaFormat.KEY_BIT_RATE, bitrateBps)
        format.setInteger(MediaFormat.KEY_FRAME_RATE, fps)
        format.setInteger(MediaFormat.KEY_I_FRAME_INTERVAL, keyIntervalSec)
        format.setInteger(MediaFormat.KEY_BITRATE_MODE, MediaCodecInfo.EncoderCapabilities.BITRATE_MODE_CBR)
        if (mime == Bv01.mimeFor(Bv01.CODEC_H264)) {
            format.setInteger(MediaFormat.KEY_PROFILE, MediaCodecInfo.CodecProfileLevel.AVCProfileBaseline)
            // No "prepend-sps-pps-to-idr-frames" key: some encoders refuse it (configure fails). The drain path below
            // caches the codec-config NAL and prepends it to every keyframe that lacks SPS, so the output is the same.
        }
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
        if (inIdx >= 0) {
            val buf: ByteBuffer = codec.getInputBuffer(inIdx)!!
            buf.clear()
            buf.put(i420)
            codec.queueInputBuffer(inIdx, 0, i420.size, ptsUs, 0)
        }
        return drain()
    }

    override fun release() {
        codec.stop()
        codec.release()
    }

    private fun drain(): List<EncodedUnit> {
        val out = ArrayList<EncodedUnit>()
        val info = MediaCodec.BufferInfo()
        while (true) {
            val idx = codec.dequeueOutputBuffer(info, 0)
            if (idx < 0) break
            val buf = codec.getOutputBuffer(idx)!!
            val bytes = ByteArray(info.size)
            buf.position(info.offset)
            buf.get(bytes)
            codec.releaseOutputBuffer(idx, false)
            if ((info.flags and MediaCodec.BUFFER_FLAG_CODEC_CONFIG) != 0) {
                configNal = bytes
                continue
            }
            val keyframe = (info.flags and MediaCodec.BUFFER_FLAG_KEY_FRAME) != 0
            val config = configNal
            val unit = if (keyframe && config != null && !hasSps(bytes)) config + bytes else bytes
            out.add(EncodedUnit(unit, keyframe, info.presentationTimeUs))
        }
        return out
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
 * MediaCodec decoder for the BV01 receive path. Output frames are delivered as ARGB through [onImage] on the
 * decoder's own image thread. The decoder renders into an [ImageReader] surface owned here, so the shell
 * needs no view.
 */
internal class VideoDecoder(
    mime: String,
    private val width: Int,
    private val height: Int,
    private val onImage: (argb: IntArray, width: Int, height: Int) -> Unit,
) : FrameDecoder {
    private val thread = HandlerThread("bv01-decode").apply { start() }
    private val reader = ImageReader.newInstance(width, height, ImageFormat.YUV_420_888, 4)
    @Volatile private var released = false
    private val codec: MediaCodec = MediaCodec.createDecoderByType(mime)
    val codecName: String = codec.codecInfo.name

    init {
        reader.setOnImageAvailableListener({ r ->
            if (released) return@setOnImageAvailableListener
            val image: Image? = r.acquireLatestImage()
            if (image != null) {
                try {
                    onImage(yuvToArgb(image), image.width, image.height)
                } finally {
                    image.close()
                }
            }
        }, Handler(thread.looper))
        val format = MediaFormat.createVideoFormat(mime, width, height)
        codec.configure(format, reader.surface, null, 0)
        codec.start()
    }

    override fun decode(payload: ByteArray, ptsUs: Long): Boolean {
        val inIdx = codec.dequeueInputBuffer(TIMEOUT_US)
        if (inIdx < 0) return false
        val buf = codec.getInputBuffer(inIdx)!!
        if (payload.size > buf.capacity()) {
            codec.queueInputBuffer(inIdx, 0, 0, ptsUs, 0)
            return false
        }
        buf.clear()
        buf.put(payload)
        codec.queueInputBuffer(inIdx, 0, payload.size, ptsUs, 0)
        val info = MediaCodec.BufferInfo()
        while (true) {
            val out = codec.dequeueOutputBuffer(info, 0)
            if (out < 0) break
            codec.releaseOutputBuffer(out, true)
        }
        return true
    }

    override fun release() {
        released = true
        codec.stop()
        codec.release()
        // Let an image conversion already in flight finish before the reader and its image buffers are closed.
        thread.quitSafely()
        thread.join(2_000L)
        reader.close()
    }

    private fun yuvToArgb(image: Image): IntArray {
        val w = image.width
        val h = image.height
        val y = image.planes[0]
        val u = image.planes[1]
        val v = image.planes[2]
        val out = IntArray(w * h)
        val yb = y.buffer
        val ub = u.buffer
        val vb = v.buffer
        for (row in 0 until h) {
            for (col in 0 until w) {
                val yy = yb.get(row * y.rowStride + col * y.pixelStride).toInt() and 0xFF
                val uvRow = row / 2
                val uvCol = col / 2
                val uu = (ub.get(uvRow * u.rowStride + uvCol * u.pixelStride).toInt() and 0xFF) - 128
                val vv = (vb.get(uvRow * v.rowStride + uvCol * v.pixelStride).toInt() and 0xFF) - 128
                val r = clamp(yy + ((1436 * vv) shr 10))
                val g = clamp(yy - ((352 * uu + 731 * vv) shr 10))
                val b = clamp(yy + ((1814 * uu) shr 10))
                out[row * w + col] = (0xFF shl 24) or (r shl 16) or (g shl 8) or b
            }
        }
        return out
    }

    private fun clamp(x: Int): Int = if (x < 0) 0 else if (x > 255) 255 else x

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
