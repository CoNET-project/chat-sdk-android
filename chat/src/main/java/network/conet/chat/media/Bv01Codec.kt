package network.conet.chat.media

import android.media.MediaCodec
import android.media.MediaCodecInfo
import android.media.MediaFormat
import android.os.Bundle
import android.view.Surface
import java.nio.ByteBuffer

/**
 * Encoded video unit ready for [Bv01.packetize]. [annexB] holds start-code NAL units, with SPS and PPS inline
 * on every keyframe (section 3A.2, H.264 Constrained Baseline avc1.42e01e, no B-frames).
 */
internal class EncodedUnit(val annexB: ByteArray, val keyframe: Boolean, val ptsUs: Long)

/**
 * MediaCodec H.264 encoder for the BV01 send path. Output is Constrained Baseline with no B-frames; the encoder
 * keeps the SPS/PPS config NAL units and places them ahead of each keyframe that lacks them.
 * Not verified on a device in this round (see the receipt).
 */
internal class H264Encoder(
    private val width: Int,
    private val height: Int,
    private val fps: Int,
    private val bitrateBps: Int,
    private val keyIntervalSec: Int = 2,
) {
    private val codec: MediaCodec = MediaCodec.createEncoderByType(Bv01.mimeFor(Bv01.CODEC_H264)!!)
    private var configNal: ByteArray? = null

    init {
        val format = MediaFormat.createVideoFormat(Bv01.mimeFor(Bv01.CODEC_H264)!!, width, height)
        format.setInteger(MediaFormat.KEY_COLOR_FORMAT, MediaCodecInfo.CodecCapabilities.COLOR_FormatYUV420Flexible)
        format.setInteger(MediaFormat.KEY_BIT_RATE, bitrateBps)
        format.setInteger(MediaFormat.KEY_FRAME_RATE, fps)
        format.setInteger(MediaFormat.KEY_I_FRAME_INTERVAL, keyIntervalSec)
        format.setInteger(MediaFormat.KEY_BITRATE_MODE, MediaCodecInfo.EncoderCapabilities.BITRATE_MODE_CBR)
        format.setInteger(MediaFormat.KEY_PROFILE, MediaCodecInfo.CodecProfileLevel.AVCProfileBaseline)
        format.setInteger("prepend-sps-pps-to-idr-frames", 1)
        codec.configure(format, null, null, MediaCodec.CONFIGURE_FLAG_ENCODE)
        codec.start()
    }

    /** Feeds one I420 frame and drains whatever is ready. [forceKeyframe] honours a PLI, at most once per interval. */
    fun encode(yuv420: ByteArray, ptsUs: Long, forceKeyframe: Boolean): List<EncodedUnit> {
        if (forceKeyframe) {
            val params = Bundle()
            params.putInt(MediaCodec.PARAMETER_KEY_REQUEST_SYNC_FRAME, 0)
            codec.setParameters(params)
        }
        val inIdx = codec.dequeueInputBuffer(TIMEOUT_US)
        if (inIdx >= 0) {
            val buf: ByteBuffer = codec.getInputBuffer(inIdx)!!
            buf.clear()
            buf.put(yuv420)
            codec.queueInputBuffer(inIdx, 0, yuv420.size, ptsUs, 0)
        }
        return drain()
    }

    fun release() {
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
        for (i in 0 until annexB.size - 4) {
            if (annexB[i].toInt() == 0 && annexB[i + 1].toInt() == 0) {
                val nal = if (annexB[i + 2].toInt() == 1) i + 3 else if (annexB[i + 2].toInt() == 0 &&
                    annexB[i + 3].toInt() == 1) i + 4 else -1
                if (nal in annexB.indices && (annexB[nal].toInt() and 0x1F) == 7) return true
            }
        }
        return false
    }

    private companion object {
        const val TIMEOUT_US = 10_000L
    }
}

/**
 * MediaCodec decoder for the BV01 receive path. Frames come from [Bv01DecodeGate], which admits a keyframe only
 * when it is complete and carries config. Output goes to [surface].
 * Not verified on a device in this round (see the receipt).
 */
internal class H264Decoder(private val width: Int, private val height: Int, private val surface: Surface) {
    private val codec: MediaCodec = MediaCodec.createDecoderByType(Bv01.mimeFor(Bv01.CODEC_H264)!!)

    init {
        val format = MediaFormat.createVideoFormat(Bv01.mimeFor(Bv01.CODEC_H264)!!, width, height)
        codec.configure(format, surface, null, 0)
        codec.start()
    }

    /** Queues one admitted access unit. Returns false when no input buffer was free, so the caller drops it. */
    fun decode(annexB: ByteArray, ptsUs: Long): Boolean {
        val inIdx = codec.dequeueInputBuffer(TIMEOUT_US)
        if (inIdx < 0) return false
        val buf = codec.getInputBuffer(inIdx)!!
        if (annexB.size > buf.capacity()) {
            codec.queueInputBuffer(inIdx, 0, 0, ptsUs, 0)
            return false
        }
        buf.clear()
        buf.put(annexB)
        codec.queueInputBuffer(inIdx, 0, annexB.size, ptsUs, 0)
        val info = MediaCodec.BufferInfo()
        while (true) {
            val out = codec.dequeueOutputBuffer(info, 0)
            if (out < 0) break
            codec.releaseOutputBuffer(out, true)
        }
        return true
    }

    fun release() {
        codec.stop()
        codec.release()
    }

    private companion object {
        const val TIMEOUT_US = 10_000L
    }
}
