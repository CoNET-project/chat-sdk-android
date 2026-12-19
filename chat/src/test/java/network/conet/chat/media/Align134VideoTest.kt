package network.conet.chat.media

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** Red tests for the iOS 134 alignment of the video path (plan items V1 to V4, V6, V7, V9). */
private fun keyFrame(size: Int): ByteArray {
    val head = byteArrayOf(0, 0, 0, 1, 0x67, 0x42, 0x00, 0x16, 0, 0, 0, 1, 0x68, 0xCE.toByte(), 0x3C, 0x80.toByte())
    return ByteArray(maxOf(size, head.size)) { if (it < head.size) head[it] else (1 + it % 200).toByte() }
}

class Align134VideoTest {
    private class Enc(private val keyBytes: Int, private val deltaBytes: Int, val forced: MutableList<Boolean>) : FrameEncoder {
        override fun encode(i420: ByteArray, ptsUs: Long, forceKeyframe: Boolean): List<EncodedUnit> {
            forced.add(forceKeyframe)
            val key = forceKeyframe || forced.size == 1
            val body = if (key) keyFrame(keyBytes) else ByteArray(deltaBytes) { (it % 251).toByte() }
            return listOf(EncodedUnit(body, key, ptsUs))
        }
        override fun release() {}
    }

    /** Decoder that answers from a script (true or false per call). */
    private class Scripted(private val results: ArrayDeque<Boolean>, val log: MutableList<ByteArray>) : FrameDecoder {
        override fun decode(payload: ByteArray, ptsUs: Long): Boolean {
            log.add(payload)
            return results.removeFirstOrNull() ?: true
        }
        override fun release() {}
    }

    // V2: long-edge ladder keeps the aspect ratio, even sizes, never upscales.
    @Test fun targetKeepsPortraitAndLandscapeAspectOnLongEdge() {
        assertEquals(480 to 640, VideoFrames.target(480, 640, 640))
        assertEquals(480 to 360, VideoFrames.target(640, 480, 480))
        assertEquals(320 to 240, VideoFrames.target(640, 480, 320))
        assertEquals(360 to 480, VideoFrames.target(480, 640, 480))
        assertEquals(320 to 240, VideoFrames.target(320, 240, 640))   // no upscale
        assertEquals(320 to 240, VideoFrames.target(641, 481, 320))
    }

    @Test fun portraitInputIsEncodedAsPortrait() {
        val sizes = ArrayList<Pair<Int, Int>>()
        val sender = Bv01VideoSender(
            codec = Bv01.CODEC_H264, fps = 15, bitrateBps = 400_000, maxEdge = 640,
            encoderFactory = { _, _, _, _, _ -> Enc(2_000, 500, ArrayList()) },
            onFrame = { _, _, w, h -> sizes.add(w to h) },
        )
        sender.submitI420(ByteArray(480 * 640 * 3 / 2), 480, 640, 0L)
        assertEquals(480 to 640, sizes.single())
    }

    // V3: bilinear, not nearest neighbour. A 4x4 luma ramp 0,60,120,180 scaled to 2 wide samples the midpoints.
    @Test fun scaleI420IsBilinearOnLumaAndChroma() {
        val src = ByteArray(4 * 4 + 2 * 2 * 2)
        for (y in 0 until 4) for (x in 0 until 4) src[y * 4 + x] = (x * 60).toByte()
        // chroma U plane 2x2: columns 0 and 100; V plane 2x2 constant 200
        val uOff = 16
        val vOff = 20
        src[uOff] = 0; src[uOff + 1] = 100; src[uOff + 2] = 0; src[uOff + 3] = 100
        for (i in 0 until 4) src[vOff + i] = 200.toByte()
        val out = VideoFrames.scaleI420(src, 4, 4, 2, 2)
        assertEquals(30, out[0].toInt() and 0xFF)     // (0 + 60) / 2, nearest neighbour would give 0
        assertEquals(150, out[1].toInt() and 0xFF)    // (120 + 180) / 2, nearest neighbour would give 120
        assertEquals(50, out[4].toInt() and 0xFF)     // U: (0 + 100) / 2
        assertEquals(200, out[5].toInt() and 0xFF)    // V constant stays constant
    }

    // V4: downgrade only on an oversize keyframe, resent at the smaller size in the same call.
    @Test fun oversizeKeyframeIsResentAtSmallerSizeInTheSameCall() {
        val forced = ArrayList<Boolean>()
        val sent = ArrayList<Pair<Int, Int>>()
        val sender = Bv01VideoSender(
            codec = Bv01.CODEC_H264, fps = 15, bitrateBps = 400_000, maxEdge = 640,
            encoderFactory = { _, w, _, _, _ -> Enc(keyBytes = if (w >= 640) 40_000 else 2_000, deltaBytes = 500, forced = forced) },
            onFrame = { _, _, w, h -> sent.add(w to h) },
        )
        sender.submitI420(ByteArray(640 * 480 * 3 / 2), 640, 480, 0L)
        assertEquals(listOf(480 to 360), sent)
        assertEquals(true, forced.last())
    }

    @Test fun reportBacklogNoLongerLowersTheTier() {
        val sent = ArrayList<Pair<Int, Int>>()
        val sender = Bv01VideoSender(
            codec = Bv01.CODEC_H264, fps = 15, bitrateBps = 400_000, maxEdge = 640,
            encoderFactory = { _, _, _, _, _ -> Enc(2_000, 500, ArrayList()) },
            onFrame = { _, _, w, h -> sent.add(w to h) },
        )
        sender.reportBacklog()
        sender.submitI420(ByteArray(640 * 480 * 3 / 2), 640, 480, 0L)
        assertEquals(640 to 480, sent.single())
    }

    @Test fun nonKeyframeOverFourFragmentsDoesNotLowerTheTier() {
        val sent = ArrayList<Pair<Int, Int>>()
        val forced = ArrayList<Boolean>()
        val sender = Bv01VideoSender(
            codec = Bv01.CODEC_H264, fps = 15, bitrateBps = 400_000, maxEdge = 640,
            encoderFactory = { _, _, _, _, _ -> Enc(keyBytes = 2_000, deltaBytes = 40_000, forced = forced) },
            onFrame = { _, _, w, h -> sent.add(w to h) },
        )
        sender.submitI420(ByteArray(640 * 480 * 3 / 2), 640, 480, 0L)   // keyframe 2 kB goes out at 640
        sender.submitI420(ByteArray(640 * 480 * 3 / 2), 640, 480, 66L)  // delta 40 kB is dropped, tier kept
        assertEquals(1, sent.size)
        assertEquals(640 to 480, sent.first())
    }

    @Test fun oversizeKeyframeAtSmallestTierIsDroppedAndNextFrameIsKeyframe() {
        val forced = ArrayList<Boolean>()
        val sent = ArrayList<Pair<Int, Int>>()
        val sender = Bv01VideoSender(
            codec = Bv01.CODEC_H264, fps = 15, bitrateBps = 400_000, maxEdge = 320,
            encoderFactory = { _, _, _, _, _ -> Enc(keyBytes = 40_000, deltaBytes = 500, forced = forced) },
            onFrame = { _, _, w, h -> sent.add(w to h) },
        )
        sender.submitI420(ByteArray(320 * 240 * 3 / 2), 320, 240, 0L)
        assertTrue(sent.isEmpty())
        sender.submitI420(ByteArray(320 * 240 * 3 / 2), 320, 240, 66L)
        assertEquals(true, forced.last())
    }

    // V6: encoder parameters as a pure table (the MediaCodec call applies them).
    @Test fun h264ParamsAreVbrBaselineLevel3RealtimeWithNoBFrames() {
        val p = Bv01EncoderParams.h264(bitrateBps = 400_000, sdkInt = 34)
        assertEquals(Bv01EncoderParams.BITRATE_MODE_VBR, p.bitrateMode)
        assertEquals(400_000, p.bitrateBps)
        assertEquals(Bv01EncoderParams.AVC_PROFILE_BASELINE, p.profile)
        assertEquals(Bv01EncoderParams.AVC_LEVEL_3, p.level)
        assertEquals(2, p.keyIntervalSec)
        assertEquals(0, p.maxBFrames)
        assertTrue(p.realtime)
        assertTrue(p.lowLatency)
    }

    @Test fun lowLatencyIsOnlyRequestedFromApi30() {
        assertFalse(Bv01EncoderParams.h264(400_000, sdkInt = 29).lowLatency)
        assertTrue(Bv01EncoderParams.h264(400_000, sdkInt = 30).lowLatency)
    }

    @Test fun legacyParamsAreTheFallbackConfig() {
        val legacy = Bv01EncoderParams.legacy(400_000)
        assertEquals(Bv01EncoderParams.BITRATE_MODE_CBR, legacy.bitrateMode)
        assertEquals(null, legacy.level)
    }

    // V7: a decode failure stops the following non-keyframes and asks for a keyframe; a parse failure only drops.
    @Test fun decodeFailureStopsUntilKeyframeAndAsksForOne() {
        val log = ArrayList<ByteArray>()
        var pli = 0
        val receiver = Bv01VideoReceiver(
            "a".repeat(32),
            decoderFactory = { _, _, _ -> Scripted(ArrayDeque(listOf(false, true)), log) },
            onPliNeeded = { pli++ },
        )
        val key = Bv01.packetize(Bv01.CODEC_H264, Bv01.FLAG_KEYFRAME or Bv01.FLAG_CONFIG, 320, 240, 1L, 0L, keyFrame(100), 4)!!
        receiver.accept("caller-to-callee", 0L, key[0])           // decoder refuses it
        assertEquals(1, pli)
        val delta = Bv01.packetize(Bv01.CODEC_H264, 0, 320, 240, 2L, 66L, ByteArray(50) { 1 }, 4)!!
        receiver.accept("caller-to-callee", 100L, delta[0])        // stopped: not decoded
        assertEquals(1, log.size)
        val key2 = Bv01.packetize(Bv01.CODEC_H264, Bv01.FLAG_KEYFRAME or Bv01.FLAG_CONFIG, 320, 240, 3L, 132L, keyFrame(100), 4)!!
        receiver.accept("caller-to-callee", 1_200L, key2[0])       // recovered on the next keyframe
        assertEquals(2, log.size)
    }

    @Test fun unparseablePacketIsDroppedWithoutPli() {
        var pli = 0
        val receiver = Bv01VideoReceiver(
            "a".repeat(32),
            decoderFactory = { _, _, _ -> Scripted(ArrayDeque(), ArrayList()) },
            onPliNeeded = { pli++ },
        )
        val bad = Bv01.packetize(Bv01.CODEC_H264, Bv01.FLAG_KEYFRAME or Bv01.FLAG_CONFIG, 320, 240, 1L, 0L, keyFrame(100), 4)!![0].copyOf()
        bad[7] = 0   // fragCnt 0 is refused by the parser
        receiver.accept("caller-to-callee", 0L, bad)
        assertEquals(0, pli)
    }

    // V9: range and matrix from the format; unlabelled means limited range, BT.601.
    @Test fun limitedBlackIsBlackAndFullRangeSixteenIsGrey() {
        val limited = YuvConvert.pixelToArgb(16, 128, 128, YuvColorSpec.DEFAULT)
        assertEquals(0xFF000000.toInt(), limited)
        val full = YuvConvert.pixelToArgb(16, 128, 128, YuvColorSpec(fullRange = true, bt709 = false))
        assertEquals(0xFF101010.toInt(), full)
    }

    @Test fun bt601AndBt709GiveDifferentRedForTheSameChroma() {
        val r601 = (YuvConvert.pixelToArgb(126, 128, 160, YuvColorSpec(false, false)) shr 16) and 0xFF
        val r709 = (YuvConvert.pixelToArgb(126, 128, 160, YuvColorSpec(false, true)) shr 16) and 0xFF
        assertEquals(179, r601)
        assertEquals(185, r709)
    }

    @Test fun colorSpecFromFormatKeysFallsBackToLimitedBt601() {
        assertEquals(YuvColorSpec.DEFAULT, YuvColorSpec.from(rangeKey = null, standardKey = null))
        assertEquals(YuvColorSpec(fullRange = true, bt709 = true), YuvColorSpec.from(rangeKey = 1, standardKey = 1))
        assertEquals(YuvColorSpec(fullRange = false, bt709 = false), YuvColorSpec.from(rangeKey = 2, standardKey = 2))
    }

    // V1: the decoder output is read from a byte buffer with stride, slice height and crop; unknown formats fail.
    @Test fun nv12OutputIsReadWithStrideSliceHeightAndCrop() {
        // 4x4 visible frame, stride 8, slice height 6. Luma rows 0..3 hold Y=16 (black); row 2 is Y=235 (white).
        val stride = 8
        val slice = 6
        val buf = ByteArray(stride * slice + stride * 3) { 0x7F }
        for (row in 0 until 4) for (col in 0 until 4) buf[row * stride + col] = 16
        for (col in 0 until 4) buf[2 * stride + col] = 235.toByte()
        for (uvRow in 0 until 2) for (pair in 0 until 2) {
            val at = stride * slice + uvRow * stride + pair * 2
            buf[at] = 128.toByte()
            buf[at + 1] = 128.toByte()
        }
        val argb = YuvConvert.toArgb(buf, buf.size, YuvConvert.CF_NV12, 4, 4, stride, slice, 0, 0, YuvColorSpec.DEFAULT)
        assertNotNull(argb)
        assertEquals(0xFF000000.toInt(), argb!![0])
        assertEquals(0xFFFFFFFF.toInt(), argb[2 * 4])
        // crop top 2 drops the first two rows
        val cropped = YuvConvert.toArgb(buf, buf.size, YuvConvert.CF_NV12, 4, 2, stride, slice, 0, 2, YuvColorSpec.DEFAULT)
        assertEquals(0xFFFFFFFF.toInt(), cropped!![0])
    }

    @Test fun i420OutputMatchesNv12ForTheSamePicture() {
        val w = 4
        val h = 4
        val y = ByteArray(w * h) { (16 + it * 10).toByte() }
        val u = ByteArray(4) { 100 }
        val v = ByteArray(4) { 150.toByte() }
        val planar = y + u + v
        val semi = y + ByteArray(8) { i -> if (i % 2 == 0) 100 else 150.toByte() }
        val a = YuvConvert.toArgb(planar, planar.size, YuvConvert.CF_I420, w, h, w, h, 0, 0, YuvColorSpec.DEFAULT)
        val b = YuvConvert.toArgb(semi, semi.size, YuvConvert.CF_NV12, w, h, w, h, 0, 0, YuvColorSpec.DEFAULT)
        assertArrayEquals(a, b)
    }

    @Test fun shortBufferAndUnknownFormatAreDecodeFailures() {
        val buf = ByteArray(10)
        assertNull(YuvConvert.toArgb(buf, buf.size, YuvConvert.CF_NV12, 4, 4, 4, 4, 0, 0, YuvColorSpec.DEFAULT))
        assertNull(YuvConvert.toArgb(ByteArray(64), 64, 1234, 4, 4, 4, 4, 0, 0, YuvColorSpec.DEFAULT))
    }

    @Test fun decoderPrefersNv12ThenI420ThenFlexible() {
        assertEquals(YuvConvert.CF_NV12, YuvConvert.preferredDecoderFormat(setOf(19, 21, YuvConvert.CF_FLEXIBLE)))
        assertEquals(YuvConvert.CF_I420, YuvConvert.preferredDecoderFormat(setOf(19, YuvConvert.CF_FLEXIBLE)))
        assertEquals(YuvConvert.CF_FLEXIBLE, YuvConvert.preferredDecoderFormat(setOf(YuvConvert.CF_FLEXIBLE)))
    }

    // K3: the SPS check is H.264 only. A VP8 keyframe has no SPS and is sent; an H.264 keyframe without SPS is refused.
    @Test fun vp8KeyframeWithoutSpsIsSent() {
        val sent = ArrayList<Pair<Int, Int>>()
        val sender = Bv01VideoSender(
            codec = Bv01.CODEC_VP8, fps = 15, bitrateBps = 400_000, maxEdge = 640,
            encoderFactory = { _, _, _, _, _ -> object : FrameEncoder {
                override fun encode(i420: ByteArray, ptsUs: Long, forceKeyframe: Boolean) =
                    listOf(EncodedUnit(ByteArray(3000) { (1 + it % 200).toByte() }, true, ptsUs))
                override fun release() {}
            } },
            onFrame = { _, _, w, h -> sent.add(w to h) },
        )
        sender.submitI420(ByteArray(320 * 240 * 3 / 2), 320, 240, 0L)
        assertEquals(1, sent.size)
    }

    @Test fun h264KeyframeWithoutSpsIsRefused() {
        val sent = ArrayList<Pair<Int, Int>>()
        val sender = Bv01VideoSender(
            codec = Bv01.CODEC_H264, fps = 15, bitrateBps = 400_000, maxEdge = 640,
            encoderFactory = { _, _, _, _, _ -> object : FrameEncoder {
                override fun encode(i420: ByteArray, ptsUs: Long, forceKeyframe: Boolean) =
                    listOf(EncodedUnit(ByteArray(3000) { (1 + it % 200).toByte() }, true, ptsUs))
                override fun release() {}
            } },
            onFrame = { _, _, w, h -> sent.add(w to h) },
        )
        sender.submitI420(ByteArray(320 * 240 * 3 / 2), 320, 240, 0L)
        assertTrue(sent.isEmpty())
    }

    // K4: a stride or slice height of zero or less is missing and takes the frame size.
    @Test fun frameLayoutTreatsZeroAndNegativeStrideAndSliceAsMissing() {
        assertEquals(640 to 480, YuvConvert.frameLayout(640, 480, 0, -1))
        assertEquals(640 to 480, YuvConvert.frameLayout(640, 480, -4, 0))
        assertEquals(672 to 480, YuvConvert.frameLayout(640, 480, 672, 480))
    }

    // K4: the buffer must hold the last byte the visible area reads, not the padding after the last row.
    @Test fun nv12ReadsOnlyUpToTheLastByteTheVisibleAreaUses() {
        val stride = 8
        val slice = 4
        val full = ByteArray(44) { 128.toByte() }
        for (row in 0 until 4) for (col in 0 until 4) full[row * stride + col] = 16
        assertNotNull(YuvConvert.toArgb(full, 44, YuvConvert.CF_NV12, 4, 4, stride, slice, 0, 0, YuvColorSpec.DEFAULT))
        assertNull(YuvConvert.toArgb(full, 43, YuvConvert.CF_NV12, 4, 4, stride, slice, 0, 0, YuvColorSpec.DEFAULT))
    }

    @Test fun i420ReadsOnlyUpToTheLastByteTheVisibleAreaUses() {
        val w = 4
        val h = 4
        val planar = ByteArray(24) { 100 }
        assertNotNull(YuvConvert.toArgb(planar, 24, YuvConvert.CF_I420, w, h, w, h, 0, 0, YuvColorSpec.DEFAULT))
        assertNull(YuvConvert.toArgb(planar, 23, YuvConvert.CF_I420, w, h, w, h, 0, 0, YuvColorSpec.DEFAULT))
    }

    // K3: the receiver does not require SPS/PPS for a VP8 keyframe; it is decoded and no PLI is asked for.
    @Test fun vp8KeyframeWithoutSpsIsDecodedWithoutPli() {
        val log = ArrayList<ByteArray>()
        var pli = 0
        val receiver = Bv01VideoReceiver(
            "a".repeat(32),
            decoderFactory = { _, _, _ -> Scripted(ArrayDeque(listOf(true, true)), log) },
            onPliNeeded = { pli++ },
        )
        val key = Bv01.packetize(Bv01.CODEC_VP8, Bv01.FLAG_KEYFRAME or Bv01.FLAG_CONFIG, 320, 240, 1L, 0L, ByteArray(100) { (1 + it % 200).toByte() }, 4)!!
        key.forEach { receiver.accept("caller-to-callee", 0L, it) }
        assertEquals(1, log.size)
        assertEquals(0, pli)
    }
}
