package network.conet.chat.media

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** A keyframe with a complete SPS (profile 66, constraint 0, level 22) and PPS, padded to [size] bytes. */
private fun keyFrame(size: Int, level: Int = 0x16): ByteArray {
    val head = byteArrayOf(0, 0, 0, 1, 0x67, 0x42, 0x00, level.toByte(), 0, 0, 0, 1, 0x68, 0xCE.toByte(), 0x3C, 0x80.toByte())
    return ByteArray(maxOf(size, head.size)) { if (it < head.size) head[it] else (1 + it % 200).toByte() }
}

class Bv01VideoPipelineTest {
    /** Encoder fake: keyframes are [keyBytes] long, others [deltaBytes]. Records every forced request. */
    private class FakeEncoder(private val keyBytes: Int, private val deltaBytes: Int, val forced: MutableList<Boolean>) : FrameEncoder {
        override fun encode(i420: ByteArray, ptsUs: Long, forceKeyframe: Boolean): List<EncodedUnit> {
            forced.add(forceKeyframe)
            val key = forceKeyframe || forced.size == 1
            val body = if (key) keyFrame(keyBytes) else ByteArray(deltaBytes) { (it % 251).toByte() }
            if (key) { body[0] = 0; body[1] = 0; body[2] = 0; body[3] = 1; body[4] = 0x67 }
            return listOf(EncodedUnit(body, key, ptsUs))
        }
        override fun release() {}
    }

    private class FakeDecoder(val log: MutableList<ByteArray>) : FrameDecoder {
        override fun decode(payload: ByteArray, ptsUs: Long): Boolean { log.add(payload); return true }
        override fun release() {}
    }

    @Test fun nv21ToI420SplitsInterleavedChromaWithVFirst() {
        // 2x2 frame: Y = 1..4, NV21 chroma pair = (V=9, U=8)
        val nv21 = byteArrayOf(1, 2, 3, 4, 9, 8)
        val i420 = VideoFrames.nv21ToI420(nv21, 2, 2)
        assertArrayEquals(byteArrayOf(1, 2, 3, 4, 8, 9), i420)
    }

    @Test fun scaleI420KeepsSizeAndSamplesNearestNeighbour() {
        val src = ByteArray(4 * 4 + 2 * 2 * 2) { it.toByte() }
        val out = VideoFrames.scaleI420(src, 4, 4, 2, 2)
        assertEquals(4 + 1 + 1, out.size)
        assertEquals(src[0], out[0])
        assertEquals(src[2], out[1])
    }

    @Test fun senderDowngradesWhenKeyframeNeedsMoreThanFourFragmentsThenRequestsKeyframe() {
        val forced = ArrayList<Boolean>()
        val sent = ArrayList<Pair<Int, Int>>()
        val sender = Bv01VideoSender(
            codec = Bv01.CODEC_H264, fps = 15, bitrateBps = 400_000, maxEdge = 640,
            encoderFactory = { _, w, _, _, _ -> FakeEncoder(keyBytes = if (w >= 640) 40_000 else 2_000, deltaBytes = 500, forced = forced) },
            onFrame = { _, _, w, h -> sent.add(w to h) },
        )
        val frame = ByteArray(640 * 480 * 3 / 2)
        sender.submitI420(frame, 640, 480, 0L)
        assertEquals(480, sender.width)          // first keyframe too large, tier lowered
        assertTrue(sent.isEmpty())               // oversize keyframe dropped, not sent
        sender.submitI420(frame, 640, 480, 66L)
        assertEquals(480 to 360, sent.first())   // forced keyframe at the lower tier goes out
        assertEquals(true, forced.last())
    }

    @Test fun senderLimitsPliToOnePerSecond() {
        val forced = ArrayList<Boolean>()
        val sender = Bv01VideoSender(
            codec = Bv01.CODEC_H264, fps = 15, bitrateBps = 400_000, maxEdge = 320,
            encoderFactory = { _, _, _, _, _ -> FakeEncoder(keyBytes = 2_000, deltaBytes = 500, forced = forced) },
            onFrame = { _, _, _, _ -> },
        )
        assertTrue(sender.requestKeyframe(0L))
        assertFalse(sender.requestKeyframe(999L))
        assertTrue(sender.requestKeyframe(1000L))
    }

    @Test fun receiverPassesThroughNonBv01AndDecodesBv01Keyframe() {
        val decoded = ArrayList<ByteArray>()
        var pli = 0
        val receiver = Bv01VideoReceiver(
            "a".repeat(32),
            decoderFactory = { _, _, _ -> FakeDecoder(decoded) },
            onPliNeeded = { pli++ },
        )
        assertEquals(VideoAccept.PASSTHROUGH, receiver.accept("caller-to-callee", 0L, byteArrayOf(0x42, 0x4F, 0x50, 0x55, 1)))
        val frags = Bv01.packetize(Bv01.CODEC_H264, Bv01.FLAG_KEYFRAME or Bv01.FLAG_CONFIG, 320, 240, 1L, 5L, keyFrame(100), 4)!!
        assertEquals(VideoAccept.CONSUMED, receiver.accept("caller-to-callee", 10L, frags[0]))
        assertEquals(1, decoded.size)
        assertEquals(0, pli)
    }

    @Test fun receiverRequestsPliWhenNonKeyframeHasNoReferenceAndRateLimitsIt() {
        val decoded = ArrayList<ByteArray>()
        var pli = 0
        val receiver = Bv01VideoReceiver(
            "a".repeat(32),
            decoderFactory = { _, _, _ -> FakeDecoder(decoded) },
            onPliNeeded = { pli++ },
        )
        val delta = Bv01.packetize(Bv01.CODEC_H264, 0, 320, 240, 2L, 5L, ByteArray(50) { 1 }, 4)!!
        receiver.accept("caller-to-callee", 0L, delta[0])
        receiver.accept("caller-to-callee", 500L, delta[0].copyOf().also { it[6] = 0; it[12] = 3 })
        assertEquals(0, decoded.size)
        assertEquals(1, pli)
    }

    @Test fun senderToReceiverRoundTripDeliversEveryFrameInOrder() {
        val payloads = ArrayList<ByteArray>()
        var pli = 0
        val receiver = Bv01VideoReceiver(
            "a".repeat(32),
            decoderFactory = { _, _, _ -> FakeDecoder(payloads) },
            onPliNeeded = { pli++ },
        )
        val packetsPerFrame = ArrayList<List<ByteArray>>()
        val forced = ArrayList<Boolean>()
        val sender = Bv01VideoSender(
            codec = Bv01.CODEC_H264, fps = 15, bitrateBps = 400_000, maxEdge = 320,
            encoderFactory = { _, _, _, _, _ -> FakeEncoder(keyBytes = 9_000, deltaBytes = 700, forced = forced) },
            onFrame = { packets, _, _, _ -> packetsPerFrame.add(packets) },
        )
        val frame = ByteArray(320 * 240 * 3 / 2)
        for (i in 0 until 6) sender.submitI420(frame, 320, 240, 66L * i)
        assertEquals(6, packetsPerFrame.size)
        for ((i, packets) in packetsPerFrame.withIndex()) {
            for (p in packets) receiver.accept("caller-to-callee", 66L * i, p)
        }
        assertEquals(6, payloads.size)
        assertEquals(0, pli)
        assertTrue(packetsPerFrame[0].size >= 2)   // a 9 kB keyframe needs more than one fragment
    }
}
