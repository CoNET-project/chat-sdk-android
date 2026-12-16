package network.conet.chat.media

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/** Receiver behaviour on keyframes: SPS and PPS must be complete, and a new SPS rebuilds the decoder. */
class Bv01SpsGateTest {
    private val sps = byteArrayOf(0, 0, 0, 1, 0x67, 0x42, 0x00, 0x16)
    private val pps = byteArrayOf(0, 0, 0, 1, 0x68, 0xCE.toByte(), 0x3C, 0x80.toByte())
    private val slice = byteArrayOf(0, 0, 1, 0x65, 0x88.toByte(), 0x84.toByte(), 0x21, 0x10, 0x20, 0x30)

    private class Fake(val tag: Int, val log: MutableList<Int>) : FrameDecoder {
        override fun decode(payload: ByteArray, ptsUs: Long): Boolean { log.add(tag); return true }
        override fun release() {}
    }

    private fun keyPayload(sps: ByteArray?, pps: ByteArray?): ByteArray {
        val out = java.io.ByteArrayOutputStream()
        sps?.let { out.write(it) }
        pps?.let { out.write(it) }
        out.write(slice)
        return out.toByteArray()
    }

    private fun send(receiver: Bv01VideoReceiver, payload: ByteArray, flags: Int, frameId: Long, t: Long) {
        for (p in Bv01.packetize(Bv01.CODEC_H264, flags, 320, 240, frameId, t, payload, 4)!!) {
            receiver.accept("caller-to-callee", t, p)
        }
    }

    @Test fun keyframeWithoutSpsIsNotDecodedAndAsksForKeyframe() {
        val log = ArrayList<Int>()
        var pli = 0
        val receiver = Bv01VideoReceiver("a".repeat(32), decoderFactory = { _, _, _ -> Fake(0, log) }, onPliNeeded = { pli++ })
        send(receiver, keyPayload(null, pps), Bv01.FLAG_KEYFRAME or Bv01.FLAG_CONFIG, 1, 0L)
        assertEquals(0, log.size)
        assertEquals(1, pli)
    }

    @Test fun keyframeWithTruncatedSpsIsNotDecoded() {
        val log = ArrayList<Int>()
        var pli = 0
        val receiver = Bv01VideoReceiver("a".repeat(32), decoderFactory = { _, _, _ -> Fake(0, log) }, onPliNeeded = { pli++ })
        val truncated = byteArrayOf(0, 0, 0, 1, 0x67, 0x42, 0x00)
        send(receiver, keyPayload(truncated, pps), Bv01.FLAG_KEYFRAME or Bv01.FLAG_CONFIG, 1, 0L)
        assertEquals(0, log.size)
        assertEquals(1, pli)
    }

    @Test fun deltaFramesAfterRefusedKeyframeAreDroppedUntilAGoodKeyframe() {
        val log = ArrayList<Int>()
        var pli = 0
        val receiver = Bv01VideoReceiver("a".repeat(32), decoderFactory = { _, _, _ -> Fake(0, log) }, onPliNeeded = { pli++ })
        send(receiver, keyPayload(null, pps), Bv01.FLAG_KEYFRAME or Bv01.FLAG_CONFIG, 1, 0L)
        send(receiver, byteArrayOf(0, 0, 1, 0x41, 1, 2, 3), 0, 2, 100L)
        assertEquals(0, log.size)
        send(receiver, keyPayload(sps, pps), Bv01.FLAG_KEYFRAME or Bv01.FLAG_CONFIG, 3, 200L)
        assertEquals(1, log.size)
        assertTrue(pli >= 1)
    }

    @Test fun newSpsRebuildsDecoderAndSameSpsKeepsIt() {
        val log = ArrayList<Int>()
        var built = 0
        val receiver = Bv01VideoReceiver("a".repeat(32), decoderFactory = { _, _, _ -> built++; Fake(built, log) }, onPliNeeded = { })
        val sps30 = byteArrayOf(0, 0, 0, 1, 0x67, 0x42, 0x00, 0x1E)
        send(receiver, keyPayload(sps, pps), Bv01.FLAG_KEYFRAME or Bv01.FLAG_CONFIG, 1, 0L)
        send(receiver, keyPayload(sps, pps), Bv01.FLAG_KEYFRAME or Bv01.FLAG_CONFIG, 2, 100L)
        assertEquals(1, built)
        send(receiver, keyPayload(sps30, pps), Bv01.FLAG_KEYFRAME or Bv01.FLAG_CONFIG, 3, 200L)
        assertEquals(2, built)
        assertEquals(listOf(1, 1, 2), log)
    }
}
