package network.conet.chat.media

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

/** K6: a decoder that throws is dropped and rebuilt on the next keyframe; no exception leaves the receiver or release. */
class VideoDecoderRecoveryAlign134Test {
    private fun spsKey(size: Int): ByteArray {
        val head = byteArrayOf(0, 0, 0, 1, 0x67, 0x42, 0x00, 0x16, 0, 0, 0, 1, 0x68, 0xCE.toByte(), 0x3C, 0x80.toByte())
        return ByteArray(maxOf(size, head.size)) { if (it < head.size) head[it] else (1 + it % 200).toByte() }
    }

    private class FakeDec(private val failRelease: Boolean = false, private val behave: (Int) -> Boolean) : FrameDecoder {
        var decodes = 0
        var releases = 0
        override fun decode(payload: ByteArray, ptsUs: Long): Boolean {
            decodes++
            return behave(decodes)
        }
        override fun release() {
            releases++
            if (failRelease) throw IllegalStateException("release")
        }
    }

    private fun captureThrow(block: () -> Unit): Throwable? = try {
        block()
        null
    } catch (t: Throwable) {
        t
    }

    private fun key(seq: Long, ms: Long) = Bv01.packetize(Bv01.CODEC_H264, Bv01.FLAG_KEYFRAME or Bv01.FLAG_CONFIG, 320, 240, seq, ms, spsKey(100), 4)!!

    @Test fun decodeThrowIsNotPropagatedAndTheDecoderIsReleasedOnce() {
        val made = ArrayList<FakeDec>()
        var pli = 0
        val rx = Bv01VideoReceiver(
            "a".repeat(32),
            decoderFactory = { _, _, _ -> FakeDec { if (it == 1) throw IllegalStateException("codec") else true }.also { made.add(it) } },
            onPliNeeded = { pli++ },
        )
        val thrown = captureThrow { key(1L, 0L).forEach { rx.accept("caller-to-callee", 0L, it) } }
        assertNull("decode exception must not leave the receiver", thrown)
        assertEquals(1, made[0].releases)
        assertEquals(1, pli)
        Bv01.packetize(Bv01.CODEC_H264, 0, 320, 240, 2L, 66L, ByteArray(50) { 1 }, 4)!!
            .forEach { rx.accept("caller-to-callee", 100L, it) }
        assertEquals("a delta frame after the failure is not decoded", 1, made.size)
        key(3L, 132L).forEach { rx.accept("caller-to-callee", 1_200L, it) }
        assertEquals("the next keyframe rebuilds the decoder", 2, made.size)
        assertEquals(1, made[1].decodes)
    }

    @Test fun factoryThrowIsRecoveredOnTheNextKeyframe() {
        var calls = 0
        val made = ArrayList<FakeDec>()
        val rx = Bv01VideoReceiver(
            "a".repeat(32),
            decoderFactory = { _, _, _ ->
                calls++
                if (calls == 1) throw IllegalStateException("create") else FakeDec { true }.also { made.add(it) }
            },
            onPliNeeded = { },
        )
        val thrown = captureThrow { key(1L, 0L).forEach { rx.accept("caller-to-callee", 0L, it) } }
        assertNull("factory exception must not leave the receiver", thrown)
        key(3L, 132L).forEach { rx.accept("caller-to-callee", 1_200L, it) }
        assertEquals(1, made.size)
        assertEquals(1, made[0].decodes)
    }

    @Test fun releaseThrowIsNotPropagated() {
        val made = ArrayList<FakeDec>()
        val rx = Bv01VideoReceiver(
            "a".repeat(32),
            decoderFactory = { _, _, _ -> FakeDec(failRelease = true) { throw IllegalStateException("codec") }.also { made.add(it) } },
            onPliNeeded = { },
        )
        assertNull(captureThrow { key(1L, 0L).forEach { rx.accept("caller-to-callee", 0L, it) } })
        assertNull(captureThrow { key(3L, 132L).forEach { rx.accept("caller-to-callee", 1_200L, it) } })
        assertNull(captureThrow { rx.release() })
    }
}
