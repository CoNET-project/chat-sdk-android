package network.conet.chat.media

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

/** Send side of the BV01 video path when the encoder returns late, returns several units, or changes size. JVM only. */
class Bv01VideoSenderIncrementalTest {

    private fun keyFrame(size: Int): ByteArray {
        val head = byteArrayOf(0, 0, 0, 1, 0x67, 0x42, 0x00, 0x16, 0, 0, 0, 1, 0x68, 0xCE.toByte(), 0x3C, 0x80.toByte())
        return ByteArray(maxOf(size, head.size)) { if (it < head.size) head[it] else (1 + it % 200).toByte() }
    }

    private fun delta(size: Int) = ByteArray(size) { (it % 251).toByte() }

    private fun frame() = ByteArray(640 * 480 * 3 / 2)

    /** Capture time of submit [k]: 1000 ms plus 66 ms per submit, so the presentation time of submit k is k * 66 000 us. */
    private fun cap(k: Int): Long = 1000L + 66L * k

    /** Encoder fake. [reply] gets the call index, the presentation time and the force flag; it may throw. */
    private class Scripted(private val reply: (call: Int, ptsUs: Long, force: Boolean) -> List<EncodedUnit>) : FrameEncoder {
        val calls = ArrayList<Pair<Long, Boolean>>()
        var released = 0
        override fun encode(i420: ByteArray, ptsUs: Long, forceKeyframe: Boolean): List<EncodedUnit> {
            calls.add(ptsUs to forceKeyframe)
            return reply(calls.size - 1, ptsUs, forceKeyframe)
        }
        override fun release() {
            released++
        }
    }

    /** One packet emitted by the sender, with the header fields of its first packet. */
    private class Sent(val packets: List<ByteArray>, val keyframe: Boolean, val w: Int, val h: Int) {
        private val head: Bv01.Frame = (Bv01.parse(packets[0]) as Bv01.Parsed.Ok).frame
        val frameId: Long = head.frameId
        val captureMs: Long = head.captureMs
    }

    private fun sender(
        codec: Int,
        encoders: List<Scripted>,
        sent: MutableList<Sent>,
        factoryLog: MutableList<Triple<String, Int, Int>> = ArrayList(),
    ): Bv01VideoSender {
        var next = 0
        return Bv01VideoSender(
            codec, 15, 400_000, 640,
            { mime, w, h, _, _ ->
                factoryLog.add(Triple(mime, w, h))
                encoders[next++]
            },
            { packets, keyframe, w, h -> sent.add(Sent(packets, keyframe, w, h)) },
        )
    }

    /** Submits one 640x480 frame and returns the packets emitted by that call only. */
    private fun submitAt(s: Bv01VideoSender, sent: MutableList<Sent>, captureMs: Long): List<Sent> {
        val before = sent.size
        s.submitI420(frame(), 640, 480, captureMs)
        return sent.subList(before, sent.size).toList()
    }

    private fun h264Sender(encoder: Scripted, sent: MutableList<Sent>) = sender(Bv01.CODEC_H264, listOf(encoder), sent)

    // ---- T14 to T17: several units from one call ----

    @Test fun t14_lateOutputOfTwoUnitsIsSentTogetherWithContiguousIds() {
        val enc = Scripted { call, _, _ ->
            if (call == 1) listOf(EncodedUnit(keyFrame(1000), true, 0L), EncodedUnit(delta(1000), false, 66_000L)) else emptyList()
        }
        val sent = ArrayList<Sent>()
        val s = h264Sender(enc, sent)
        assertEquals(emptyList<Sent>(), submitAt(s, sent, cap(0)))
        val second = submitAt(s, sent, cap(1))
        assertEquals(listOf(true, false), second.map { it.keyframe })
        assertEquals(listOf(0L, 1L), second.map { it.frameId })
        assertEquals(listOf(1000L, 1066L), second.map { it.captureMs })
        assertEquals(listOf(1, 1), second.map { it.packets.size })
        assertEquals(listOf(0L to true, 66_000L to false), enc.calls)
    }

    @Test fun t15_packetLimitPerSubmitHoldsTheRestForTheNextCall() {
        val enc = Scripted { call, _, _ ->
            when (call) {
                2 -> listOf(
                    EncodedUnit(keyFrame(30_000), true, 0L),
                    EncodedUnit(delta(1000), false, 66_000L),
                    EncodedUnit(delta(1000), false, 132_000L),
                )
                3 -> listOf(EncodedUnit(delta(1000), false, 198_000L))
                else -> emptyList()
            }
        }
        val sent = ArrayList<Sent>()
        val s = h264Sender(enc, sent)
        submitAt(s, sent, cap(0))
        submitAt(s, sent, cap(1))
        val first = submitAt(s, sent, cap(2))
        assertEquals(1, first.size)
        assertEquals(4, first[0].packets.size)
        assertTrue(first[0].keyframe)
        assertEquals(0L, first[0].frameId)
        val second = submitAt(s, sent, cap(3))
        assertEquals(listOf(1L, 2L, 3L), second.map { it.frameId })
        assertEquals(3, second.sumOf { it.packets.size })
        assertTrue("packets per submit stay within four", first.sumOf { it.packets.size } <= 4 && second.sumOf { it.packets.size } <= 4)
    }

    @Test fun t16_retainedUnitsOverflowDropsTheThirdDeltaAndForcesAKeyframe() {
        val enc = Scripted { call, _, _ ->
            when (call) {
                2 -> listOf(
                    EncodedUnit(keyFrame(30_000), true, 0L),
                    EncodedUnit(delta(1000), false, 66_000L),
                    EncodedUnit(delta(1000), false, 132_000L),
                    EncodedUnit(delta(1000), false, 198_000L),
                )
                3 -> listOf(EncodedUnit(keyFrame(1000), true, 198_000L))
                else -> emptyList()
            }
        }
        val sent = ArrayList<Sent>()
        val s = h264Sender(enc, sent)
        submitAt(s, sent, cap(0))
        submitAt(s, sent, cap(1))
        val first = submitAt(s, sent, cap(2))
        assertEquals(listOf(0L), first.map { it.frameId })
        val second = submitAt(s, sent, cap(3))
        assertTrue("the next submit is forced to a keyframe", enc.calls[3].second)
        assertEquals(listOf(true), second.map { it.keyframe })
        assertEquals(listOf(1L), second.map { it.frameId })
        assertEquals("no delta from the dropped batch is sent", listOf(0L, 1L), sent.map { it.frameId })
    }

    @Test fun t17_newKeyframeDiscardsRetainedDeltasAndTakesTheNextId() {
        val enc = Scripted { call, _, _ ->
            when (call) {
                2 -> listOf(
                    EncodedUnit(keyFrame(30_000), true, 0L),
                    EncodedUnit(delta(1000), false, 66_000L),
                    EncodedUnit(delta(1000), false, 132_000L),
                )
                3 -> listOf(EncodedUnit(keyFrame(30_000), true, 198_000L))
                else -> emptyList()
            }
        }
        val sent = ArrayList<Sent>()
        val s = h264Sender(enc, sent)
        submitAt(s, sent, cap(0))
        submitAt(s, sent, cap(1))
        submitAt(s, sent, cap(2))
        val fourth = submitAt(s, sent, cap(3))
        assertEquals(listOf(1L), fourth.map { it.frameId })
        assertEquals(4, fourth[0].packets.size)
        assertEquals(listOf(0L, 1L), sent.map { it.frameId })
        assertEquals("two retained deltas are never sent", 2, sent.size)
    }

    // ---- T18 to T21: drops and forced keyframes ----

    @Test fun t18_droppedDeltaSuppressesFollowingDeltasUntilTheForcedKeyframe() {
        val enc = Scripted { call, _, _ ->
            when (call) {
                0 -> listOf(EncodedUnit(keyFrame(30_000), true, 0L))
                1 -> listOf(EncodedUnit(delta(40_000), false, 66_000L), EncodedUnit(delta(1000), false, 66_000L))
                2 -> listOf(EncodedUnit(keyFrame(1000), true, 132_000L))
                else -> emptyList()
            }
        }
        val sent = ArrayList<Sent>()
        val s = h264Sender(enc, sent)
        assertEquals(listOf(0L), submitAt(s, sent, cap(0)).map { it.frameId })
        assertEquals(emptyList<Sent>(), submitAt(s, sent, cap(1)))
        assertFalse("the call after a plain delta is not forced", enc.calls[1].second)
        val third = submitAt(s, sent, cap(2))
        assertTrue("the next submit is forced to a keyframe", enc.calls[2].second)
        assertEquals(listOf(1L), third.map { it.frameId })
        assertEquals(listOf(0L, 1L), sent.map { it.frameId })
    }

    @Test fun t19_downgradeReencodesAtTheSmallerSizeWithPresentationTimeZeroAndKeepsCaptureTime() {
        val big = Scripted { call, _, _ -> if (call == 0) listOf(EncodedUnit(keyFrame(40_000), true, 0L)) else emptyList() }
        val small = Scripted { call, _, _ -> if (call == 0) listOf(EncodedUnit(keyFrame(2_000), true, 0L)) else emptyList() }
        val sent = ArrayList<Sent>()
        val log = ArrayList<Triple<String, Int, Int>>()
        val s = sender(Bv01.CODEC_H264, listOf(big, small), sent, log)
        val emitted = submitAt(s, sent, cap(0))
        assertEquals(1, emitted.size)
        assertEquals(480, emitted[0].w)
        assertEquals(360, emitted[0].h)
        assertEquals(0L, emitted[0].frameId)
        assertEquals(1000L, emitted[0].captureMs)
        assertEquals(listOf(Triple("video/avc", 640, 480), Triple("video/avc", 480, 360)), log)
        assertEquals("old encoder released once", 1, big.released)
        assertEquals(listOf(0L to true), small.calls)
    }

    @Test fun t20_sameInstanceKeepsPresentationTimeFromZeroAndForcedFlagSurvivesAFailedEncode() {
        val enc = Scripted { call, _, _ ->
            if (call == 3) throw RuntimeException("encode refused")
            emptyList()
        }
        val sent = ArrayList<Sent>()
        val s = h264Sender(enc, sent)
        submitAt(s, sent, cap(0))
        submitAt(s, sent, cap(1))
        submitAt(s, sent, cap(2))
        assertTrue(s.requestKeyframe(10_000L))
        assertThrows(RuntimeException::class.java) { submitAt(s, sent, cap(3)) }
        submitAt(s, sent, cap(4))
        submitAt(s, sent, cap(5))
        assertEquals(listOf(0L, 66_000L, 132_000L, 198_000L, 264_000L, 330_000L), enc.calls.map { it.first })
        assertEquals(listOf(true, false, false, true, true, false), enc.calls.map { it.second })
    }

    @Test fun t21_vp8KeyframeWithoutSpsIsSentAndTheDeltaFollows() {
        val vp8Key = ByteArray(1000) { (1 + it % 200).toByte() }
        val enc = Scripted { call, _, _ ->
            when (call) {
                0 -> listOf(EncodedUnit(vp8Key, true, 0L))
                1 -> listOf(EncodedUnit(delta(1000), false, 66_000L))
                else -> emptyList()
            }
        }
        val sent = ArrayList<Sent>()
        val log = ArrayList<Triple<String, Int, Int>>()
        val s = sender(Bv01.CODEC_VP8, listOf(enc), sent, log)
        submitAt(s, sent, cap(0))
        submitAt(s, sent, cap(1))
        assertEquals(listOf(true, false), sent.map { it.keyframe })
        assertEquals(listOf(0L, 1L), sent.map { it.frameId })
        assertEquals("video/x-vnd.on2.vp8", log[0].first)
    }

    // ---- T22 and T23: empty first reply and a size change with retained units ----

    @Test fun t22_noFreeInputBufferOnFirstSubmitThenSecondFrameTimeGivesCaptureTime() {
        val enc = Scripted { call, _, _ ->
            if (call == 1) listOf(EncodedUnit(keyFrame(1000), true, 66_000L)) else emptyList()
        }
        val sent = ArrayList<Sent>()
        val s = h264Sender(enc, sent)
        assertEquals(emptyList<Sent>(), submitAt(s, sent, cap(0)))
        val second = submitAt(s, sent, cap(1))
        assertEquals(1, second.size)
        assertEquals(1066L, second[0].captureMs)
        assertEquals(0L, second[0].frameId)
    }

    @Test fun t23_sizeChangeDropsRetainedUnitsAndSkipsTheNewEncodersFirstDelta() {
        val e640 = Scripted { call, _, _ ->
            when (call) {
                0 -> listOf(EncodedUnit(keyFrame(30_000), true, 0L))
                1 -> listOf(EncodedUnit(delta(1000), false, 66_000L), EncodedUnit(keyFrame(40_000), true, 132_000L))
                else -> emptyList()
            }
        }
        val e480 = Scripted { call, _, _ ->
            when (call) {
                0 -> listOf(EncodedUnit(delta(1000), false, 0L))
                1 -> listOf(EncodedUnit(keyFrame(2_000), true, 66_000L))
                else -> emptyList()
            }
        }
        val sent = ArrayList<Sent>()
        val log = ArrayList<Triple<String, Int, Int>>()
        val s = sender(Bv01.CODEC_H264, listOf(e640, e480), sent, log)
        assertEquals(listOf(0L), submitAt(s, sent, cap(0)).map { it.frameId })
        assertEquals(emptyList<Sent>(), submitAt(s, sent, cap(1)))
        assertEquals(listOf(Triple("video/avc", 640, 480), Triple("video/avc", 480, 360)), log)
        val resumed = submitAt(s, sent, cap(2))
        assertEquals(listOf(1L), resumed.map { it.frameId })
        assertEquals(listOf(480 to 360), resumed.map { it.w to it.h })
        assertEquals("the retained delta of the old size is never sent", listOf(0L, 1L), sent.map { it.frameId })
        assertEquals(listOf(true), resumed.map { it.keyframe })
        assertEquals("first delta of the new encoder waited for a keyframe", 2, e480.calls.size)
    }
}
