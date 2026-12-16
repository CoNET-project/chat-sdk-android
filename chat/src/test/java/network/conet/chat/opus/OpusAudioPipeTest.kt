package network.conet.chat.opus

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import network.conet.chat.media.MediaCaps
import network.conet.chat.media.MediaCapsSession
import org.junit.Assert.assertTrue
import org.junit.Assume
import org.junit.Before
import org.junit.Test

class OpusAudioPipeTest {

    private var now = 0L

    @Before
    fun requireHostNativeLibrary() {
        try {
            BeamioOpusNative.ensureLoaded()
        } catch (e: UnsatisfiedLinkError) {
            Assume.assumeNoException("host libopus not available: ${e.message}", e)
        }
    }

    private fun tone(n: Int): ShortArray = ShortArray(BeamioOpusCodec.FRAME_SAMPLES) { i ->
        (6000.0 * kotlin.math.sin((i + n * 2880) * 0.031)).toInt().toShort()
    }

    /** Encode [count] frames on a sender pipe and return their containers in capture order. */
    private fun containers(count: Int): List<ByteArray> {
        val sender = OpusAudioPipe(BeamioOpusCodec(bitrateBps = 20_000)) { now }
        sender.use { s ->
            for (n in 0 until count) s.offerPcm(tone(n), 48_000, n * 60L)
            return s.drainOutgoing()
        }
    }

    private fun receiver(): OpusAudioPipe = OpusAudioPipe(BeamioOpusCodec(bitrateBps = 20_000)) { now }

    @Test
    fun silenceUntilStartBufferThenPlayout() {
        val c = containers(6)
        val rx = receiver()
        rx.use { p ->
            for (i in 0 until 4) assertEquals(ReceiveResult.Accepted, p.receive(i.toLong(), c[i]))
            val early = p.pull(BeamioOpusCodec.FRAME_SAMPLES)
            assertTrue("four frames (240 ms) must not start playout yet", early.all { it.toInt() == 0 })
            assertEquals(ReceiveResult.Accepted, p.receive(4L, c[4]))
            val played = p.pull(BeamioOpusCodec.FRAME_SAMPLES)
            assertTrue("five frames (300 ms) must start playout", played.any { it.toInt() != 0 })
        }
    }

    @Test
    fun outOfOrderArrivalGivesSameAudioAsInOrder() {
        val c = containers(8)
        val inOrder = receiver()
        val shuffled = receiver()
        val order = listOf(0, 2, 1, 4, 3, 5, 7, 6)
        val a = ArrayList<Short>()
        val b = ArrayList<Short>()
        inOrder.use { p ->
            for (i in c.indices) assertEquals(ReceiveResult.Accepted, p.receive(i.toLong(), c[i]))
            repeat(8) { p.pull(BeamioOpusCodec.FRAME_SAMPLES).forEach { a.add(it) } }
        }
        shuffled.use { p ->
            for (i in order) assertEquals(ReceiveResult.Accepted, p.receive(i.toLong(), c[i]))
            repeat(8) { p.pull(BeamioOpusCodec.FRAME_SAMPLES).forEach { b.add(it) } }
        }
        assertEquals(a.size, b.size)
        assertArrayEquals(a.toShortArray(), b.toShortArray())
    }

    @Test
    fun gapIsHeldThenSkippedAfterHoldWindow() {
        val c = containers(7)
        val rx = receiver()
        rx.use { p ->
            assertEquals(ReceiveResult.Accepted, p.receive(0L, c[0]))
            for (i in listOf(2, 3, 4, 5, 6)) assertEquals(ReceiveResult.Accepted, p.receive(i.toLong(), c[i]))
            now = 179
            assertTrue("gap still inside the 180 ms hold", p.pull(BeamioOpusCodec.FRAME_SAMPLES).all { it.toInt() == 0 })
            now = 180
            val after = p.pull(BeamioOpusCodec.FRAME_SAMPLES)
            assertTrue("after the hold the gap is skipped and playout starts", after.any { it.toInt() != 0 })
        }
    }

    @Test
    fun formatErrorDoesNotAdvanceSequence() {
        val c = containers(1)
        val rx = receiver()
        rx.use { p ->
            assertEquals(ReceiveResult.Dropped("format"), p.receive(0L, byteArrayOf(1, 2, 3)))
            assertEquals(ReceiveResult.Accepted, p.receive(0L, c[0]))
        }
    }

    @Test
    fun lateAndDuplicateFramesAreDropped() {
        val c = containers(2)
        val rx = receiver()
        rx.use { p ->
            assertEquals(ReceiveResult.Accepted, p.receive(0L, c[0]))
            // Before playout starts the frame is still held (not yet decoded), so a second copy is a duplicate.
            assertEquals(ReceiveResult.Dropped("duplicate"), p.receive(0L, c[0]))
            assertEquals(ReceiveResult.Accepted, p.receive(2L, c[1]))
            assertEquals(ReceiveResult.Dropped("duplicate"), p.receive(2L, c[1]))
        }
    }

    @Test
    fun closeRevokesEverything() {
        val c = containers(3)
        val p = receiver()
        assertEquals(ReceiveResult.Accepted, p.receive(0L, c[0]))
        p.close()
        assertEquals(ReceiveResult.Dropped("closed"), p.receive(1L, c[1]))
        assertTrue(p.pull(BeamioOpusCodec.FRAME_SAMPLES).all { it.toInt() == 0 })
        assertEquals(false, p.offerPcm(tone(0), 48_000, 0L))
        assertTrue(p.drainOutgoing().isEmpty())
    }

    @Test
    fun captureQueueIsBoundedAndNeverBlocks() {
        val s = OpusAudioPipe(BeamioOpusCodec(bitrateBps = 20_000)) { now }
        s.use { p ->
            repeat(12) { p.offerPcm(tone(it), 48_000, it * 60L) }
            assertEquals(OpusAudioPipe.MAX_OUTGOING_FRAMES, p.drainOutgoing().size)
        }
    }

    @Test
    fun offerRejectsWrongRateAndWrongFrameLength() {
        val s = OpusAudioPipe(BeamioOpusCodec(bitrateBps = 20_000)) { now }
        s.use { p ->
            assertEquals(false, p.offerPcm(tone(0), 44_100, 0L))
            assertEquals(false, p.offerPcm(ShortArray(100), 48_000, 0L))
            assertTrue(p.drainOutgoing().isEmpty())
            assertEquals(true, p.offerPcm(tone(0), 48_000, 0L))
        }
    }

    @Test
    fun everyProductionPacketSetsFecFlagBit0() {
        val s = OpusAudioPipe(BeamioOpusCodec(bitrateBps = 20_000)) { now }
        s.use { p ->
            repeat(3) { assertEquals(true, p.offerPcm(tone(it), 48_000, it * 60L)) }
            for (c in p.drainOutgoing()) assertEquals(true, BopuV1.parse(c).fec)
        }
    }

    @Test
    fun bufferConstantsAreTheInitialValues() {
        assertEquals(180L, OpusAudioPipe.HOLD_MS)
        assertEquals(14_400, OpusAudioPipe.START_SAMPLES)
        assertEquals(23_040, OpusAudioPipe.CAPACITY_SAMPLES)
        assertEquals(8, OpusAudioPipe.MAX_OUTGOING_FRAMES)
    }

    @Test
    fun capsBurstOffsetsMatchContractRuleOne() {
        // Activation at 1000 ms: offsets 0, 500, 1500, 4000, 8000 send at 1000, 1500, 2500, 5000, 9000.
        val s = MediaCapsSession("a".repeat(32), "b".repeat(32), "0x" + "2".repeat(40), "0x" + "1".repeat(40), MediaCaps.Local.androidDefault(), true)
        s.activate(1_000)
        var sent = 0
        for ((at, expectedSent) in listOf(999L to 0, 1_000L to 1, 1_499L to 1, 1_500L to 2, 2_499L to 2, 2_500L to 3, 4_999L to 3, 5_000L to 4, 8_999L to 4, 9_000L to 5)) {
            sent += s.due(at).size
            assertEquals("bursts sent by $at ms", expectedSent, sent)
        }
    }
}
