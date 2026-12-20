package network.conet.chat.media

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test
import java.nio.ByteBuffer

/** Encoder input layout, presentation clock and output drain of the BV01 encoder path. JVM only, no platform classes. */
class Bv01EncoderIoTest {

    /** 4x4 I420 source: Y[i] = i + 1, U[j] = 100 + j, V[j] = 200 + j. */
    private fun src4x4(): ByteArray {
        val out = ByteArray(24)
        for (i in 0 until 16) out[i] = (i + 1).toByte()
        for (j in 0 until 4) {
            out[16 + j] = (100 + j).toByte()
            out[20 + j] = (200 + j).toByte()
        }
        return out
    }

    private fun filled(size: Int, value: Int = 0x7F): ByteBuffer {
        val b = ByteBuffer.allocate(size)
        for (i in 0 until size) b.put(i, value.toByte())
        return b
    }

    // ---- T1 to T6: input writing and layout ----

    @Test fun t01_independentPlanesWriteSamplesAndLeavePaddingAlone() {
        val buf = filled(48)
        val y = EncoderPlane(buf, 0, 6, 1)
        val u = EncoderPlane(buf, 24, 4, 1)
        val v = EncoderPlane(buf, 40, 4, 1)
        EncoderInput.writeI420(src4x4(), 4, 4, y, u, v)
        val expected = ByteArray(48) { 0x7F }
        for (r in 0 until 4) for (c in 0 until 4) expected[r * 6 + c] = (r * 4 + c + 1).toByte()
        for (r in 0 until 2) for (c in 0 until 2) {
            expected[24 + r * 4 + c] = (100 + r * 2 + c).toByte()
            expected[40 + r * 4 + c] = (200 + r * 2 + c).toByte()
        }
        assertArrayEquals(expected, buf.array())
    }

    @Test fun t02_nv12SharedBufferInterleavesUAndVWithoutOverwrite() {
        val shared = filled(24)
        val y = EncoderPlane(filled(16), 0, 4, 1)
        val u = EncoderPlane(shared, 16, 4, 2)
        val v = EncoderPlane(shared, 17, 4, 2)
        EncoderInput.writeI420(src4x4(), 4, 4, y, u, v)
        val expected = ByteArray(24) { 0x7F }
        for (r in 0 until 2) for (c in 0 until 2) {
            expected[16 + r * 4 + 2 * c] = (100 + r * 2 + c).toByte()
            expected[17 + r * 4 + 2 * c] = (200 + r * 2 + c).toByte()
        }
        assertArrayEquals(expected, shared.array())
    }

    @Test fun t02b_nv21SharedBufferPutsVFirst() {
        val shared = filled(24)
        val y = EncoderPlane(filled(16), 0, 4, 1)
        val u = EncoderPlane(shared, 17, 4, 2)
        val v = EncoderPlane(shared, 16, 4, 2)
        EncoderInput.writeI420(src4x4(), 4, 4, y, u, v)
        val expected = ByteArray(24) { 0x7F }
        for (r in 0 until 2) for (c in 0 until 2) {
            expected[16 + r * 4 + 2 * c] = (200 + r * 2 + c).toByte()
            expected[17 + r * 4 + 2 * c] = (100 + r * 2 + c).toByte()
        }
        assertArrayEquals(expected, shared.array())
    }

    @Test fun t03_shortLastRowFitsExactlyAndOneByteLessIsRefusedWithoutWriting() {
        val yBuf = filled(16, 0)
        val uBuf = filled(7, 0)
        val vBuf = filled(8, 0)
        // U: last sample at 0 + 1 * 4 + 1 * 2 = 6, so limit 7 is exact. V: last sample at 1 + 4 + 2 = 7, limit 8 is exact.
        EncoderInput.writeI420(src4x4(), 4, 4, EncoderPlane(yBuf, 0, 4, 1), EncoderPlane(uBuf, 0, 4, 2), EncoderPlane(vBuf, 1, 4, 2))
        assertEquals(100, uBuf.get(0).toInt() and 0xFF)
        assertEquals(103, uBuf.get(6).toInt() and 0xFF)
        assertEquals(200, vBuf.get(1).toInt() and 0xFF)
        assertEquals(203, vBuf.get(7).toInt() and 0xFF)

        val y2 = filled(16, 0)
        val u2 = filled(6, 0)
        val v2 = filled(8, 0)
        assertThrows(IllegalArgumentException::class.java) {
            EncoderInput.writeI420(src4x4(), 4, 4, EncoderPlane(y2, 0, 4, 1), EncoderPlane(u2, 0, 4, 2), EncoderPlane(v2, 1, 4, 2))
        }
        for (i in 0 until 16) assertEquals(0, y2.get(i).toInt())
        for (i in 0 until 6) assertEquals(0, u2.get(i).toInt())
        for (i in 0 until 8) assertEquals(0, v2.get(i).toInt())
    }

    @Test fun t04_imagePlaneStartsAtPositionPlusCropOffsetAndWritesOnlyTheVisibleArea() {
        val buf = ByteBuffer.allocate(64)
        buf.position(5)
        // base = position 5 + top 2 * rowStride 8 + left 2 * pixelStride 1 = 23
        val y = EncoderInput.imagePlane(buf, 8, 1, 2, 2)
        EncoderInput.writeI420(src4x4(), 4, 4, y, EncoderPlane(ByteBuffer.allocate(8), 0, 2, 1), EncoderPlane(ByteBuffer.allocate(8), 0, 2, 1))
        val expected = ByteArray(64)
        for (r in 0 until 4) for (c in 0 until 4) expected[23 + r * 8 + c] = (r * 4 + c + 1).toByte()
        assertArrayEquals(expected, buf.array())
    }

    @Test fun t05_byteLayoutGivesNv12AndI420PlanePositionsAndSizes() {
        val nv = EncoderInput.byteLayout(ByteBuffer.allocate(72), YuvConvert.CF_NV12, 4, 4, 8, 6)
        assertEquals(0, nv.y.base)
        assertEquals(8, nv.y.rowStride)
        assertEquals(1, nv.y.pixelStride)
        assertEquals(48, nv.u.base)
        assertEquals(49, nv.v.base)
        assertEquals(8, nv.u.rowStride)
        assertEquals(2, nv.u.pixelStride)
        assertEquals(2, nv.v.pixelStride)
        assertEquals(72, nv.sizeBytes)

        val i420 = EncoderInput.byteLayout(ByteBuffer.allocate(72), YuvConvert.CF_I420, 4, 4, 8, 6)
        assertEquals(48, i420.u.base)
        assertEquals(60, i420.v.base)
        assertEquals(4, i420.u.rowStride)
        assertEquals(4, i420.v.rowStride)
        assertEquals(1, i420.u.pixelStride)
        assertEquals(72, i420.sizeBytes)

        val cut = EncoderInput.byteLayout(ByteBuffer.allocate(70), YuvConvert.CF_NV12, 4, 4, 8, 6)
        assertEquals(70, cut.sizeBytes)
        EncoderInput.writeI420(src4x4(), 4, 4, cut.y, cut.u, cut.v)
    }

    @Test fun t06_unknownFormatAndBadStridesAreRefusedAndZeroMeansFrameSize() {
        assertThrows(IllegalArgumentException::class.java) {
            EncoderInput.byteLayout(ByteBuffer.allocate(64), 0x7F420888, 4, 4, 0, 0)
        }
        assertThrows(IllegalArgumentException::class.java) {
            EncoderInput.byteLayout(ByteBuffer.allocate(64), YuvConvert.CF_NV12, 4, 4, -8, 0)
        }
        assertThrows(IllegalArgumentException::class.java) {
            EncoderInput.byteLayout(ByteBuffer.allocate(64), YuvConvert.CF_NV12, 4, 4, 2, 0)
        }
        assertThrows(IllegalArgumentException::class.java) {
            EncoderInput.byteLayout(ByteBuffer.allocate(64), YuvConvert.CF_I420, 4, 4, 7, 0)
        }
        assertThrows(IllegalArgumentException::class.java) {
            EncoderInput.byteLayout(ByteBuffer.allocate(64), YuvConvert.CF_I420, 4, 4, 0, 5)
        }
        // Stride 0 and slice height 0 take the frame size: NV12 chroma starts after 4 x 4 luma samples.
        val zero = EncoderInput.byteLayout(ByteBuffer.allocate(64), YuvConvert.CF_NV12, 4, 4, 0, 0)
        assertEquals(16, zero.u.base)
        assertEquals(17, zero.v.base)
        assertEquals(4, zero.y.rowStride)
        assertEquals(24, zero.sizeBytes)
    }

    // ---- T7 to T9: presentation clock ----

    @Test fun t07_firstFrameIsZeroAndSpacingFollowsFifteenFps() {
        val clock = EncoderClock(15)
        assertEquals(0L, clock.next(1000L))
        assertEquals(66_000L, clock.next(1066L))
        assertEquals(132_000L, clock.next(1132L))
    }

    @Test fun t08_standStillOrBackwardsClockStepsOneNominalFrameAndKeepsIncreasing() {
        val equal = EncoderClock(15)
        assertEquals(0L, equal.next(1000L))
        assertEquals(66_000L, equal.next(1000L))
        assertEquals(132_000L, equal.next(1066L))

        val back = EncoderClock(15)
        assertEquals(0L, back.next(1000L))
        assertEquals(66_000L, back.next(1066L))
        assertEquals(132_000L, back.next(500L))
        assertEquals(198_000L, back.next(566L))

        back.reset()
        assertEquals(0L, back.next(2000L))
    }

    @Test fun t09_captureTimeOfAnOutputUnitIsTheCaptureTimeOfItsOwnFrame() {
        val clock = EncoderClock(15)
        clock.next(1000L)
        clock.next(1066L)
        clock.next(1132L)
        assertEquals(1000L, clock.captureMsOf(0L))
        assertEquals(1066L, clock.captureMsOf(66_000L))
        // Never issued: maps to the frame just before it.
        assertEquals(1066L, clock.captureMsOf(70_000L))
    }

    // ---- T10 to T13: output drain ----

    private fun unit(pts: Long) = EncodedUnit(ByteArray(1), false, pts)

    /** Runs one drain. Each poll advances the fake monotonic clock by the step's nanoseconds after it returns. */
    private fun drain(awaitPtsUs: Long?, steps: List<Pair<Long, EncoderPoll>>): Pair<List<EncodedUnit>, List<Long>> {
        var now = 0L
        val timeouts = ArrayList<Long>()
        var i = 0
        val out = EncoderDrain.collect(awaitPtsUs, { now }) { timeoutUs ->
            timeouts.add(timeoutUs)
            val (advanceNs, result) = steps[i++]
            now += advanceNs
            result
        }
        return out to timeouts
    }

    @Test fun t10_waitBudgetShrinksByElapsedTimeAndStopsAtTheFrame() {
        val (out, timeouts) = drain(
            66_000L,
            listOf(
                5_000_000L to EncoderPoll.NoFrame,
                5_000_000L to EncoderPoll.NoFrame,
                0L to EncoderPoll.Frame(unit(66_000L)),
                0L to EncoderPoll.Empty,
            ),
        )
        assertEquals(listOf(20_000L, 15_000L, 10_000L, 0L), timeouts)
        assertEquals(listOf(66_000L), out.map { it.ptsUs })
    }

    @Test fun t11_lateFrameDoesNotEndTheWaitForTheFrameThatIsDue() {
        val (out, timeouts) = drain(
            66_000L,
            listOf(
                0L to EncoderPoll.Frame(unit(0L)),
                0L to EncoderPoll.Frame(unit(66_000L)),
                0L to EncoderPoll.Empty,
            ),
        )
        assertEquals(listOf(20_000L, 20_000L, 0L), timeouts)
        assertEquals(listOf(0L, 66_000L), out.map { it.ptsUs })
    }

    @Test fun t12_spentBudgetGivesZeroTimeoutAndEmptyReturnsAtOnce() {
        val (out, timeouts) = drain(
            66_000L,
            listOf(
                25_000_000L to EncoderPoll.NoFrame,
                0L to EncoderPoll.Empty,
            ),
        )
        assertEquals(listOf(20_000L, 0L), timeouts)
        assertEquals(emptyList<Long>(), out.map { it.ptsUs })
    }

    @Test fun t13_withoutASubmittedFrameEveryPollIsNonBlockingAndReadyFramesAreKept() {
        val (out, timeouts) = drain(
            null,
            listOf(
                0L to EncoderPoll.Frame(unit(1L)),
                0L to EncoderPoll.Frame(unit(2L)),
                0L to EncoderPoll.Empty,
            ),
        )
        assertEquals(listOf(0L, 0L, 0L), timeouts)
        assertEquals(listOf(1L, 2L), out.map { it.ptsUs })
    }
}
