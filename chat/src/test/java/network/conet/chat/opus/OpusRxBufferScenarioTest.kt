package network.conet.chat.opus

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.MessageDigest

/**
 * Receive-buffer scenarios S1-S7 (addendum-rx-buffer, 2026-12-16).
 *
 * Virtual clock: frame n is due at 60*n ms; the playout pulls one 60 ms block every 60 ms. The native codec is a
 * deterministic stand-in, so these run without the host libopus: a packet carries its frame id, decode returns
 * TAG + id as PCM, PLC returns 1 and silence is 0. Sender timeline indices are BASE + frame index (captureMs / 60).
 */
class OpusRxBufferScenarioTest {

    private class Arrival(val atMs: Long, val index: Long, val frameId: Int)

    /** Stand-in for BeamioOpusNativeApi: deterministic, counts PLC, FEC and decoder creations. */
    private class TaggedNative : BeamioOpusNativeApi {
        var decoderCreates = 0
        var plcCalls = 0
        var fecCalls = 0

        override fun encoderCreate(sampleRateHz: Int, channels: Int, errorOut: IntArray): Long {
            errorOut[0] = 0
            return 1L
        }
        override fun encoderDestroy(handle: Long) = Unit
        override fun encoderSetBitrate(handle: Long, bitrateBps: Int): Int = 0
        override fun encoderSetInbandFec(handle: Long, enable: Int): Int = 0
        override fun encoderSetPacketLossPerc(handle: Long, percent: Int): Int = 0
        override fun encoderGetLookahead(handle: Long, lookaheadOut: IntArray): Int {
            lookaheadOut[0] = 0
            return 0
        }
        override fun encode(handle: Long, pcm: ShortArray, frameSamples: Int, out: ByteArray, maxOutBytes: Int): Int {
            val id = pcm[0].toInt()
            out[0] = (id shr 8).toByte()
            out[1] = id.toByte()
            return 2
        }
        override fun decoderCreate(sampleRateHz: Int, channels: Int, errorOut: IntArray): Long {
            decoderCreates++
            errorOut[0] = 0
            return 2L
        }
        override fun decoderDestroy(handle: Long) = Unit
        override fun decode(
            handle: Long,
            data: ByteArray?,
            dataLen: Int,
            pcm: ShortArray,
            frameSamples: Int,
            decodeFec: Int,
        ): Int {
            val value = if (data == null) {
                plcCalls++
                1
            } else {
                val id = ((data[0].toInt() and 0xff) shl 8) or (data[1].toInt() and 0xff)
                if (decodeFec == 1) {
                    fecCalls++
                    id - 1 + TAG
                } else {
                    id + TAG
                }
            }
            pcm.fill(value.toShort())
            return frameSamples
        }
    }

    private enum class Kind { SILENCE, PLC, NORMAL, FEC }

    private class Run(
        val arrivals: List<Arrival>,
        val blocks: List<ShortArray>,
        val pullTimes: List<Long>,
        val accepted: Set<Int>,
        val drops: Map<String, Int>,
        val native: TaggedNative,
        val evictions: Int,
        val interrupts: Int,
    ) {
        val kinds: List<Kind> = blocks.map { b ->
            when {
                b.all { it.toInt() == 0 } -> Kind.SILENCE
                b.all { it.toInt() == 1 } -> Kind.PLC
                (b[0] - TAG) in accepted -> Kind.NORMAL
                else -> Kind.FEC
            }
        }
        val plc: Int get() = native.plcCalls
        val fec: Int get() = native.fecCalls
        val resets: Int get() = native.decoderCreates - 1

        /** Frame ids played as normal audio, with arrival-to-playout delay in ms. */
        val played: List<Pair<Int, Long>> = kinds.indices.filter { kinds[it] == Kind.NORMAL }.map { i ->
            val id = blocks[i][0] - TAG
            val arrival = arrivals.first { it.frameId == id }.atMs
            id to (pullTimes[i] - arrival)
        }
        val playedIds: Set<Int> get() = played.map { it.first }.toSet()
        val unplayed: Set<Int> get() = accepted - playedIds
        val delays: Map<Int, Long> get() = played.toMap()

        /** Silence blocks between the first and the last content block, in samples. */
        val silenceInsideSamples: Int get() {
            val content = kinds.indices.filter { kinds[it] != Kind.SILENCE }
            if (content.isEmpty()) return 0
            return kinds.subList(content.first(), content.last()).count { it == Kind.SILENCE } * BeamioOpusCodec.FRAME_SAMPLES
        }

        val digest: String get() {
            val bb = ByteBuffer.allocate(blocks.sumOf { it.size } * 2).order(ByteOrder.LITTLE_ENDIAN)
            blocks.forEach { b -> b.forEach { bb.putShort(it) } }
            return MessageDigest.getInstance("SHA-256").digest(bb.array()).joinToString("") { "%02x".format(it) }
        }

        fun report(name: String) {
            println(
                "RXB_METRIC $name accepted=${accepted.size} drops=$drops plc=$plc fec=$fec resets=$resets evictions=$evictions " +
                    "silenceInsideSamples=$silenceInsideSamples unplayed=${unplayed.size} " +
                    "delayMin=${delays.values.minOrNull()} delayMax=${delays.values.maxOrNull()} sha=${digest.take(16)}",
            )
        }
    }

    private companion object {
        const val TAG = 1000
        const val BASE = 1_000_000L
        const val PULLS = 1200
    }

    private fun container(frameId: Int): ByteArray =
        BopuV1.build(
            BeamioOpusCodec.FRAME_MS,
            fec = BeamioOpusCodec.INBAND_FEC,
            packets = listOf(byteArrayOf((frameId shr 8).toByte(), frameId.toByte())),
        )

    private fun stream(
        count: Int,
        lost: Set<Int> = emptySet(),
        at: (Int) -> Long = { 60L * it },
        index: (Int) -> Long = { it.toLong() },
        shiftIdx: Long = 0L,
    ): List<Arrival> = (0 until count).filter { it !in lost }.map { n ->
        Arrival(at(n), BASE + index(n) + shiftIdx, n)
    }

    private fun run(arrivals: List<Arrival>): Run {
        val native = TaggedNative()
        var now = 0L
        val pipe = OpusAudioPipe(BeamioOpusCodec(bitrateBps = 20_000, native = native)) { now }
        val sorted = arrivals.sortedBy { it.atMs }
        val accepted = HashSet<Int>()
        val drops = HashMap<String, Int>()
        val blocks = ArrayList<ShortArray>()
        val pullTimes = ArrayList<Long>()
        var ai = 0
        var evictions = 0
        var interrupts = 0
        pipe.use { p ->
            for (k in 0 until PULLS) {
                val t = 60L * (k + 1)
                while (ai < sorted.size && sorted[ai].atMs <= t) {
                    val a = sorted[ai++]
                    now = a.atMs
                    val r = p.receive(a.index, container(a.frameId))
                    if (r is ReceiveResult.Dropped) drops[r.reason] = (drops[r.reason] ?: 0) + 1 else accepted.add(a.frameId)
                }
                now = t
                blocks.add(p.pull(BeamioOpusCodec.FRAME_SAMPLES))
                pullTimes.add(t)
            }
            evictions = p.capacityEvictionCount()
            interrupts = p.interruptionCount()
        }
        return Run(arrivals, blocks, pullTimes, accepted, drops, native, evictions, interrupts)
    }

    // S1: in order, nothing lost.
    @Test
    fun s1InOrderThousandFrames() {
        val r = run(stream(1000))
        r.report("S1")
        assertEquals(1000, r.accepted.size)
        assertTrue("no drops, got ${r.drops}", r.drops.isEmpty())
        assertEquals(0, r.plc)
        assertEquals(0, r.fec)
        assertEquals(0, r.resets)
        assertEquals("no accepted frame may be lost to overflow", emptySet<Int>(), r.unplayed)
    }

    // S2: every 10th frame lost.
    @Test
    fun s2EveryTenthFrameLost() {
        val base = run(stream(1000))
        val lost = (0 until 1000).filter { it % 10 == 9 }.toSet()
        val r = run(stream(1000, lost = lost))
        r.report("S2")
        assertTrue("no late or duplicate drops, got ${r.drops}", r.drops.isEmpty())
        assertEquals("FEC equals the losses that have a successor (tail excluded)", lost.size - 1, r.fec)
        assertEquals("no PLC outside the stream tail", 0, r.plc)
        assertEquals(0, r.resets)
        assertEquals("no overflow", emptySet<Int>(), r.unplayed)
        assertEquals("no silence between start and tail", 0, r.silenceInsideSamples)
        for ((id, d) in r.delays) assertEquals("delay of frame $id must not change with loss", base.delays[id], d)
    }

    // S3a: two consecutive frames lost (120 ms): PLC for the first, FEC for the second.
    @Test
    fun s3aTwoConsecutiveLost() {
        val r = run(stream(1000, lost = setOf(500, 501)))
        r.report("S3a")
        assertEquals(1, r.plc)
        assertEquals(1, r.fec)
        assertEquals(0, r.resets)
        assertEquals(0, r.silenceInsideSamples)
    }

    // S3b: three consecutive frames lost (180 ms): no fill, one reset, delay not increased.
    @Test
    fun s3bThreeConsecutiveLost() {
        val base = run(stream(1000))
        val r = run(stream(1000, lost = setOf(500, 501, 502)))
        r.report("S3b")
        assertEquals(0, r.plc)
        assertEquals(0, r.fec)
        assertEquals(1, r.resets)
        val worstBase = base.delays.values.maxOrNull() ?: 0L
        for ((id, d) in r.delays) if (id >= 503) assertTrue("frame $id delay $d > baseline max $worstBase", d <= worstBase)
    }

    // S4: adjacent pairs arrive swapped; output must equal the in-order run sample by sample.
    @Test
    fun s4AdjacentSwapGivesInOrderOutput() {
        val base = run(stream(1000))
        // Only frames 500 and 501 are swapped: 501 arrives at 29990 ms, 500 at 29995 ms, both before the pull at 30000 ms.
        val r = run(stream(1000, at = { n -> when (n) { 500 -> 29_995L; 501 -> 29_990L; else -> 60L * n } }))
        r.report("S4")
        assertTrue("no drops, got ${r.drops}", r.drops.isEmpty())
        assertEquals(0, r.plc)
        assertEquals(0, r.fec)
        assertEquals(0, r.resets)
        assertEquals(base.digest, r.digest)
    }

    // S5: sender silent for 2 s (captureMs jumps 2100 ms = 35 indices), then 100 frames.
    @Test
    fun s5SenderSilenceThenResume() {
        val arrivals = stream(
            200,
            at = { n -> if (n < 100) 60L * n else 60L * n + 2100L },
            index = { n -> if (n < 100) n.toLong() else n + 35L },
        )
        val r = run(arrivals)
        r.report("S5")
        assertTrue("PLC output must not exceed 120 ms, plc=${r.plc}", r.plc * 2880 <= 5760)
        val resumed = (100 until 200).filter { it in r.playedIds }
        assertEquals("all 100 resumed frames accepted and played", 100, resumed.size)
        assertEquals("all 100 resumed frames accepted", 200, r.accepted.size)
        val startDelay = r.delays[0] ?: error("frame 0 not played")
        for (id in 100 until 200) {
            val d = r.delays[id] ?: continue
            assertTrue("resumed frame $id delay $d > start delay $startDelay", d <= startDelay)
        }
        assertEquals(1, r.resets)
    }

    // S6: frames arrive continuously, captureMs jumps 300 ms (5 indices) once: no fill, all later frames played.
    @Test
    fun s6TimelineJumpWithoutLoss() {
        val base = run(stream(200))
        val r = run(stream(200, index = { n -> if (n < 100) n.toLong() else n + 5L }))
        r.report("S6")
        assertEquals(0, r.plc)
        assertEquals(0, r.fec)
        assertEquals(1, r.resets)
        assertEquals("every following frame played", 100, r.playedIds.count { it >= 100 })
        val cutPreJump = r.accepted.count { it < 100 && it !in r.playedIds }
        println("RXB_METRIC S6 preJumpFramesCutByInterruption=$cutPreJump")
        val startDelay = base.delays[0] ?: error("frame 0 not played")
        for ((id, d) in r.delays) if (id >= 100) assertTrue("frame $id delay $d > start delay $startDelay", d <= startDelay)
    }

    // S7: a global shift of every captureMs (multiple of 60 ms) must not change output or silence pattern.
    @Test
    fun s7ClockShiftLeavesOutputUnchanged() {
        // +-5000 ms is not a multiple of 60 ms; 5040 ms (84 frames) is used instead and reported.
        val shiftsMs = listOf(-3_600_000L, -5_040L, 0L, 5_040L, 3_600_000L)
        val lostTenth = (0 until 1000).filter { it % 10 == 9 }.toSet()
        val digestsS1 = HashSet<String>()
        val digestsS2 = HashSet<String>()
        val patternsS2 = HashSet<List<Kind>>()
        for (ms in shiftsMs) {
            val shift = ms / 60
            val s1 = run(stream(1000, shiftIdx = shift))
            digestsS1.add(s1.digest)
            val s2 = run(stream(1000, lost = lostTenth, shiftIdx = shift))
            digestsS2.add(s2.digest)
            patternsS2.add(s2.kinds)
            println("RXB_METRIC S7 shiftMs=$ms S1sha=${s1.digest.take(16)} S2sha=${s2.digest.take(16)}")
        }
        assertEquals("S1 output identical for every shift", 1, digestsS1.size)
        assertEquals("S2 output identical for every shift", 1, digestsS2.size)
        assertEquals("S2 silence/content pattern identical", 1, patternsS2.size)
    }
}
