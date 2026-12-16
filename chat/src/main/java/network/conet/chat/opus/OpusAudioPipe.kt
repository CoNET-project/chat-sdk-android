package network.conet.chat.opus

import java.util.ArrayDeque
import java.util.TreeMap

/** Outcome of [OpusAudioPipe.receive]. */
sealed class ReceiveResult {
    object Accepted : ReceiveResult()
    data class Dropped(val reason: String) : ReceiveResult()
}

/**
 * One audio object per call generation (VoIP, 48 kHz mono, 60 ms frames).
 *
 * - [offerPcm] captures and encodes one frame into a BOPU v1 container; it never waits on the network.
 * - [receive] takes an already-authenticated media frame (seq from the outer CVC2 header) and reorders it.
 * - [pull] returns PCM on the playout clock; underrun yields silence and re-buffers.
 * - [close] revokes the object: queues are cleared and late results are never delivered.
 *
 * Buffer constants are the proposal initial values from the Opus plan (180 ms reorder hold,
 * 300 ms start, 480 ms total capacity) and are kept in one place in [Companion].
 *
 * Before playout begins, frames are only held (not decoded), so an earlier frame that arrives
 * later is placed in front of the first one (addendum-rx-buffer-2 section 5 item 5).
 */
class OpusAudioPipe(
    private val codec: BeamioOpusCodec,
    private val clockMs: () -> Long,
) : AutoCloseable {

    private val lock = Any()
    private var closed = false
    private val outgoing = ArrayDeque<ByteArray>()
    private val reorder = TreeMap<Long, Pending>()
    private var begun = false
    private var nextSeq: Long = -1L
    private val playout = ArrayDeque<ShortArray>()
    private var bufferedSamples = 0
    private var playing = false
    private var pending: ShortArray? = null
    private var pendingOffset = 0
    private var fecRecovered = 0
    private var plcConcealed = 0
    private var interruptions = 0
    private var capacityEvictions = 0
    private var evictedSinceLastPull = 0
    private var gapSinceMs: Long = -1L

    private class Pending(val arrivedMs: Long, val frame: BopuFrame)

    /**
     * Capture one 60 ms frame (plan signature offerPcm(pcm, rate, tickMs)), encode it into a container and queue it.
     * Returns false when closed or when [rate] is not 48000. [tickMs] is the capture tick in milliseconds;
     * it is recorded by the caller's timeline and does not change the encoded bytes.
     * The oldest queued container is dropped past the cap.
     */
    fun offerPcm(pcm: ShortArray, rate: Int, tickMs: Long): Boolean {
        synchronized(lock) {
            if (closed) return false
            if (rate != BeamioOpusCodec.SAMPLE_RATE_HZ) return false
            if (pcm.size != BeamioOpusCodec.FRAME_SAMPLES) return false
            val packet = codec.encode(pcm)
            val container = BopuV1.build(BeamioOpusCodec.FRAME_MS, fec = BeamioOpusCodec.INBAND_FEC, packets = listOf(packet))
            if (outgoing.size >= MAX_OUTGOING_FRAMES) outgoing.pollFirst()
            outgoing.addLast(container)
            return true
        }
    }

    /** Drain queued containers in capture order. */
    fun drainOutgoing(): List<ByteArray> {
        synchronized(lock) {
            val out = ArrayList<ByteArray>(outgoing.size)
            while (outgoing.isNotEmpty()) out.add(outgoing.pollFirst())
            return out
        }
    }

    fun receive(seq: Long, container: ByteArray): ReceiveResult {
        synchronized(lock) {
            if (closed) return ReceiveResult.Dropped("closed")
            val frame = try {
                BopuV1.parse(container)
            } catch (e: BopuFormatException) {
                return ReceiveResult.Dropped("format")
            }
            if (!BopuV1.isProductionPacketSize(frame)) return ReceiveResult.Dropped("production_size")
            if (begun && seq < nextSeq) return ReceiveResult.Dropped("late")
            if (reorder.containsKey(seq)) return ReceiveResult.Dropped("duplicate")
            reorder[seq] = Pending(clockMs(), frame)
            if (begun) flushLocked() else beginIfReadyLocked()
            return ReceiveResult.Accepted
        }
    }

    /** Return exactly [samples] PCM values on the playout clock. */
    fun pull(samples: Int): ShortArray {
        synchronized(lock) {
            val out = ShortArray(samples)
            if (closed) return out
            if (!begun) beginIfReadyLocked()
            if (!begun) return out
            flushLocked()
            // Re-prime by age: the oldest held frame has waited START_MS, so the head gap is resolved now.
            var forced = false
            if (!playing && bufferedSamples < START_SAMPLES && reorder.isNotEmpty() && ageOfOldestLocked() >= START_MS) {
                while (reorder.isNotEmpty()) resolveHeadGapLocked()
                forced = true
            }
            // The playout head needs more than the queue holds: a short gap is concealed now, without waiting.
            while (playing && bufferedSamples < samples && reorder.isNotEmpty()) {
                if (reorder.firstKey() - nextSeq > MAX_CONCEAL_FRAMES) break
                resolveHeadGapLocked()
            }
            if (!playing && (bufferedSamples >= START_SAMPLES || forced)) playing = true
            settleEvictionsLocked()
            if (!playing) return out
            var written = 0
            while (written < samples) {
                if (pending == null) {
                    val next = playout.pollFirst()
                    if (next == null) {
                        playing = false
                        break
                    }
                    pending = next
                    pendingOffset = 0
                }
                val src = pending!!
                val n = minOf(src.size - pendingOffset, samples - written)
                System.arraycopy(src, pendingOffset, out, written, n)
                pendingOffset += n
                written += n
                bufferedSamples -= n
                if (pendingOffset >= src.size) pending = null
            }
            return out
        }
    }

    /** Gap recoveries so far: (FEC from the next packet, PLC). Read-only counters for receipts. */
    fun recoveryCounts(): Pair<Int, Int> = synchronized(lock) { Pair(fecRecovered, plcConcealed) }

    /** Long-gap interruptions so far (decoder resets). Read-only counter for receipts. */
    internal fun interruptionCount(): Int = synchronized(lock) { interruptions }

    /** Test probe: buffered playout audio in milliseconds. */
    internal fun bufferedMsForTest(): Int = synchronized(lock) { bufferedSamples / SAMPLES_PER_MS }

    /** Frames dropped from playout by the capacity cap (oldest first). Read-only counter for receipts. */
    internal fun capacityEvictionCount(): Int = synchronized(lock) { capacityEvictions }

    override fun close() {
        synchronized(lock) {
            if (closed) return
            closed = true
            outgoing.clear()
            reorder.clear()
            playout.clear()
            pending = null
            bufferedSamples = 0
            playing = false
            codec.close()
        }
    }

    /**
     * Start playout when: five frames (300 ms) are in a run; or the earliest held frame (lowest seq) has waited
     * [START_MS] (a short first phrase then silence still plays, addendum-rx-tx-decouple-2 item 2); or five frames
     * have waited [HOLD_MS] with a gap; or the reorder window is exceeded.
     */
    private fun beginIfReadyLocked() {
        if (begun || reorder.isEmpty()) return
        val first = reorder.firstKey()
        var run = 1L
        while (reorder.containsKey(first + run)) run++
        val oldest = reorder.values.minOf { it.arrivedMs }
        val byAge = clockMs() - reorder.getValue(first).arrivedMs >= START_MS
        val ready = run * BeamioOpusCodec.FRAME_MS >= START_MS || byAge ||
            (reorder.size * BeamioOpusCodec.FRAME_MS >= START_MS && clockMs() - oldest >= HOLD_MS) ||
            reorder.size > REORDER_WINDOW_MAX
        if (!ready) return
        begun = true
        nextSeq = first
        gapSinceMs = if (reorder.size > run) oldest else -1L
        emitContiguousLocked()
        if (byAge) playing = true
    }

    private fun ageOfOldestLocked(): Long = clockMs() - reorder.values.minOf { it.arrivedMs }

    /** Move in-order frames to playout. Gap rules are in [resolveHeadGapLocked]. */
    private fun flushLocked() {
        if (closed || !begun) return
        emitContiguousLocked()
        while (reorder.isNotEmpty() && (reorder.size > REORDER_WINDOW_MAX || gapHoldExpiredLocked())) {
            resolveHeadGapLocked()
        }
    }

    /**
     * Playout-side gap rules (addendum-rx-buffer, 2026-12-16). Every decision uses only the local clock [clockMs];
     * peer capture timing enters only as relative frame positions (seq differences).
     *  - Contiguous frames move to playout as they arrive.
     *  - A gap of at most [MAX_CONCEAL_FRAMES] frames is concealed when the playout head needs it (FEC from the
     *    frame after a lost frame when that frame carries FEC, otherwise PLC). A gap still open after
     *    [HOLD_MS] from its appearance is concealed the same way.
     *  - A longer gap is an interruption: no per-frame concealment; the decoder is reset and the next frame
     *    continues. Audio already decoded before the gap keeps playing.
     *  - Reorder overflow past [REORDER_WINDOW_MAX] resolves the head gap at once by the same rules.
     */
    private fun gapHoldExpiredLocked(): Boolean = gapSinceMs >= 0L && clockMs() - gapSinceMs >= HOLD_MS

    private fun emitContiguousLocked() {
        while (nextSeq >= 0) {
            val head = reorder.remove(nextSeq) ?: break
            emit(codec.decode(head.frame.packets[0]))
            nextSeq++
        }
        gapSinceMs = when {
            reorder.isEmpty() -> -1L
            gapSinceMs >= 0L -> gapSinceMs
            else -> clockMs()
        }
    }

    /** Precondition: [nextSeq] is missing and [reorder] is not empty (a later frame is buffered). */
    private fun resolveHeadGapLocked() {
        val firstPresent = reorder.firstKey()
        val missing = firstPresent - nextSeq
        if (missing <= MAX_CONCEAL_FRAMES) {
            for (slot in nextSeq until firstPresent) {
                val after = reorder[slot + 1]
                if (after != null && after.frame.fec) {
                    emit(codec.decode(after.frame.packets[0], decodeFec = true))
                    fecRecovered++
                } else {
                    emit(codec.decode(null))
                    plcConcealed++
                }
            }
        } else {
            codec.resetDecoder()
            interruptions++
        }
        nextSeq = firstPresent
        gapSinceMs = -1L
        emitContiguousLocked()
    }

    private fun emit(pcm: ShortArray) {
        playout.addLast(pcm)
        bufferedSamples += pcm.size
        while (bufferedSamples > CAPACITY_SAMPLES && playout.isNotEmpty()) {
            val dropped = playout.pollFirst()
            bufferedSamples -= dropped.size
            evictedSinceLastPull += dropped.size
            capacityEvictions++
        }
    }

    /** Evicted audio longer than 120 ms since the last pull is an interruption: no concealment, decoder reset. */
    private fun settleEvictionsLocked() {
        if (evictedSinceLastPull > MAX_CONCEAL_MS * SAMPLES_PER_MS) {
            codec.resetDecoder()
            interruptions++
        }
        evictedSinceLastPull = 0
    }

    companion object {
        /** Proposal initial value (Opus plan): reorder hold 180 ms. */
        const val HOLD_MS: Long = 180
        /** Proposal initial value: start playout after 300 ms buffered. */
        const val START_MS: Int = 300
        /** Proposal initial value: total buffer capacity 480 ms. */
        const val CAPACITY_MS: Int = 480
        const val REORDER_WINDOW_MAX: Int = 12
        const val MAX_OUTGOING_FRAMES: Int = 8
        /** Gaps up to this length are concealed; longer gaps are interruptions (120 ms). */
        private const val MAX_CONCEAL_MS: Int = 120
        private const val MAX_CONCEAL_FRAMES: Int = MAX_CONCEAL_MS / BeamioOpusCodec.FRAME_MS

        private const val SAMPLES_PER_MS: Int = BeamioOpusCodec.SAMPLE_RATE_HZ / 1000
        const val START_SAMPLES: Int = START_MS * SAMPLES_PER_MS
        const val CAPACITY_SAMPLES: Int = CAPACITY_MS * SAMPLES_PER_MS
    }
}

/**
 * Media control caps burst (CONTRACT-V4 r16 section 3A.4, rule 1): after the media channel is active,
 * send voice_media_caps_v1 at these offsets from active, and once more on the first valid remote caps.
 */
object MediaCapsBurst {
    internal val OFFSETS_MS: List<Long> = listOf(0L, 500L, 1500L, 4000L, 8000L)

    /** Absolute send instants for one active moment. */
    internal fun dueSendTimes(activeAtMs: Long): List<Long> = OFFSETS_MS.map { activeAtMs + it }
}
