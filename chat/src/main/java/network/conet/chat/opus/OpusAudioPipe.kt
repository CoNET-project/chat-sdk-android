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
 */
class OpusAudioPipe(
    private val codec: BeamioOpusCodec,
    private val clockMs: () -> Long,
) : AutoCloseable {

    private val lock = Any()
    private var closed = false
    private val outgoing = ArrayDeque<ByteArray>()
    private val reorder = TreeMap<Long, Pending>()
    private var nextSeq: Long = -1L
    private val playout = ArrayDeque<ShortArray>()
    private var bufferedSamples = 0
    private var playing = false
    private var pending: ShortArray? = null
    private var pendingOffset = 0
    private var fecRecovered = 0
    private var plcConcealed = 0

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
            if (nextSeq >= 0 && seq < nextSeq) return ReceiveResult.Dropped("late")
            if (reorder.containsKey(seq)) return ReceiveResult.Dropped("duplicate")
            if (nextSeq < 0) nextSeq = seq
            reorder[seq] = Pending(clockMs(), frame)
            flushLocked()
            return ReceiveResult.Accepted
        }
    }

    /** Return exactly [samples] PCM values on the playout clock. */
    fun pull(samples: Int): ShortArray {
        synchronized(lock) {
            val out = ShortArray(samples)
            if (closed) return out
            flushLocked()
            if (!playing && bufferedSamples >= START_SAMPLES) playing = true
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

    /** Move in-order frames to playout. A gap is skipped only after [HOLD_MS] or past [REORDER_WINDOW_MAX]. */
    private fun flushLocked() {
        if (closed) return
        while (nextSeq >= 0) {
            val head = reorder[nextSeq]
            if (head != null) {
                reorder.remove(nextSeq)
                emit(codec.decode(head.frame.packets[0]))
                nextSeq++
                continue
            }
            if (reorder.isEmpty()) break
            val earliest = reorder.firstEntry().value.arrivedMs
            val timedOut = clockMs() - earliest >= HOLD_MS
            val overWindow = reorder.size > REORDER_WINDOW_MAX
            if (!timedOut && !overWindow) break
            // Gap at nextSeq: use the following packet's FEC when it carries one, otherwise PLC.
            val after = reorder[nextSeq + 1]
            if (after != null && after.frame.fec) {
                emit(codec.decode(after.frame.packets[0], decodeFec = true))
                fecRecovered++
            } else {
                emit(codec.decode(null))
                plcConcealed++
            }
            nextSeq++
        }
    }

    private fun emit(pcm: ShortArray) {
        playout.addLast(pcm)
        bufferedSamples += pcm.size
        while (bufferedSamples > CAPACITY_SAMPLES && playout.isNotEmpty()) {
            val dropped = playout.pollFirst()
            bufferedSamples -= dropped.size
        }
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
    val OFFSETS_MS: List<Long> = listOf(0L, 500L, 1500L, 4000L, 8000L)

    /** Absolute send instants for one active moment. */
    fun dueSendTimes(activeAtMs: Long): List<Long> = OFFSETS_MS.map { activeAtMs + it }
}
