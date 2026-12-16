package network.conet.chat.opus

/**
 * BOPU v1 inner audio container (CONTRACT-V4 r16 section 3A.1, little-endian).
 *
 * Offset  Field        Value
 * 0-3     magic        ASCII "BOPU"
 * 4       version      1
 * 5       flags        bit0 = FEC frame; bits 1-7 must be 0
 * 6       frameMs      20, 40 or 60
 * 7       frameCount   1..3, and frameMs * frameCount <= 60
 * 8-11    sampleRate   48000 (u32 LE)
 * 12..    frames[]     per frame: pktLen u16 LE (1..1275) followed by the packet bytes
 *
 * Whole container <= 1500 bytes. A production packet (Opus path) is <= 200 bytes;
 * that rule is checked separately by [isProductionPacketSize] and is not part of the container layer.
 */
object BopuV1 {
    internal const val VERSION: Int = 1
    internal const val SAMPLE_RATE_HZ: Int = 48_000
    internal const val HEADER_BYTES: Int = 12
    internal const val MAX_PACKET_BYTES: Int = 1275
    internal const val MAX_CONTAINER_BYTES: Int = 1500
    internal const val PRODUCTION_MAX_PACKET_BYTES: Int = 200
    internal const val FLAG_FEC: Int = 0x01
    private const val MAX_SPAN_MS: Int = 60

    private val MAGIC: ByteArray = byteArrayOf(0x42, 0x4F, 0x50, 0x55) // "BOPU"
    private val VALID_FRAME_MS: Set<Int> = setOf(20, 40, 60)

    /** Build one container. Throws [BopuFormatException] if any field is out of range. */
    internal fun build(frameMs: Int, fec: Boolean, packets: List<ByteArray>): ByteArray {
        if (frameMs !in VALID_FRAME_MS) throw BopuFormatException("frameMs $frameMs")
        if (packets.isEmpty() || packets.size > 3) throw BopuFormatException("frameCount ${packets.size}")
        if (frameMs * packets.size > MAX_SPAN_MS) throw BopuFormatException("span ${frameMs * packets.size}ms")
        var total = HEADER_BYTES
        for (p in packets) {
            if (p.isEmpty() || p.size > MAX_PACKET_BYTES) throw BopuFormatException("packet length ${p.size}")
            total += 2 + p.size
        }
        if (total > MAX_CONTAINER_BYTES) throw BopuFormatException("container length $total")
        val out = ByteArray(total)
        MAGIC.copyInto(out, 0)
        out[4] = VERSION.toByte()
        out[5] = (if (fec) FLAG_FEC else 0).toByte()
        out[6] = frameMs.toByte()
        out[7] = packets.size.toByte()
        putU32Le(out, 8, SAMPLE_RATE_HZ.toLong())
        var pos = HEADER_BYTES
        for (p in packets) {
            out[pos] = (p.size and 0xFF).toByte()
            out[pos + 1] = ((p.size ushr 8) and 0xFF).toByte()
            pos += 2
            p.copyInto(out, pos)
            pos += p.size
        }
        return out
    }

    /** Strict parse. Any format violation throws [BopuFormatException]; the caller drops the whole container. */
    internal fun parse(data: ByteArray): BopuFrame {
        if (data.size < HEADER_BYTES) throw BopuFormatException("container length ${data.size}")
        if (data.size > MAX_CONTAINER_BYTES) throw BopuFormatException("container length ${data.size}")
        for (i in MAGIC.indices) {
            if (data[i] != MAGIC[i]) throw BopuFormatException("bad magic")
        }
        val version = data[4].toInt() and 0xFF
        val flags = data[5].toInt() and 0xFF
        val frameMs = data[6].toInt() and 0xFF
        val frameCount = data[7].toInt() and 0xFF
        val rate = getU32Le(data, 8)
        if (version != VERSION) throw BopuFormatException("version $version")
        if ((flags and FLAG_FEC.inv()) != 0) throw BopuFormatException("reserved flags $flags")
        if (frameMs !in VALID_FRAME_MS) throw BopuFormatException("frameMs $frameMs")
        if (frameCount !in 1..3) throw BopuFormatException("frameCount $frameCount")
        if (frameMs * frameCount > MAX_SPAN_MS) throw BopuFormatException("span ${frameMs * frameCount}ms")
        if (rate != SAMPLE_RATE_HZ.toLong()) throw BopuFormatException("sampleRate $rate")
        val packets = ArrayList<ByteArray>(frameCount)
        var pos = HEADER_BYTES
        repeat(frameCount) {
            if (pos + 2 > data.size) throw BopuFormatException("truncated length")
            val len = (data[pos].toInt() and 0xFF) or ((data[pos + 1].toInt() and 0xFF) shl 8)
            pos += 2
            if (len !in 1..MAX_PACKET_BYTES) throw BopuFormatException("packet length $len")
            if (pos + len > data.size) throw BopuFormatException("truncated packet")
            packets.add(data.copyOfRange(pos, pos + len))
            pos += len
        }
        if (pos != data.size) throw BopuFormatException("trailing bytes")
        return BopuFrame(frameMs = frameMs, fec = (flags and FLAG_FEC) != 0, packets = packets)
    }

    /** True when every packet satisfies the production (Opus path) limit of 200 bytes. */
    internal fun isProductionPacketSize(frame: BopuFrame): Boolean =
        frame.packets.all { it.size <= PRODUCTION_MAX_PACKET_BYTES }

    /** Media-plain sniff: the container must start with the ASCII magic. Never a bare PCM path. */
    internal fun hasBopuMagic(data: ByteArray): Boolean =
        data.size >= 4 && data[0] == MAGIC[0] && data[1] == MAGIC[1] && data[2] == MAGIC[2] && data[3] == MAGIC[3]

    private fun putU32Le(out: ByteArray, at: Int, v: Long) {
        out[at] = (v and 0xFF).toByte()
        out[at + 1] = ((v ushr 8) and 0xFF).toByte()
        out[at + 2] = ((v ushr 16) and 0xFF).toByte()
        out[at + 3] = ((v ushr 24) and 0xFF).toByte()
    }

    private fun getU32Le(data: ByteArray, at: Int): Long =
        (data[at].toLong() and 0xFF) or
            ((data[at + 1].toLong() and 0xFF) shl 8) or
            ((data[at + 2].toLong() and 0xFF) shl 16) or
            ((data[at + 3].toLong() and 0xFF) shl 24)
}

data class BopuFrame(
    internal val frameMs: Int,
    internal val fec: Boolean,
    internal val packets: List<ByteArray>,
)

class BopuFormatException(message: String) : RuntimeException(message)
