package network.conet.chat.media

/**
 * BV01 video fragment container (CONTRACT-V4 section 3A.2). Little-endian 24-byte header followed by fragData.
 *
 * Offset  Field
 * 0-3     magic "BV01"
 * 4       codec: 1 = H.264 (preferred), 2 = VP8 (secondary)
 * 5       flags: bit0 keyframe, bit1 config carried in this fragment, bits 2-7 must be 0
 * 6       fragIdx, 0-based, must be below fragCnt
 * 7       fragCnt, 1..4 (more than 4 is dropped)
 * 8-9     width, u16 LE, 1..1920
 * 10-11   height, u16 LE, 1..1920
 * 12-15   frameId, u32 LE
 * 16-23   captureMs, u64 LE
 * 24..    fragData, 1..8880 bytes
 *
 * A whole packet is at most 8904 bytes.
 */
internal object Bv01 {
    const val HEADER_BYTES: Int = 24
    const val MAX_FRAG_PAYLOAD: Int = 8880
    const val MAX_PACKET_BYTES: Int = 8904
    const val MAX_FRAG_CNT: Int = 4
    const val MAX_DIM: Int = 1920
    const val REASSEMBLY_TIMEOUT_MS: Long = 350L
    const val KEEP_LAST_INCOMPLETE: Int = 3
    const val CODEC_H264: Int = 1
    const val CODEC_VP8: Int = 2
    const val FLAG_KEYFRAME: Int = 0x01
    const val FLAG_CONFIG: Int = 0x02
    private const val RESERVED_FLAG_MASK: Int = 0xFC
    private val MAGIC: ByteArray = byteArrayOf(0x42, 0x56, 0x30, 0x31) // "BV01"

    class Frame(
        val codec: Int,
        val flags: Int,
        val fragIdx: Int,
        val fragCnt: Int,
        val width: Int,
        val height: Int,
        val frameId: Long,
        val captureMs: Long,
        val fragData: ByteArray,
    )

    sealed class Parsed {
        class Ok(val frame: Frame) : Parsed()
        class Reject(val reason: String) : Parsed()
    }

    /** Parses one BV01 packet. Checks run in the contract order; the first failing check gives the reason code. */
    fun parse(b: ByteArray): Parsed {
        if (b.size < HEADER_BYTES) return Parsed.Reject("too_short")
        if (!b.copyOfRange(0, 4).contentEquals(MAGIC)) return Parsed.Reject("bad_magic")
        val codec = u8(b, 4)
        if (codec != CODEC_H264 && codec != CODEC_VP8) return Parsed.Reject("bad_codec")
        val flags = u8(b, 5)
        if ((flags and RESERVED_FLAG_MASK) != 0) return Parsed.Reject("reserved_flags")
        val fragCnt = u8(b, 7)
        if (fragCnt !in 1..MAX_FRAG_CNT) return Parsed.Reject("bad_frag_cnt")
        val fragIdx = u8(b, 6)
        if (fragIdx >= fragCnt) return Parsed.Reject("frag_idx_oob")
        val width = u16(b, 8)
        if (width !in 1..MAX_DIM) return Parsed.Reject("bad_width")
        val height = u16(b, 10)
        if (height !in 1..MAX_DIM) return Parsed.Reject("bad_height")
        if (b.size > MAX_PACKET_BYTES) return Parsed.Reject("oversize")
        if (b.size == HEADER_BYTES) return Parsed.Reject("bad_frag_len")
        val data = b.copyOfRange(HEADER_BYTES, b.size)
        return Parsed.Ok(Frame(codec, flags, fragIdx, fragCnt, width, height, u32(b, 12), u64(b, 16), data))
    }

    /** MIME type for a BV01 codec code, or null for an unknown code. */
    fun mimeFor(codec: Int): String? = when (codec) {
        CODEC_H264 -> "video/avc"
        CODEC_VP8 -> "video/x-vnd.on2.vp8"
        else -> null
    }

    /**
     * Splits one encoded frame into BV01 packets. Returns null when the frame needs more than [maxFrag] fragments:
     * the caller then lowers the resolution, and never sends a frame with more than four fragments.
     * The keyframe bit is set on every fragment, the config bit only on fragment 0.
     */
    fun packetize(
        codec: Int,
        flags: Int,
        width: Int,
        height: Int,
        frameId: Long,
        captureMs: Long,
        encoded: ByteArray,
        maxFrag: Int,
    ): List<ByteArray>? {
        require(codec == CODEC_H264 || codec == CODEC_VP8) { "codec $codec" }
        require(maxFrag in 1..MAX_FRAG_CNT) { "maxFrag $maxFrag" }
        require(width in 1..MAX_DIM && height in 1..MAX_DIM) { "size ${width}x$height" }
        require(encoded.isNotEmpty()) { "empty frame" }
        val fragCnt = (encoded.size + MAX_FRAG_PAYLOAD - 1) / MAX_FRAG_PAYLOAD
        if (fragCnt > maxFrag) return null
        val chunk = (encoded.size + fragCnt - 1) / fragCnt
        val out = ArrayList<ByteArray>(fragCnt)
        for (i in 0 until fragCnt) {
            val from = i * chunk
            val to = minOf(encoded.size, from + chunk)
            val fragFlags = (flags and FLAG_KEYFRAME) or (if (i == 0) flags and FLAG_CONFIG else 0)
            val p = ByteArray(HEADER_BYTES + (to - from))
            MAGIC.copyInto(p, 0)
            p[4] = codec.toByte()
            p[5] = fragFlags.toByte()
            p[6] = i.toByte()
            p[7] = fragCnt.toByte()
            putU16(p, 8, width)
            putU16(p, 10, height)
            putU32(p, 12, frameId)
            putU64(p, 16, captureMs)
            encoded.copyInto(p, HEADER_BYTES, from, to)
            out.add(p)
        }
        return out
    }

    private fun u8(b: ByteArray, i: Int): Int = b[i].toInt() and 0xFF

    private fun u16(b: ByteArray, i: Int): Int = u8(b, i) or (u8(b, i + 1) shl 8)

    private fun u32(b: ByteArray, i: Int): Long {
        var r = 0L
        for (k in 3 downTo 0) r = (r shl 8) or (u8(b, i + k).toLong())
        return r
    }

    private fun u64(b: ByteArray, i: Int): Long {
        var r = 0L
        for (k in 7 downTo 0) r = (r shl 8) or (u8(b, i + k).toLong())
        return r
    }

    private fun putU16(p: ByteArray, i: Int, v: Int) {
        p[i] = (v and 0xFF).toByte()
        p[i + 1] = ((v shr 8) and 0xFF).toByte()
    }

    private fun putU32(p: ByteArray, i: Int, v: Long) {
        for (k in 0 until 4) p[i + k] = ((v shr (8 * k)) and 0xFF).toByte()
    }

    private fun putU64(p: ByteArray, i: Int, v: Long) {
        for (k in 0 until 8) p[i + k] = ((v shr (8 * k)) and 0xFF).toByte()
    }
}
