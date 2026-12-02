package network.conet.chat

import java.nio.ByteBuffer
import java.nio.ByteOrder

/** r2 decrypted CVC2 24-byte header; payloadLen follows at offset 24. */
object VoiceV4Cvc2Header {
    const val LENGTH = 24
    const val SEQ_OFFSET = 4
    const val MAX_SEQ = 0xffffffffL
    data class Header(val kind: Int, val role: Int, val flags: Int, val seq: Long, val captureMs: Long,
                      val frameId: Long, val fragIdx: Int, val fragCnt: Int)

    fun parse(plain: ByteArray): Header? {
        if (plain.size < LENGTH || (plain[0].toInt() and 0xff) != 2) return null
        val b = ByteBuffer.wrap(plain).order(ByteOrder.BIG_ENDIAN)
        val kind = plain[1].toInt() and 0xff
        val role = plain[2].toInt() and 0xff
        if (kind !in 0..2 || role !in 0..1 || plain[3].toInt() != 0) return null
        val seq = b.getInt(SEQ_OFFSET).toLong() and MAX_SEQ
        if (seq == MAX_SEQ) return null
        val fragIdx = b.getShort(20).toInt() and 0xffff
        val fragCnt = b.getShort(22).toInt() and 0xffff
        if (fragCnt != 1 || fragIdx != 0) return null
        return Header(kind, role, plain[3].toInt() and 0xff, seq, b.getLong(8),
            b.getInt(16).toLong() and MAX_SEQ, fragIdx, fragCnt)
    }

    /** Per direction and per channel; ordering is left to the playback buffer. */
    class SeenSequences {
        private val window = 4096L
        private val seen = HashSet<Long>()
        private var highest = -1L
        @Synchronized fun admit(seq: Long): Boolean {
            if (seq !in 0 until MAX_SEQ || (highest >= window && seq <= highest - window)) return false
            if (!seen.add(seq)) return false
            if (seq > highest) {
                highest = seq
                seen.removeIf { it <= highest - window }
            }
            return true
        }
    }
}
