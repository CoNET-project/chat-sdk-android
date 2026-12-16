package network.conet.chat.media

/**
 * Annex-B parsing for BV01 keyframes. Pure Kotlin, no platform classes.
 * A keyframe is accepted for decoding only when it carries a complete SPS and PPS; the SPS gives the decoder key.
 */
internal object AnnexB {
    /** Profile, constraint flags and level from the SPS of a keyframe (bytes after the NAL header). */
    data class Config(val profile: Int, val constraint: Int, val level: Int)

    /**
     * The config of a keyframe, or null when the SPS or the PPS is missing, or the SPS is too short to hold
     * profile, constraint and level, or the SPS header has the forbidden bit set.
     */
    fun config(annexB: ByteArray): Config? {
        val list = nals(annexB)
        val sps = list.firstOrNull { it[0] == 7 } ?: return null
        val pps = list.firstOrNull { it[0] == 8 } ?: return null
        if (sps[2] - sps[1] < 4) return null          // header + profile + constraint + level
        if (pps[2] - pps[1] < 2) return null          // header + at least one byte
        val b = sps[1]
        if ((annexB[b].toInt() and 0x80) != 0) return null
        return Config(annexB[b + 1].toInt() and 0xFF, annexB[b + 2].toInt() and 0xFF, annexB[b + 3].toInt() and 0xFF)
    }

    /** NAL units as [type, start, end) index triples; start is the NAL header byte. */
    private fun nals(d: ByteArray): List<IntArray> {
        val out = ArrayList<IntArray>()
        var sc = startCodeAt(d, 0)
        while (sc >= 0) {
            val begin = sc + 3
            val next = startCodeAt(d, begin)
            var end = if (next < 0) d.size else next
            while (end > begin && d[end - 1].toInt() == 0) end--   // trailing zeros, incl. a 4-byte start code's leading zero
            if (end > begin) out.add(intArrayOf(d[begin].toInt() and 0x1F, begin, end))
            sc = next
        }
        return out
    }

    private fun startCodeAt(d: ByteArray, from: Int): Int {
        var k = from
        while (k + 2 < d.size) {
            if (d[k].toInt() == 0 && d[k + 1].toInt() == 0 && d[k + 2].toInt() == 1) return k
            k++
        }
        return -1
    }
}
