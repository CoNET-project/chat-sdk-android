package network.conet.chat.media

/**
 * Inner media kind from the decrypted CVC2 payload (section 3A, D4 / D575 blocker 2).
 * BOPU, BV01, BPCM and BJP2 magics are always media and never JSON control. A JSON object is kind=2 control.
 * BOPU must go to the Opus audio object only, never to a raw PCM path.
 */
enum class MediaKind { BOPU, BV01, BPCM, BJP2, CONTROL_JSON, UNKNOWN }

object MediaFrameKind {
    private val BOPU = byteArrayOf(0x42, 0x4F, 0x50, 0x55)
    private val BV01 = byteArrayOf(0x42, 0x56, 0x30, 0x31)
    private val BPCM = byteArrayOf(0x42, 0x50, 0x43, 0x4D)
    private val BJP2 = byteArrayOf(0x42, 0x4A, 0x50, 0x32)

    fun classify(payload: ByteArray): MediaKind {
        if (payload.size >= 4) {
            val head = payload.copyOfRange(0, 4)
            return when {
                head.contentEquals(BOPU) -> MediaKind.BOPU
                head.contentEquals(BV01) -> MediaKind.BV01
                head.contentEquals(BPCM) -> MediaKind.BPCM
                head.contentEquals(BJP2) -> MediaKind.BJP2
                else -> if (payload[0] == '{'.code.toByte()) MediaKind.CONTROL_JSON else MediaKind.UNKNOWN
            }
        }
        return if (payload.isNotEmpty() && payload[0] == '{'.code.toByte()) MediaKind.CONTROL_JSON else MediaKind.UNKNOWN
    }
}
