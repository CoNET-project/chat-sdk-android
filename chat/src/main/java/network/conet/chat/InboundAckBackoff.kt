package network.conet.chat

/**
 * Retry delays for a mailbox ACK that failed after the copy was stored (plan S1, iOS 134): 30 s, doubling, capped at 600 s.
 * Pure values, so the schedule is unit-tested.
 */
internal object InboundAckBackoff {
    const val FIRST_DELAY_MS: Long = 30_000L
    const val CAP_DELAY_MS: Long = 600_000L

    /** Delay before retry [attempt] (1 is the first retry). */
    fun delayMs(attempt: Int): Long {
        var delay = FIRST_DELAY_MS
        for (i in 1 until attempt) {
            delay = minOf(delay * 2, CAP_DELAY_MS)
        }
        return delay
    }
}
