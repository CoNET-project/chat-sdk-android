package network.conet.chat

/**
 * Protocol item 4 (no-page history prewarm, Android SDK): the pure gate that decides whether a prewarm may start or retry. It holds no clock
 * and no thread: the caller passes the time, and the module calls [decide] inside its lock (single flight, M4).
 *
 * The budget and the retry gaps are implementation parameters from the r1 design, not owner rulings. They are fixed here so the JVM tests can
 * pin them.
 */
internal object HistoryWarm {
    /** Budget for taking new records in one pass. It stops new records only; see HistoryStore.warmSync. */
    const val BUDGET_MS = 30_000L

    /** At most this many attempts per session; the first one is not a retry. */
    const val MAX_ATTEMPTS = 3

    /** Gap before the retry that follows attempt n (1-based): 30 s, then 2 min, then 5 min. */
    private val RETRY_GAP_MS = longArrayOf(30_000L, 120_000L, 300_000L)

    /** Prewarm state of one session. OK, EMPTY_CONFIRMED and CLOSED are terminal. */
    enum class State { IDLE, RUNNING, OK, EMPTY_CONFIRMED, FAILED, INCOMPLETE, CLOSED }

    enum class Decision { START, WAIT, NONE }

    /**
     * May a prewarm start now?
     * - Never when the session is not warm-allowed (WAKE sessions), already has a page history store, is destroyed, or has no signer.
     * - Never while a pass runs (single flight), and never after a terminal state.
     * - A failed or incomplete pass is retried only after its gap, and at most [MAX_ATTEMPTS] times in all.
     * [WAIT] means "not yet": nothing schedules a timer, so the next call from an existing trigger decides again.
     */
    fun decide(
        warmAllowed: Boolean,
        hasPageHistory: Boolean,
        destroyed: Boolean,
        signerReady: Boolean,
        state: State,
        attempts: Int,
        lastAttemptMs: Long,
        nowMs: Long,
    ): Decision {
        if (!warmAllowed || hasPageHistory || destroyed || !signerReady) return Decision.NONE
        return when (state) {
            State.IDLE -> Decision.START
            State.FAILED, State.INCOMPLETE -> {
                if (attempts >= MAX_ATTEMPTS) return Decision.NONE
                if (attempts <= 0) return Decision.START
                val gap = RETRY_GAP_MS[attempts - 1]
                if (nowMs - lastAttemptMs >= gap) Decision.START else Decision.WAIT
            }
            State.RUNNING, State.OK, State.EMPTY_CONFIRMED, State.CLOSED -> Decision.NONE
        }
    }

    /** The state after one pass ended with [result]. CANCELLED means the store was destroyed, so the session's prewarm is closed. */
    fun afterResult(result: BeamioConetChatHistoryStore.WarmResult): State = when (result) {
        BeamioConetChatHistoryStore.WarmResult.OK -> State.OK
        BeamioConetChatHistoryStore.WarmResult.EMPTY_CONFIRMED -> State.EMPTY_CONFIRMED
        BeamioConetChatHistoryStore.WarmResult.INCOMPLETE -> State.INCOMPLETE
        BeamioConetChatHistoryStore.WarmResult.FAILED -> State.FAILED
        BeamioConetChatHistoryStore.WarmResult.CANCELLED -> State.CLOSED
    }

    /** Gap in ms before the retry after [attempts] passes, for logs and tests. */
    fun gapAfter(attempts: Int): Long = if (attempts <= 0) 0L else RETRY_GAP_MS[minOf(attempts, RETRY_GAP_MS.size) - 1]
}
