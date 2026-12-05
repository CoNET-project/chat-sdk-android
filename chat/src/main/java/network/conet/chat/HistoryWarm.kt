package network.conet.chat

import network.conet.chat.localread.AndroidSqlDb
import network.conet.chat.localread.SqlDb
import java.io.File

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

    /**
     * F-1: the only constructor of a prewarm store, used by the module's buildWarmStore and by the JVM tests. autoFlush is false: the store
     * arms no write timer and no head poll, so after its pass nothing runs by itself. writesEnabled is fixed to false (R-3): a prewarm never
     * writes, and the JVM tests that need a writer build the store through the constructor. The parameters after [log] are the constructor's own;
     * the module passes its Android values for the first ones, tests pass JVM stand-ins.
     */
    fun newStore(
        eoa: String,
        chainId: Int,
        conetRpcUrl: String,
        ipfsBaseUrl: String,
        ipfsWriteBaseUrl: String?,
        apiBaseUrl: String,
        registryAddress: String,
        log: (level: String, message: String) -> Unit,
        storageDir: File?,
        net: HistoryNet? = null,
        clock: HistoryClock? = null,
        signer: HistorySigner? = null,
        dbRootProvider: (() -> ByteArray?)? = null,
        sqlDbFactory: (File?) -> SqlDb = { AndroidSqlDb.open(it) },
        replaceFile: (File, File) -> Boolean = { from, to -> from.renameTo(to) },
    ): BeamioConetChatHistoryStore = BeamioConetChatHistoryStore(
        eoa = eoa,
        chainId = chainId,
        conetRpcUrl = conetRpcUrl,
        ipfsBaseUrl = ipfsBaseUrl,
        ipfsWriteBaseUrl = ipfsWriteBaseUrl,
        apiBaseUrl = apiBaseUrl,
        registryAddress = registryAddress,
        log = log,
        storageDir = storageDir,
        net = net,
        clock = clock,
        signer = signer,
        autoFlush = false,
        dbRootProvider = dbRootProvider,
        sqlDbFactory = sqlDbFactory,
        writesEnabled = false,
        replaceFile = replaceFile,
    )

    /**
     * F-2: the store that takes over the session's prewarm from [current]. [current] is destroyed first, so its local file is closed before the
     * new store can open the same file: at most one prewarm store holds it at any time. Called under the module lock.
     */
    fun replaceStore(
        current: BeamioConetChatHistoryStore?,
        onFailed: () -> Unit = {},
        build: () -> BeamioConetChatHistoryStore,
    ): BeamioConetChatHistoryStore {
        current?.destroy()
        return try {
            build()
        } catch (t: Throwable) {
            // R-1: the old store is already closed and no new one exists; the caller records FAILED and drops the reference.
            onFailed()
            throw t
        }
    }
}

/**
 * J71 and J72: the requests that wait for their end condition. Pure: no Android types, so the JVM tests drive every end event.
 * Nothing here sets a time limit. Each request is answered once ([Entry.answer]; the first answer wins) and leaves the registry when it ends.
 */
internal class HistoryParkRegistry<O : Any>(
    /** Receives a throwable from one item of a drain. The module logs its class name only; the tests record it (N4). */
    private val onItemFailed: (Throwable) -> Unit = {},
) {
    /** The error a request gets when its wait ends in a real failure. These are the existing public codes. */
    enum class Kind(val failCode: String) {
        READ("history_read_failed"),
        LOAD("history_load_incomplete"),
        PAGE("history_read_failed"),
    }

    /**
     * What the request waits for: a session (SESSION), an unlock of a locked store (LOCKED), a store not prepared yet (STORE, ended by its prepare),
     * or a blocked clear redo (CLEAR, drained when a redo succeeds; N3). Only the teardown and the owner change end a CLEAR wait as well.
     */
    enum class Wait { SESSION, LOCKED, STORE, CLEAR }

    class Entry<O : Any>(
        val reqId: Any?,
        val kind: Kind,
        var wait: Wait,
        var owner: O?,
        /** Retries the request once: it answers, or parks again with its wait. */
        val serve: (Entry<O>) -> Unit,
        private val reply: (ok: Boolean, result: Any?, error: String?) -> Unit,
    ) {
        /**
         * F4: the wait is for the gate to settle (an unknown snapshot or an open adoption). A failed startFromStore judges it again, so a settled
         * no-key answers no_key, instead of ending it with the failure code.
         */
        var settlesWithGate: Boolean = false

        private var answered = false

        @Synchronized
        private fun claim(): Boolean {
            if (answered) return false
            answered = true
            return true
        }

        @Synchronized
        fun isAnswered(): Boolean = answered

        /** The one answer of this request. A later answer is dropped. */
        fun answer(ok: Boolean, result: Any?, error: String?) {
            if (claim()) reply(ok, result, error)
        }
    }

    private val entries = ArrayList<Entry<O>>()

    /** Registers [e] to wait for its [Entry.wait]. An answered request is not registered. */
    fun park(e: Entry<O>) {
        synchronized(this) {
            if (!e.isAnswered() && entries.none { it === e }) entries.add(e)
        }
    }

    /** Waiting requests that have no session yet take [current] as their owner, once the session exists. */
    fun adoptOwner(current: O) {
        synchronized(this) { entries.filter { it.owner == null }.forEach { it.owner = current } }
    }

    /**
     * Retries every waiting request once. A request that is still not ready parks again. One item that throws is answered with its own failure
     * code and removed; the rest of the batch is still served (N4).
     */
    fun drain() {
        val batch = synchronized(this) { ArrayList(entries).also { entries.clear() } }
        for (e in batch) if (!e.isAnswered()) serveItem(e)
    }

    /**
     * Runs one item's serve. A throw ends that item only: it leaves the registry, the hook gets the throwable, and it is answered with its own failure
     * code (F1, N4). The answer is guarded as well, so a reply that throws does not stop the rest of a batch (F9c).
     */
    fun serveItem(e: Entry<O>) {
        try {
            e.serve(e)
        } catch (t: Exception) {
            forget(e)
            onItemFailed(t)
            answerGuarded(e, e.kind.failCode)
        }
    }

    /** Removes [e] from the registry without answering it. */
    fun forget(e: Entry<O>) {
        synchronized(this) { entries.removeAll { it === e } }
    }

    /** Answers [e] once with [code]; a reply that throws is reported to the hook and does not escape. */
    private fun answerGuarded(e: Entry<O>, code: String) {
        try {
            e.answer(false, null, code)
        } catch (t: Exception) {
            onItemFailed(t)
        }
    }

    /** Moves the matching waits to [wait] without ending them (F3: a locked wait takes the store path after a real storage failure). */
    fun rewaitWhere(match: (Entry<O>) -> Boolean, wait: Wait) {
        synchronized(this) { entries.filter(match).forEach { it.wait = wait } }
    }

    /** Ends every waiting request that matches with the error [code] of its entry. The others keep waiting. */
    fun failWhere(match: (Entry<O>) -> Boolean, code: (Entry<O>) -> String) {
        val hit = synchronized(this) {
            val found = entries.filter(match)
            entries.removeAll(found.toSet())
            found
        }
        for (e in hit) answerGuarded(e, code(e))
    }

    /** Requests still waiting. Zero after a teardown: nothing is left behind. */
    fun size(): Int = synchronized(this) { entries.size }
}
