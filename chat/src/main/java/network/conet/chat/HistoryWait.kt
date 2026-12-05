package network.conet.chat

import network.conet.chat.localread.LocalPage
import network.conet.chat.localread.LocalSource
import network.conet.chat.localread.LocalViewport
import network.conet.chat.nativekey.NoKeyGate
import org.json.JSONArray
import org.json.JSONObject

/**
 * The part of a history store the waits use. The module adapts [BeamioConetChatHistoryStore] to it ([BeamioHistoryStore]); the tests use a fake, so
 * the wait and answer rules run without the Android store (protocol item 4, commit 6).
 */
internal interface HistoryStorePort {
    fun isReady(): Boolean
    fun readLocalThenRestore(options: JSONObject?, completion: (BeamioConetChatHistoryStore.ReadOutcome) -> Unit)
    fun load(
        options: JSONObject?,
        emitBuffer: (peer: String, entries: List<BeamioConetChatHistoryStore.Entry>, isTail: Boolean) -> Unit,
        done: (BeamioConetChatHistoryStore.LoadOutcome) -> Unit,
    )
    /** The first page of [convKey], or null when the local store is not open. */
    fun openPage(convKey: String, vp: LocalViewport): LocalPage?
    /** The page strictly before [cursor], or null when the local store is not open. */
    fun olderPage(convKey: String, cursor: String, vp: LocalViewport): LocalPage?
}

/** The real store behind the port. The module builds one for each store it reads. */
internal class BeamioHistoryStore(private val store: BeamioConetChatHistoryStore) : HistoryStorePort {
    override fun isReady(): Boolean = store.isReady()

    override fun readLocalThenRestore(options: JSONObject?, completion: (BeamioConetChatHistoryStore.ReadOutcome) -> Unit) =
        store.readLocalThenRestore(options, completion)

    override fun load(
        options: JSONObject?,
        emitBuffer: (peer: String, entries: List<BeamioConetChatHistoryStore.Entry>, isTail: Boolean) -> Unit,
        done: (BeamioConetChatHistoryStore.LoadOutcome) -> Unit,
    ) = store.load(options, emitBuffer, done)

    override fun openPage(convKey: String, vp: LocalViewport): LocalPage? = store.localStore()?.openConversation(convKey, vp)

    override fun olderPage(convKey: String, cursor: String, vp: LocalViewport): LocalPage? =
        store.localStore()?.loadOlder(convKey, cursor, vp)
}

/**
 * The wait core of the history commands (J71, J72, F1, F2, F5). A request that cannot be answered yet waits in [registry] for its end event, and every
 * end answers it once. Nothing here has a timer: an end is an event, or the underlying IO timeout that the store reports as its own failure.
 *
 * The module supplies the session, the stores and the event sources; the tests supply fakes for all of them. [post] runs its work on the main thread
 * (the module passes the main poster), so a park caused by an asynchronous store callback is never interleaved with a drain.
 */
internal class HistoryWaitCore<O : Any>(
    private val post: (() -> Unit) -> Unit,
    private val currentOwner: () -> O?,
    private val isDestroyed: (O) -> Boolean,
    private val storeOf: (O) -> HistoryStorePort?,
    private val warmOf: (O) -> HistoryStorePort?,
    private val emitRows: (peer: String, entries: List<BeamioConetChatHistoryStore.Entry>, isTail: Boolean) -> Unit,
    private val renderPage: (LocalPage) -> Any,
    /** Receives a throwable from one waiting request during a drain (N4). The module logs the class name only. */
    onItemFailed: (Throwable) -> Unit = {},
) {
    val registry = HistoryParkRegistry<O>(onItemFailed)

    /**
     * Counts the drains (every end event passes through [drain]). Only the main thread moves it: serves run on the main thread (see [start]), so a
     * read that completes can see whether an end event ran while it was in flight (N1, the lost-wakeup window).
     */
    private var drainSeq = 0L

    private fun isCurrent(owner: O): Boolean = HistoryRequestOwnership.isCurrent(owner, currentOwner(), isDestroyed(owner))

    private fun park(e: HistoryParkRegistry.Entry<O>, wait: HistoryParkRegistry.Wait) {
        e.wait = wait
        registry.park(e)
    }

    /** A request whose store is not readable yet: a locked request waits for its unlock, the others for their store. */
    private fun unreadyWait(hint: HistoryParkRegistry.Wait): HistoryParkRegistry.Wait =
        if (hint == HistoryParkRegistry.Wait.LOCKED) HistoryParkRegistry.Wait.LOCKED else HistoryParkRegistry.Wait.STORE

    /** The store a read may use: the page store when ready, else the prewarm store when ready. */
    private fun readable(owner: O): HistoryStorePort? =
        storeOf(owner)?.takeIf { it.isReady() } ?: warmOf(owner)?.takeIf { it.isReady() }

    /** Serves a new request at once; each step that is not ready parks it. [hint] is the wait its gate state asks for (SESSION or LOCKED). */
    fun start(
        reqId: Any?,
        kind: HistoryParkRegistry.Kind,
        hint: HistoryParkRegistry.Wait,
        reply: (ok: Boolean, result: Any?, error: String?) -> Unit,
        serve: (HistoryParkRegistry.Entry<O>) -> Unit,
    ) {
        val e = HistoryParkRegistry.Entry<O>(reqId = reqId, kind = kind, wait = hint, owner = currentOwner(), serve = serve, reply = reply)
        // N7: the first serve runs on the main thread, the thread of every drain, so the readiness check and its park cannot interleave with a drain.
        post { serve(e) }
    }

    /**
     * The store reported NotReady. A drain that ran while the read was in flight has already passed this request, so it is served again at once
     * instead of parking (N1, the lost-wakeup window). Otherwise a ready store (data key not held) parks LOCKED for the unlock; a store that is not
     * ready parks by [unreadyWait]: STORE for a session hint (ended by its prepare), LOCKED for a locked hint (ended by the unlock, J72).
     */
    private fun parkNotReady(e: HistoryParkRegistry.Entry<O>, store: HistoryStorePort, hint: HistoryParkRegistry.Wait, seqAtStart: Long) {
        if (drainSeq != seqAtStart) return e.serve(e)
        park(e, if (store.isReady()) HistoryParkRegistry.Wait.LOCKED else unreadyWait(hint))
    }

    fun serveRead(e: HistoryParkRegistry.Entry<O>, options: JSONObject?, hint: HistoryParkRegistry.Wait) {
        val owner = e.owner ?: return park(e, hint)
        if (!isCurrent(owner)) return e.answer(false, null, OWNER_CHANGED)
        val store = readable(owner) ?: return park(e, unreadyWait(hint))
        val seqAtStart = drainSeq
        store.readLocalThenRestore(options) { outcome ->
            post {
                if (!isCurrent(owner)) return@post e.answer(false, null, OWNER_CHANGED)
                when (outcome) {
                    BeamioConetChatHistoryStore.ReadOutcome.NotReady -> parkNotReady(e, store, hint, seqAtStart)
                    BeamioConetChatHistoryStore.ReadOutcome.Failed -> e.answer(false, null, READ_FAILED)
                    is BeamioConetChatHistoryStore.ReadOutcome.Available ->
                        e.answer(true, JSONArray().also { arr -> outcome.entries.forEach { arr.put(it.toJson()) } }, null)
                }
            }
        }
    }

    fun serveLoad(e: HistoryParkRegistry.Entry<O>, options: JSONObject?, hint: HistoryParkRegistry.Wait) {
        val owner = e.owner ?: return park(e, hint)
        if (!isCurrent(owner)) return e.answer(false, null, OWNER_CHANGED)
        val store = storeOf(owner)?.takeIf { it.isReady() } ?: return park(e, unreadyWait(hint))
        val seqAtStart = drainSeq
        store.load(
            options,
            emitBuffer = { peer, entries, isTail ->
                // A late read from a replaced session must never publish rows into the new account's page.
                if (isCurrent(owner)) {
                    emitRows(peer, entries, isTail)
                }
            },
            done = { outcome ->
                post {
                    if (!isCurrent(owner)) return@post e.answer(false, null, OWNER_CHANGED)
                    when (outcome) {
                        BeamioConetChatHistoryStore.LoadOutcome.NOT_READY -> parkNotReady(e, store, hint, seqAtStart)
                        BeamioConetChatHistoryStore.LoadOutcome.FAILED,
                        BeamioConetChatHistoryStore.LoadOutcome.INCOMPLETE,
                        -> e.answer(false, null, LOAD_INCOMPLETE)
                        // A completed load is ok with a null result; the rows arrive as historyBuffer events (J71).
                        BeamioConetChatHistoryStore.LoadOutcome.ACCEPTED -> e.answer(true, JSONObject.NULL, null)
                    }
                }
            },
        )
    }

    /** historyOpenConversation and historyLoadOlder: the page from the local store. A locked store waits for its unlock (F5). */
    fun servePage(e: HistoryParkRegistry.Entry<O>, hint: HistoryParkRegistry.Wait, read: (HistoryStorePort) -> LocalPage?) {
        val owner = e.owner ?: return park(e, hint)
        if (!isCurrent(owner)) return e.answer(false, null, OWNER_CHANGED)
        val store = storeOf(owner) ?: return park(e, unreadyWait(hint))
        val page = read(store) ?: return park(e, unreadyWait(hint))
        when {
            // A cursor that does not decode is a malformed request, not a lock (F5). bad_request is the code of the other parameter checks.
            page.source == LocalSource.LOCKED && page.error == CURSOR_INVALID -> e.answer(false, null, BAD_REQUEST)
            // No data key: a successful page object with source locked is the old shape; the request waits for the unlock instead (F5).
            page.source == LocalSource.LOCKED -> park(e, HistoryParkRegistry.Wait.LOCKED)
            else -> e.answer(true, renderPage(page), null)
        }
    }

    /** An owner is current: the waits with no owner adopt it, and every wait is retried. */
    fun adopt(owner: O) {
        registry.adoptOwner(owner)
        drain()
    }

    /**
     * Retries every waiting request once, and each one judges the gate again through its serve (N2). A request that is still not ready parks again.
     * Every end event comes through here, so the drain counter [drainSeq] sees all of them.
     */
    fun drain() {
        drainSeq++
        registry.drain()
    }

    /**
     * A request's gate verdict for this event (N2, N3): no_key answers it as a late request would, the wait it names parks it (its [HistoryParkRegistry.Entry.wait]
     * is set, so a LOCKED or SESSION wait shows the state it is in), and a servable state runs [serve] with the wait for a store that is not ready.
     */
    fun judged(e: HistoryParkRegistry.Entry<O>, verdict: HistoryVerdict, serve: (HistoryParkRegistry.Wait) -> Unit) {
        when (verdict) {
            is HistoryVerdict.Park -> park(e, verdict.wait)
            HistoryVerdict.NoKey -> e.answer(false, null, NoKeyGate.NO_KEY)
            HistoryVerdict.Serve -> serve(HistoryParkRegistry.Wait.SESSION)
        }
    }

    /** The prepare of [owner]'s store completed. A failure ends that owner's store waits with their error; a locked wait keeps waiting (J72). */
    fun onPrepared(owner: O, ok: Boolean) {
        if (!ok) registry.failWhere({ it.owner === owner && it.wait == HistoryParkRegistry.Wait.STORE }, { it.kind.failCode })
        drain()
    }

    /** startFromStore did not establish a session. Only the waits with no session end; a locked wait is not an error (J58, J41). */
    fun onStartFromStoreFailed() {
        registry.failWhere({ it.owner == null && it.wait == HistoryParkRegistry.Wait.SESSION }, { it.kind.failCode })
    }

    /** An explicit unlock failure ends the locked waits with their kind code (J72 Q1). A wrong passcode is a retry and never reaches this. */
    fun onUnlockFailed() {
        registry.failWhere({ it.wait == HistoryParkRegistry.Wait.LOCKED }, { it.kind.failCode })
    }

    /**
     * A committed pwaWalletSync write (J74). The write is an unlock event for the locked waits: they are served again, and one that is still locked
     * parks again. A write does not end any wait by itself.
     */
    fun onWalletCommitted() = drain()

    /** The session of [old] is replaced. Its waits end with history_owner_changed (the StaleSession clear). */
    fun onOwnerReplaced(old: O) {
        registry.failWhere({ it.owner === old }, { OWNER_CHANGED })
    }

    /** The identity clear (endPageSession). Every wait ends with history_owner_changed and nothing is left behind (J72 ③). */
    fun onTeardown() {
        registry.failWhere({ true }, { OWNER_CHANGED })
    }

    companion object {
        const val READ_FAILED = "history_read_failed"
        const val LOAD_INCOMPLETE = "history_load_incomplete"
        const val OWNER_CHANGED = "history_owner_changed"
        const val BAD_REQUEST = "bad_request"
        const val CURSOR_INVALID = "cursor_invalid"
    }
}

/** What the gate says about a history request at this event (N2, N3). */
internal sealed class HistoryVerdict {
    /** The request may be served; the store decides what it still waits for. */
    object Serve : HistoryVerdict()

    /** The gate answers no_key, the same answer a late request gets. */
    object NoKey : HistoryVerdict()

    /** The request waits for [wait], the state the gate names now. */
    class Park(val wait: HistoryParkRegistry.Wait) : HistoryVerdict()
}

/**
 * The facts the gate reads for one history request. The module reads them on the main thread: the same checks as the history branches of
 * handleCommandInner, made again on every event.
 */
internal data class HistoryFacts(
    /** The clear redo is blocked (N3): the request waits for a successful redo. */
    val redoBlocked: Boolean,
    /** The vault snapshot is known. An unknown snapshot waits for the session (G0 and G1 before the snapshot is read). */
    val snapshotKnown: Boolean,
    /** A known snapshot that is storage-derived Locked (NoKeyGate.storageAnswer): the request waits for the unlock. */
    val storageLocked: Boolean,
    /** NoKeyGate.answerFor(type, commandGate) for a request that passed the storage checks. */
    val answer: String,
    /** The account the store names needs the passcode (G0 only). The request then waits for the unlock, not the prepare. */
    val storeIsV3: Boolean,
    /** The legacy adoption is unsettled or in flight, so G0 is not final yet. */
    val adoptionOpen: Boolean,
)

/** The gate verdict of one history request (N2, N3). Pure: the JVM tests drive every row. */
internal object HistoryWaitJudge {
    fun judge(f: HistoryFacts): HistoryVerdict = when {
        f.redoBlocked -> HistoryVerdict.Park(HistoryParkRegistry.Wait.CLEAR)
        !f.snapshotKnown -> HistoryVerdict.Park(HistoryParkRegistry.Wait.SESSION)
        f.storageLocked -> HistoryVerdict.Park(HistoryParkRegistry.Wait.LOCKED)
        // G0 while the adoption is open is not final: the request waits for the session (SESSION), as the module answers it (N5(2)).
        f.answer == NoKeyGate.NO_KEY -> if (f.adoptionOpen) HistoryVerdict.Park(HistoryParkRegistry.Wait.SESSION) else HistoryVerdict.NoKey
        f.answer == NoKeyGate.NOT_READY -> HistoryVerdict.Park(if (f.storeIsV3) HistoryParkRegistry.Wait.LOCKED else HistoryParkRegistry.Wait.SESSION)
        else -> HistoryVerdict.Serve
    }
}
