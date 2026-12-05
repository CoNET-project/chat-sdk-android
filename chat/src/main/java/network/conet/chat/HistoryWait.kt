package network.conet.chat

import network.conet.chat.localread.LocalPage
import network.conet.chat.localread.LocalSource
import network.conet.chat.localread.LocalViewport
import network.conet.chat.nativekey.MnemonicSetStore
import network.conet.chat.nativekey.NativeWalletVault
import network.conet.chat.nativekey.NoKeyGate
import network.conet.chat.nativekey.StoreAccountView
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

    /**
     * Owners whose store prepare failed (⑫, G6). Such an owner gets no further prepare result, so a request that finds its store not ready is ended with its
     * kind code instead of parking on STORE. Identity, as the waits compare owners. Cleared when the owner is replaced or torn down, and when a later prepare
     * of the owner succeeds.
     */
    private val failedOwners: MutableSet<O> = java.util.Collections.newSetFromMap(java.util.IdentityHashMap<O, Boolean>())

    /** Test hook (⑬): how many owners are kept as failed. Read-only; no behaviour depends on it. */
    internal val failedOwnerCount: Int get() = failedOwners.size

    private fun isCurrent(owner: O): Boolean = HistoryRequestOwnership.isCurrent(owner, currentOwner(), isDestroyed(owner))

    private fun park(e: HistoryParkRegistry.Entry<O>, wait: HistoryParkRegistry.Wait) {
        e.wait = wait
        registry.park(e)
    }

    /**
     * A request whose store is not readable yet waits for the store's prepare (STORE). A locked wait comes only from a verdict (F8): the serve always
     * passes SESSION, so the old LOCKED branch was never reached.
     */
    private fun unreadyWait(): HistoryParkRegistry.Wait = HistoryParkRegistry.Wait.STORE

    /**
     * A request whose store is not ready (⑫, G6). When the prepare of its owner failed, no prepare result is left to end a STORE wait, so the request is ended
     * now with its kind code. Otherwise it parks STORE and waits for the prepare.
     */
    private fun waitForPrepareOrEnd(e: HistoryParkRegistry.Entry<O>, owner: O) {
        if (owner in failedOwners) return e.answer(false, null, e.kind.failCode)
        park(e, unreadyWait())
    }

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
        val e = HistoryParkRegistry.Entry<O>(reqId = reqId, kind = kind, wait = hint, owner = null, serve = serve, reply = reply)
        // N7, F2: the first serve and the owner read run on the main thread, the thread of every adopt and drain. A session adopted in between cannot
        // leave the request with no owner. F1: a throw ends this request only, with its own failure code, as a drain does (serveItem).
        post {
            e.owner = currentOwner()
            registry.serveItem(e)
        }
    }

    /**
     * The store reported NotReady. A drain that ran while the read was in flight has already passed this request, so it is served again at once
     * instead of parking (N1, the lost-wakeup window). Otherwise a ready store (data key not held) parks LOCKED for the unlock; a store that is not
     * ready parks STORE (ended by its prepare). A locked wait comes only from a verdict (F8).
     */
    private fun parkNotReady(e: HistoryParkRegistry.Entry<O>, store: HistoryStorePort, seqAtStart: Long) {
        // G1: the re-serve runs through serveItem, as a drain does: a throw answers it with its kind code and does not escape the store callback.
        if (drainSeq != seqAtStart) return registry.serveItem(e)
        if (store.isReady()) return park(e, HistoryParkRegistry.Wait.LOCKED)
        val owner = e.owner ?: return park(e, unreadyWait())
        waitForPrepareOrEnd(e, owner)
    }

    fun serveRead(e: HistoryParkRegistry.Entry<O>, options: JSONObject?, hint: HistoryParkRegistry.Wait) {
        val owner = e.owner ?: return park(e, hint)
        if (!isCurrent(owner)) return e.answer(false, null, OWNER_CHANGED)
        val store = readable(owner) ?: return waitForPrepareOrEnd(e, owner)
        val seqAtStart = drainSeq
        store.readLocalThenRestore(options) { outcome ->
            post {
                if (!isCurrent(owner)) return@post e.answer(false, null, OWNER_CHANGED)
                when (outcome) {
                    BeamioConetChatHistoryStore.ReadOutcome.NotReady -> parkNotReady(e, store, seqAtStart)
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
        val store = storeOf(owner)?.takeIf { it.isReady() } ?: return waitForPrepareOrEnd(e, owner)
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
                        BeamioConetChatHistoryStore.LoadOutcome.NOT_READY -> parkNotReady(e, store, seqAtStart)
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
        val store = storeOf(owner) ?: return waitForPrepareOrEnd(e, owner)
        val page = read(store) ?: return waitForPrepareOrEnd(e, owner)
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
        e.settlesWithGate = verdict is HistoryVerdict.Park && verdict.gate
        when (verdict) {
            is HistoryVerdict.Park -> park(e, verdict.wait)
            HistoryVerdict.NoKey -> e.answer(false, null, NoKeyGate.NO_KEY)
            HistoryVerdict.Serve -> serve(HistoryParkRegistry.Wait.SESSION)
        }
    }

    /** The prepare of [owner]'s store completed. A failure ends that owner's store waits with their error; a locked wait keeps waiting (J72). */
    fun onPrepared(owner: O, ok: Boolean) {
        if (ok) {
            failedOwners.remove(owner)
        } else {
            // ⑫ (G6): the failure is kept for this owner until it is replaced or a later prepare succeeds.
            // ⑬ (review): a destroyed owner (replaced or torn down) is not kept. Its late failure may arrive after onOwnerReplaced, and nothing would remove it.
            if (!isDestroyed(owner)) failedOwners.add(owner)
            registry.failWhere({ it.owner === owner && it.wait == HistoryParkRegistry.Wait.STORE }, { it.kind.failCode })
        }
        drain()
    }

    /** startFromStore did not establish a session. Only the waits with no session end; a locked wait is not an error (J58, J41). */
    fun onStartFromStoreFailed() {
        // F4: a request waiting for the gate (an unknown snapshot, an open adoption) is not ended by the failure code. The drain judges the gate again:
        // a settled no-key answers no_key, and an unsettled gate parks again.
        registry.failWhere({ it.owner == null && it.wait == HistoryParkRegistry.Wait.SESSION && !it.settlesWithGate }, { it.kind.failCode })
        drain()
        // G2: the drain may re-park a gate wait as an ordinary SESSION wait (its verdict is NOT_READY). That wait is then ended here with its kind code, as F4
        // states for an ordinary SESSION wait. A settled no-key never gets here: the drain answers it no_key itself (judged). This failure event has passed, so this is the last end.
        registry.failWhere({ it.owner == null && it.wait == HistoryParkRegistry.Wait.SESSION && !it.settlesWithGate }, { it.kind.failCode })
    }

    /**
     * A real storage failure after a verified passcode (F3). The locked waits of [owner] take the store path, and then end as a failed prepare ends the
     * store waits: with their kind's code. A wrong passcode is a refusal before this point (passcodeUnlockAnswer) and never reaches here, so the locked
     * waits keep waiting for a retry (N5). [owner] is null when no session exists; its locked waits then end the same way.
     */
    fun onStorageOpenFailed(owner: O?) {
        registry.rewaitWhere({ it.owner === owner && it.wait == HistoryParkRegistry.Wait.LOCKED }, HistoryParkRegistry.Wait.STORE)
        registry.failWhere({ it.owner === owner && it.wait == HistoryParkRegistry.Wait.STORE }, { it.kind.failCode })
        drain()
    }

    /**
     * A committed pwaWalletSync write (J74). The write is an unlock event for the locked waits: they are served again, and one that is still locked
     * parks again. A write does not end any wait by itself.
     */
    fun onWalletCommitted() = drain()

    /** The session of [old] is replaced. Its waits end with history_owner_changed (the StaleSession clear). */
    fun onOwnerReplaced(old: O) {
        registry.failWhere({ it.owner === old }, { OWNER_CHANGED })
        failedOwners.remove(old)
    }

    /** The identity clear (endPageSession). Every wait ends with history_owner_changed and nothing is left behind (J72 ③). */
    fun onTeardown() {
        registry.failWhere({ true }, { OWNER_CHANGED })
        failedOwners.clear()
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

    /**
     * The request waits for [wait], the state the gate names now. [gate] marks a wait for the gate to settle (an unknown snapshot or an open
     * adoption): a failed startFromStore does not end it, the drain judges it again (F4).
     */
    class Park(val wait: HistoryParkRegistry.Wait, val gate: Boolean = false) : HistoryVerdict()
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
        !f.snapshotKnown -> HistoryVerdict.Park(HistoryParkRegistry.Wait.SESSION, gate = true)
        f.storageLocked -> HistoryVerdict.Park(HistoryParkRegistry.Wait.LOCKED)
        // G0 while the adoption is open is not final: the request waits for the gate to settle (N5(2), F4).
        f.answer == NoKeyGate.NO_KEY -> if (f.adoptionOpen) HistoryVerdict.Park(HistoryParkRegistry.Wait.SESSION, gate = true) else HistoryVerdict.NoKey
        f.answer == NoKeyGate.NOT_READY -> HistoryVerdict.Park(if (f.storeIsV3) HistoryParkRegistry.Wait.LOCKED else HistoryParkRegistry.Wait.SESSION)
        else -> HistoryVerdict.Serve
    }
}

/**
 * F parity: the facts a history request reads, built from the values the module reads (the vault snapshot, the store and the adoption state). Pure: the
 * JVM tests drive it with [NativeWalletVault.State] and [MnemonicSetStore.Current] values. [storeNow] is called only on the G0 path, as handleCommandInner
 * reads the store only there (its main-thread read is a residual, F9b).
 */
internal object HistoryGateFacts {
    fun of(
        type: String,
        redoBlocked: Boolean,
        snap: NativeWalletVault.State?,
        keyOnly: Boolean,
        sessionReady: Boolean,
        readyEoa: String?,
        adoptionSettled: Boolean,
        adoptionInFlight: Boolean,
        storeNow: () -> MnemonicSetStore.Current,
    ): HistoryFacts {
        val adoptionOpen = !adoptionSettled || adoptionInFlight
        if (snap == null) return HistoryFacts(redoBlocked, false, false, "", false, adoptionOpen)
        if (NoKeyGate.storageAnswer(type, snap) != null) return HistoryFacts(redoBlocked, true, true, "", false, adoptionOpen)
        val gate = NoKeyGate.gateOf(snap, sessionReady, keyOnly = keyOnly)
        var storeIsV3 = false
        val commandGate = if (gate == NoKeyGate.Gate.G0) {
            val store = storeNow()
            storeIsV3 = StoreAccountView.of(store, readyEoa) is StoreAccountView.View.V3
            NoKeyGate.commandGate(snap, sessionReady, keyOnly, store, readyEoa)
        } else {
            gate
        }
        return HistoryFacts(redoBlocked, true, false, NoKeyGate.answerFor(type, commandGate), storeIsV3, adoptionOpen)
    }
}
