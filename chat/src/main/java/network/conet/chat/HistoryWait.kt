package network.conet.chat

import network.conet.chat.localread.LocalPage
import network.conet.chat.localread.LocalSource
import network.conet.chat.localread.LocalViewport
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
) {
    val registry = HistoryParkRegistry<O>()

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
        serve(e)
    }

    fun serveRead(e: HistoryParkRegistry.Entry<O>, options: JSONObject?, hint: HistoryParkRegistry.Wait) {
        val owner = e.owner ?: return park(e, hint)
        if (!isCurrent(owner)) return e.answer(false, null, OWNER_CHANGED)
        val store = readable(owner) ?: return park(e, unreadyWait(hint))
        store.readLocalThenRestore(options) { outcome ->
            post {
                if (!isCurrent(owner)) return@post e.answer(false, null, OWNER_CHANGED)
                when (outcome) {
                    // The store is ready and reports NotReady: its data key is not held, so the wait ends on the unlock.
                    BeamioConetChatHistoryStore.ReadOutcome.NotReady -> park(e, HistoryParkRegistry.Wait.LOCKED)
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
                        BeamioConetChatHistoryStore.LoadOutcome.NOT_READY ->
                            park(e, if (store.isReady()) HistoryParkRegistry.Wait.LOCKED else unreadyWait(hint))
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
        registry.drain()
    }

    /** Retries every waiting request once. A request that is still not ready parks again. */
    fun drain() = registry.drain()

    /** The prepare of [owner]'s store completed. A failure ends that owner's store waits with their error; a locked wait keeps waiting (J72). */
    fun onPrepared(owner: O, ok: Boolean) {
        if (!ok) registry.failWhere({ it.owner === owner && it.wait == HistoryParkRegistry.Wait.STORE }, { it.kind.failCode })
        registry.drain()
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
    fun onWalletCommitted() = registry.drain()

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
