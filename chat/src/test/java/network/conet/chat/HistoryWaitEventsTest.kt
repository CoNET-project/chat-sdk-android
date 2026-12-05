package network.conet.chat

import network.conet.chat.localread.LocalPage
import network.conet.chat.localread.LocalViewport
import network.conet.chat.nativekey.NoKeyGate
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Protocol item 4, commit 9 (N1, N2, N3, N7): the wait core's events. A read can be held, so a test decides when its completion arrives; a post can be
 * queued, so a test decides when the first serve runs. Every end event drains the registry, and each request judges its gate again through its serve,
 * as the module does.
 */
class HistoryWaitEventsTest {
    private class Owner(val name: String) {
        var destroyed = false
        var store: HistoryStorePort? = null
    }

    private class FakeStore : HistoryStorePort {
        var ready = false
        var read: BeamioConetChatHistoryStore.ReadOutcome = BeamioConetChatHistoryStore.ReadOutcome.NotReady
        var holdReads = false
        var held: ((BeamioConetChatHistoryStore.ReadOutcome) -> Unit)? = null

        override fun isReady(): Boolean = ready

        override fun readLocalThenRestore(options: JSONObject?, completion: (BeamioConetChatHistoryStore.ReadOutcome) -> Unit) {
            if (holdReads) held = completion else completion(read)
        }

        override fun load(
            options: JSONObject?,
            emitBuffer: (peer: String, entries: List<BeamioConetChatHistoryStore.Entry>, isTail: Boolean) -> Unit,
            done: (BeamioConetChatHistoryStore.LoadOutcome) -> Unit,
        ) {
            done(BeamioConetChatHistoryStore.LoadOutcome.ACCEPTED)
        }

        override fun openPage(convKey: String, vp: LocalViewport): LocalPage? = null

        override fun olderPage(convKey: String, cursor: String, vp: LocalViewport): LocalPage? = null
    }

    private class Reply {
        val calls = ArrayList<Triple<Boolean, Any?, String?>>()
        fun take(ok: Boolean, result: Any?, error: String?) {
            calls.add(Triple(ok, result, error))
        }
    }

    /** [sync] false queues the posts, so a test decides when the first serve of a request runs (N7). */
    private class Harness(sync: Boolean = true, onItemFailed: (Throwable) -> Unit = {}) {
        var current: Owner? = null
        val queued = ArrayList<() -> Unit>()
        val core: HistoryWaitCore<Owner> = HistoryWaitCore(
            post = { task -> if (sync) task() else queued.add(task) },
            currentOwner = { current },
            isDestroyed = { it.destroyed },
            storeOf = { it.store },
            warmOf = { null },
            emitRows = { _, _, _ -> },
            renderPage = { page -> page.toString() },
            onItemFailed = onItemFailed,
        )

        fun runQueued() {
            while (queued.isNotEmpty()) queued.removeAt(0)()
        }
    }

    private fun entry() = BeamioConetChatHistoryStore.Entry(seq = 1, ts = 1L, peer = "p", dir = "in", sendId = "s", body = "b")

    private fun facts(
        redoBlocked: Boolean = false,
        snapshotKnown: Boolean = true,
        storageLocked: Boolean = false,
        answer: String = "dispatch",
        storeIsV3: Boolean = false,
        adoptionOpen: Boolean = false,
    ) = HistoryFacts(redoBlocked, snapshotKnown, storageLocked, answer, storeIsV3, adoptionOpen)

    /** The serve the module builds for a history read: the gate is judged again on every event, then the store step runs with the wait it names. */
    private fun Harness.judgedRead(
        reply: Reply,
        verdictFacts: () -> HistoryFacts,
        seen: (HistoryParkRegistry.Entry<Owner>) -> Unit = {},
    ) {
        core.start("r", HistoryParkRegistry.Kind.READ, HistoryParkRegistry.Wait.SESSION, reply::take) { e ->
            seen(e)
            core.judged(e, HistoryWaitJudge.judge(verdictFacts())) { w -> core.serveRead(e, null, w) }
        }
    }

    @Test
    fun aStoreThatIsNotReadyWhenItsReadCompletesWaitsForItsPrepareAndAFailedPrepareEndsIt() {
        // N1: a NotReady completion for a store that is no longer ready parks STORE; the prepare result ends it with the read code.
        val h = Harness()
        val owner = Owner("a")
        val store = FakeStore().apply { ready = true; holdReads = true }
        owner.store = store
        h.current = owner
        val reply = Reply()
        h.core.start("r", HistoryParkRegistry.Kind.READ, HistoryParkRegistry.Wait.SESSION, reply::take) { e ->
            h.core.serveRead(e, null, HistoryParkRegistry.Wait.SESSION)
        }
        assertTrue(reply.calls.isEmpty())
        store.ready = false
        store.held!!.invoke(BeamioConetChatHistoryStore.ReadOutcome.NotReady)
        assertEquals("the store is not ready: the request waits for its prepare", 1, h.core.registry.size())
        assertTrue(reply.calls.isEmpty())
        h.core.onPrepared(owner, false)
        assertEquals(listOf(Triple(false, null, "history_read_failed")), reply.calls)
        assertEquals(0, h.core.registry.size())
    }

    @Test
    fun aLockedRequestIsNotEndedByAFailedPrepareAndIsServedByTheUnlock() {
        // J72, F8: a store that is ready and reports NotReady holds a data key it does not have, so the request waits LOCKED. A failed prepare does not
        // end it; the unlock (a drain) serves it.
        val h = Harness()
        val owner = Owner("a")
        val store = FakeStore().apply { ready = true; holdReads = true }
        owner.store = store
        h.current = owner
        val reply = Reply()
        h.core.start("r", HistoryParkRegistry.Kind.READ, HistoryParkRegistry.Wait.LOCKED, reply::take) { e ->
            h.core.serveRead(e, null, HistoryParkRegistry.Wait.LOCKED)
        }
        store.held!!.invoke(BeamioConetChatHistoryStore.ReadOutcome.NotReady)
        assertEquals(1, h.core.registry.size())
        // The failed prepare drains the locked request, which reads again. A read held in flight is not in the registry, so the reread answers
        // NotReady synchronously here: the store is still ready, and the request parks LOCKED again.
        store.holdReads = false
        store.read = BeamioConetChatHistoryStore.ReadOutcome.NotReady
        h.core.onPrepared(owner, false)
        assertEquals("a failed prepare does not end a locked request", 1, h.core.registry.size())
        assertTrue(reply.calls.isEmpty())
        store.read = BeamioConetChatHistoryStore.ReadOutcome.Available(listOf(entry()))
        h.core.drain()
        assertEquals(1, reply.calls.size)
        assertTrue(reply.calls[0].first)
        assertEquals(0, h.core.registry.size())
    }

    @Test
    fun aNotReadyStoreWithALockedHintWaitsForItsPrepareAndNotForTheUnlock() {
        // F8: the LOCKED branch of unreadyWait is gone. A store that is not ready parks STORE, so a failed prepare ends the request.
        val h = Harness()
        val owner = Owner("a")
        owner.store = FakeStore().apply { ready = false }
        h.current = owner
        val reply = Reply()
        var waitSeen: HistoryParkRegistry.Wait? = null
        h.core.start("r", HistoryParkRegistry.Kind.READ, HistoryParkRegistry.Wait.LOCKED, reply::take) { e ->
            h.core.serveRead(e, null, HistoryParkRegistry.Wait.LOCKED)
            waitSeen = e.wait
        }
        assertEquals(HistoryParkRegistry.Wait.STORE, waitSeen)
        h.core.onPrepared(owner, false)
        assertEquals(listOf(Triple(false, null, "history_read_failed")), reply.calls)
        assertEquals(0, h.core.registry.size())
    }

    @Test
    fun aDrainThatRunsWhileARequestsReadIsInFlightServesItAgainInsteadOfParkingIt() {
        // N1, the lost-wakeup window: the unlock drain ran while the read was in flight. The NotReady completion must not park a request that no later
        // event would drain.
        val h = Harness()
        val owner = Owner("a")
        val store = FakeStore().apply { ready = true; holdReads = true }
        owner.store = store
        h.current = owner
        val reply = Reply()
        h.core.start("r", HistoryParkRegistry.Kind.READ, HistoryParkRegistry.Wait.SESSION, reply::take) { e ->
            h.core.serveRead(e, null, HistoryParkRegistry.Wait.SESSION)
        }
        assertTrue(reply.calls.isEmpty())
        store.holdReads = false
        store.read = BeamioConetChatHistoryStore.ReadOutcome.Available(listOf(entry()))
        h.core.drain()
        store.held!!.invoke(BeamioConetChatHistoryStore.ReadOutcome.NotReady)
        assertEquals(1, reply.calls.size)
        assertTrue(reply.calls[0].first)
        assertEquals(0, h.core.registry.size())
    }

    @Test
    fun aRequestIsServedOnTheMainThreadPostAndNotOnTheCallersThread() {
        // N7: the first serve is posted, so the readiness check and its park run on the thread of the drains.
        val h = Harness(sync = false)
        val owner = Owner("a")
        owner.store = FakeStore().apply {
            ready = true
            read = BeamioConetChatHistoryStore.ReadOutcome.Available(listOf(entry()))
        }
        h.current = owner
        val reply = Reply()
        h.core.start("r", HistoryParkRegistry.Kind.READ, HistoryParkRegistry.Wait.SESSION, reply::take) { e ->
            h.core.serveRead(e, null, HistoryParkRegistry.Wait.SESSION)
        }
        assertTrue("nothing is answered on the caller's thread", reply.calls.isEmpty())
        assertEquals(1, h.queued.size)
        h.runQueued()
        assertEquals(1, reply.calls.size)
        assertTrue(reply.calls[0].first)
    }

    @Test
    fun aSessionWaitUnderAnUnsettledAdoptionIsAnsweredNoKeyWhenTheAdoptionSettlesWithoutAKey() {
        // N2: the event that settles the adoption judges the gate again: no_key, the answer a late request gets.
        val h = Harness()
        var f = facts(answer = NoKeyGate.NO_KEY, adoptionOpen = true)
        val reply = Reply()
        h.judgedRead(reply, { f })
        assertEquals(1, h.core.registry.size())
        assertTrue(reply.calls.isEmpty())
        f = facts(answer = NoKeyGate.NO_KEY, adoptionOpen = false)
        h.core.drain()
        assertEquals(listOf(Triple(false, null, NoKeyGate.NO_KEY)), reply.calls)
        assertEquals(0, h.core.registry.size())
    }

    @Test
    fun aLockedWaitWithNoSessionShowsTheWaitTheStateNowAsks() {
        // N2: a LOCKED wait updates its wait field when the state changes, so a later SESSION end is not applied to a locked request.
        val h = Harness()
        var f = facts(storageLocked = true)
        val reply = Reply()
        val seen = ArrayList<HistoryParkRegistry.Entry<Owner>>()
        h.judgedRead(reply, { f }) { seen.add(it) }
        assertEquals(HistoryParkRegistry.Wait.LOCKED, seen.last().wait)
        f = facts(snapshotKnown = false)
        h.core.drain()
        assertEquals(HistoryParkRegistry.Wait.SESSION, seen.last().wait)
        assertEquals(1, h.core.registry.size())
        assertTrue(reply.calls.isEmpty())
    }

    @Test
    fun aRequestWaitingForABlockedRedoIsServedOnlyOnceTheRedoIsNoLongerBlocked() {
        // N3: a blocked redo suspends the history request. It stays suspended while the redo is still blocked, and is served once it is not.
        val h = Harness()
        val owner = Owner("a")
        owner.store = FakeStore().apply {
            ready = true
            read = BeamioConetChatHistoryStore.ReadOutcome.Available(listOf(entry()))
        }
        h.current = owner
        var f = facts(redoBlocked = true)
        val reply = Reply()
        val seen = ArrayList<HistoryParkRegistry.Entry<Owner>>()
        h.judgedRead(reply, { f }) { seen.add(it) }
        assertEquals(HistoryParkRegistry.Wait.CLEAR, seen.last().wait)
        h.core.drain()
        assertEquals("still blocked: still suspended", 1, h.core.registry.size())
        assertTrue(reply.calls.isEmpty())
        f = facts(redoBlocked = false)
        h.core.drain()
        assertEquals(1, reply.calls.size)
        assertTrue(reply.calls[0].first)
        assertEquals(0, h.core.registry.size())
    }

    @Test
    fun aFirstServeThatThrowsAnswersItsOwnCodeAndIsNotLeftBehind() {
        // F1: the first serve runs in a post with the same catch as a drain. The request is answered with its kind's code, and the hook gets the class.
        val failures = ArrayList<Throwable>()
        val h = Harness(onItemFailed = { failures.add(it) })
        val reply = Reply()
        h.core.start("l", HistoryParkRegistry.Kind.LOAD, HistoryParkRegistry.Wait.SESSION, reply::take) { _ -> throw IllegalStateException("boom") }
        assertEquals(listOf(Triple(false, null, "history_load_incomplete")), reply.calls)
        assertEquals(listOf("IllegalStateException"), failures.map { it.javaClass.simpleName })
        assertEquals(0, h.core.registry.size())
    }

    @Test
    fun aSessionAdoptedBeforeTheFirstServeIsTheOwnerOfTheRequest() {
        // F2: the owner is read when the first serve runs on the main thread. An adopt and a drain that interleave before it cannot leave the request
        // with no owner (it would wait with owner null forever).
        val h = Harness(sync = false)
        h.current = null
        val reply = Reply()
        h.judgedRead(reply, { facts() })
        assertEquals(1, h.queued.size)
        val owner = Owner("a").apply {
            store = FakeStore().apply {
                ready = true
                read = BeamioConetChatHistoryStore.ReadOutcome.Available(listOf(entry()))
            }
        }
        h.current = owner
        h.core.adopt(owner)
        h.runQueued()
        assertEquals(1, reply.calls.size)
        assertTrue(reply.calls[0].first)
        assertEquals(0, h.core.registry.size())
    }

    @Test
    fun aGateWaitForAnUnknownSnapshotIsJudgedAgainAfterAFailedStartFromStore() {
        // F4: an unknown snapshot is a gate wait, not a session failure. After startFromStore fails, the drain judges the settled gate: no_key.
        val h = Harness()
        var f = facts(snapshotKnown = false)
        val reply = Reply()
        val seen = ArrayList<HistoryParkRegistry.Entry<Owner>>()
        h.judgedRead(reply, { f }) { seen.add(it) }
        assertTrue(seen.last().settlesWithGate)
        f = facts(answer = NoKeyGate.NO_KEY)
        h.core.onStartFromStoreFailed()
        assertEquals(listOf(Triple(false, null, NoKeyGate.NO_KEY)), reply.calls)
        assertEquals(0, h.core.registry.size())
    }

    @Test
    fun anUnsettledGateWaitStaysAfterAFailedStartFromStore() {
        // F4: the gate is still unknown, so the request keeps waiting; the start failure does not answer it.
        val h = Harness()
        val reply = Reply()
        h.judgedRead(reply, { facts(snapshotKnown = false) })
        h.core.onStartFromStoreFailed()
        assertTrue(reply.calls.isEmpty())
        assertEquals(1, h.core.registry.size())
    }

    @Test
    fun aPlainSessionWaitIsStillEndedByAFailedStartFromStore() {
        // F4: a session wait that is not a gate wait keeps its failure code (history_read_failed).
        val h = Harness()
        val reply = Reply()
        h.judgedRead(reply, { facts() })
        h.core.onStartFromStoreFailed()
        assertEquals(listOf(Triple(false, null, "history_read_failed")), reply.calls)
        assertEquals(0, h.core.registry.size())
    }

    @Test
    fun aRereadThatThrowsAfterADrainAnswersItsKindCodeAndDoesNotEscapeTheCallback() {
        // G1: the re-serve that parkNotReady runs after a drain goes through serveItem, as a drain does. A throw answers the request with its kind code,
        // logs the class name only, and does not escape the store's completion callback.
        val failures = ArrayList<Throwable>()
        val h = Harness(onItemFailed = { failures.add(it) })
        val owner = Owner("a")
        val store = FakeStore().apply { ready = true; holdReads = true }
        owner.store = store
        h.current = owner
        val reply = Reply()
        var serves = 0
        h.core.start("r", HistoryParkRegistry.Kind.READ, HistoryParkRegistry.Wait.SESSION, reply::take) { e ->
            serves++
            if (serves > 1) throw IllegalStateException("boom")
            h.core.serveRead(e, null, HistoryParkRegistry.Wait.SESSION)
        }
        h.core.drain()
        store.held!!.invoke(BeamioConetChatHistoryStore.ReadOutcome.NotReady)
        assertEquals(listOf(Triple(false, null, "history_read_failed")), reply.calls)
        assertEquals(listOf("IllegalStateException"), failures.map { it.javaClass.simpleName })
        assertEquals(0, h.core.registry.size())
    }

    @Test
    fun aGateWaitThatIsReParkedAsASessionWaitDuringAStartFailureIsEndedByThatFailure() {
        // G2: the snapshot is unknown when the start fails, so the wait is a gate wait the first pass does not end. The drain of that same failure re-judges it
        // as NOT_READY, which parks an ordinary SESSION wait; no later event would end it, so the failure ends it with the kind code (history_read_failed).
        // A verdict of no-key is answered by the drain itself and never needs this second pass.
        val h = Harness()
        var f = facts(snapshotKnown = false)
        val reply = Reply()
        val seen = ArrayList<HistoryParkRegistry.Entry<Owner>>()
        h.judgedRead(reply, { f }) { seen.add(it) }
        assertTrue(seen.last().settlesWithGate)
        f = facts(answer = NoKeyGate.NOT_READY)
        h.core.onStartFromStoreFailed()
        assertEquals(listOf(Triple(false, null, "history_read_failed")), reply.calls)
        assertEquals(0, h.core.registry.size())
    }
}
