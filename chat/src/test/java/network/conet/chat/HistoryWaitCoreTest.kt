package network.conet.chat

import network.conet.chat.localread.LocalPage
import network.conet.chat.localread.LocalSource
import network.conet.chat.localread.LocalViewport
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * The J71, J72 and F-round wait rules, driven through the real seam of [HistoryWaitCore]: the same functions the module calls, with a fake store and a
 * fake session. A request is registered, an event arrives, and the request is answered once (protocol item 4, commit 6).
 */
class HistoryWaitCoreTest {
    private class Owner(val name: String) {
        var destroyed = false
        var store: HistoryStorePort? = null
        var warm: HistoryStorePort? = null
    }

    /** A store whose read can be held, so a test decides when the read completes. */
    private class FakeStore : HistoryStorePort {
        var ready = false
        var read: BeamioConetChatHistoryStore.ReadOutcome = BeamioConetChatHistoryStore.ReadOutcome.NotReady
        var holdReads = false
        var held: ((BeamioConetChatHistoryStore.ReadOutcome) -> Unit)? = null
        var load: BeamioConetChatHistoryStore.LoadOutcome = BeamioConetChatHistoryStore.LoadOutcome.ACCEPTED
        var open: LocalPage? = null
        var older: LocalPage? = null

        override fun isReady(): Boolean = ready

        override fun readLocalThenRestore(options: JSONObject?, completion: (BeamioConetChatHistoryStore.ReadOutcome) -> Unit) {
            if (holdReads) held = completion else completion(read)
        }

        override fun load(
            options: JSONObject?,
            emitBuffer: (peer: String, entries: List<BeamioConetChatHistoryStore.Entry>, isTail: Boolean) -> Unit,
            done: (BeamioConetChatHistoryStore.LoadOutcome) -> Unit,
        ) {
            emitBuffer("peer", emptyList(), true)
            done(load)
        }

        override fun openPage(convKey: String, vp: LocalViewport): LocalPage? = open

        override fun olderPage(convKey: String, cursor: String, vp: LocalViewport): LocalPage? = older
    }

    private class Reply {
        val calls = ArrayList<Triple<Boolean, Any?, String?>>()
        fun take(ok: Boolean, result: Any?, error: String?) {
            calls.add(Triple(ok, result, error))
        }
    }

    private class Harness {
        var current: Owner? = null
        val rows = ArrayList<String>()
        val core = HistoryWaitCore<Owner>(
            post = { task -> task() },
            currentOwner = { current },
            isDestroyed = { it.destroyed },
            storeOf = { it.store },
            warmOf = { it.warm },
            emitRows = { peer, entries, _ -> rows.add("$peer:${entries.size}") },
            renderPage = { page -> "page:${page.items.size}" },
        )

        fun read(reply: Reply, hint: HistoryParkRegistry.Wait) {
            core.start("r", HistoryParkRegistry.Kind.READ, hint, reply::take) { e -> core.serveRead(e, null, hint) }
        }

        fun load(reply: Reply, hint: HistoryParkRegistry.Wait) {
            core.start("l", HistoryParkRegistry.Kind.LOAD, hint, reply::take) { e -> core.serveLoad(e, null, hint) }
        }
    }

    private val viewport = LocalViewport(widthPt = 320.0, heightPt = 640.0, orientation = "portrait", fontScale = 1.0, layoutVersion = 1)

    private fun entry() = BeamioConetChatHistoryStore.Entry(seq = 1, ts = 1L, peer = "p", dir = "in", sendId = "s", body = "b")

    @Test
    fun aColdStartReadWaitsForTheSessionThenForItsStoreThenAnswersItsRows() {
        // G1 (no session yet): the request waits for the session, then for the prepare of its store, then it is answered.
        val h = Harness()
        val owner = Owner("a")
        val store = FakeStore()
        owner.store = store
        val reply = Reply()
        h.read(reply, HistoryParkRegistry.Wait.SESSION)
        assertEquals(1, h.core.registry.size())
        assertTrue(reply.calls.isEmpty())
        h.current = owner
        h.core.adopt(owner)
        assertEquals("the session exists but the store is not prepared: it waits for the prepare", 1, h.core.registry.size())
        assertTrue(reply.calls.isEmpty())
        store.ready = true
        store.read = BeamioConetChatHistoryStore.ReadOutcome.Available(listOf(entry()))
        h.core.onPrepared(owner, true)
        assertEquals(0, h.core.registry.size())
        assertEquals(1, reply.calls.size)
        assertTrue(reply.calls[0].first)
        assertEquals(1, (reply.calls[0].second as JSONArray).length())
    }

    @Test
    fun aLockedReadWaitsForTheUnlockAndAnswersOnceItIsDrained() {
        val h = Harness()
        val owner = Owner("a")
        val store = FakeStore().apply { ready = true; read = BeamioConetChatHistoryStore.ReadOutcome.NotReady }
        owner.store = store
        h.current = owner
        val reply = Reply()
        h.read(reply, HistoryParkRegistry.Wait.SESSION)
        assertEquals("a ready store that reports NotReady is locked: the request waits", 1, h.core.registry.size())
        assertTrue("a locked read is never answered as an empty history", reply.calls.isEmpty())
        store.read = BeamioConetChatHistoryStore.ReadOutcome.Available(emptyList())
        h.core.drain()
        assertEquals(listOf(Triple(true, reply.calls[0].second, null)), reply.calls)
        assertEquals(0, h.core.registry.size())
    }

    @Test
    fun aFailedStartFromStoreEndsOnlyTheSessionWaitsAndNotTheLockedOnes() {
        val h = Harness()
        val session = Reply()
        val locked = Reply()
        h.read(session, HistoryParkRegistry.Wait.SESSION)
        h.read(locked, HistoryParkRegistry.Wait.LOCKED)
        h.core.onStartFromStoreFailed()
        assertEquals(listOf(Triple(false, null, "history_read_failed")), session.calls)
        assertTrue("a lock is not an error and does not end with the start failure (J58, J41)", locked.calls.isEmpty())
        assertEquals(1, h.core.registry.size())
    }

    @Test
    fun aLockedWaitStaysParkedAcrossAnEventThatDoesNotOpenTheStore() {
        // G4: this drives an event that does not open the store. The locked waits are served again, read again, and parked LOCKED again; they are
        // never answered, and a failed prepare ends only STORE waits, so both stay. The wrong-passcode refusal is in
        // BeamioConetChatModule.passcodeUnlockAnswer, before any core call; this test does not drive it. It is covered by the source guard
        // PasscodeAndClearWiringTest.aWrongPasscodeIsRefusedAndDoesNotEndTheLockedWaits.
        val h = Harness()
        val owner = Owner("a")
        owner.store = FakeStore().apply {
            ready = true
            load = BeamioConetChatHistoryStore.LoadOutcome.NOT_READY
        }
        h.current = owner
        val read = Reply()
        val load = Reply()
        h.read(read, HistoryParkRegistry.Wait.LOCKED)
        h.load(load, HistoryParkRegistry.Wait.LOCKED)
        assertEquals(2, h.core.registry.size())
        h.core.drain()
        assertEquals("the event that does not open the store keeps both waits", 2, h.core.registry.size())
        // a failed prepare ends only STORE waits: the locked waits are not STORE, so they stay (the wait kind is checked through this behaviour)
        h.core.onPrepared(owner, false)
        assertEquals("a failed prepare ends only STORE waits, so the locked waits stay", 2, h.core.registry.size())
        assertTrue(read.calls.isEmpty())
        assertTrue(load.calls.isEmpty())
    }

    @Test
    fun aLateReadAfterAFailedPrepareIsNotParkedOnStoreWithoutAnEnder() {
        // G6 (⑫): after onPrepared(owner, false), the in-flight read completes and the request is served again; it must not park STORE with no ender.
        // Red on ⑪ (the case was @Ignore'd there): the re-served read parked STORE. Green on ⑫: the owner's failed prepare ends it with its kind code.
        val h = Harness()
        val owner = Owner("a")
        val store = FakeStore().apply { ready = true; holdReads = true }
        owner.store = store
        h.current = owner
        val reply = Reply()
        h.read(reply, HistoryParkRegistry.Wait.SESSION)
        h.core.onPrepared(owner, false)
        store.ready = false
        store.held!!.invoke(BeamioConetChatHistoryStore.ReadOutcome.NotReady)
        assertEquals(listOf(Triple(false, null, "history_read_failed")), reply.calls)
        assertEquals(0, h.core.registry.size())
    }

    @Test
    fun aNewReadAfterAFailedPrepareIsEndedWithItsKindCodeAndIsNotParkedOnStore() {
        // G6 (⑫): the prepare of this owner failed, so no prepare result is left to end a STORE wait. A new read of that owner gets its kind code.
        val h = Harness()
        val owner = Owner("a")
        owner.store = FakeStore()
        h.current = owner
        h.core.onPrepared(owner, false)
        val reply = Reply()
        h.read(reply, HistoryParkRegistry.Wait.SESSION)
        assertEquals(listOf(Triple(false, null, "history_read_failed")), reply.calls)
        assertEquals(0, h.core.registry.size())
    }

    @Test
    fun aNewLoadAfterAFailedPrepareIsEndedWithItsKindCodeAndIsNotParkedOnStore() {
        // G6 (⑫): the same rule for the load step; its kind code is history_load_incomplete.
        val h = Harness()
        val owner = Owner("a")
        owner.store = FakeStore()
        h.current = owner
        h.core.onPrepared(owner, false)
        val reply = Reply()
        h.load(reply, HistoryParkRegistry.Wait.SESSION)
        assertEquals(listOf(Triple(false, null, "history_load_incomplete")), reply.calls)
        assertEquals(0, h.core.registry.size())
    }

    @Test
    fun aSuccessfulPrepareClearsTheFailedStateSoAReadParksOnStoreAgain() {
        // G6 (⑫) guard, passes on ⑪ too: after a later successful prepare the failed state is cleared, so a read with a store that is still not ready
        // parks STORE and is not answered. A clearing that was missing would answer it here.
        val h = Harness()
        val owner = Owner("a")
        owner.store = FakeStore()
        h.current = owner
        h.core.onPrepared(owner, false)
        h.core.onPrepared(owner, true)
        val reply = Reply()
        h.read(reply, HistoryParkRegistry.Wait.SESSION)
        assertTrue(reply.calls.isEmpty())
        assertEquals(1, h.core.registry.size())
    }

    @Test
    fun aFailedPrepareOfAnOwnerDoesNotEndTheReadOfTheNewOwner() {
        // G6 (⑫) guard, passes on ⑪ too: the failed state belongs to one owner identity. After that owner is replaced, a read of the new owner with a store
        // that is not ready still parks STORE.
        val h = Harness()
        val old = Owner("a")
        old.store = FakeStore()
        h.current = old
        h.core.onPrepared(old, false)
        h.core.onOwnerReplaced(old)
        val fresh = Owner("b")
        fresh.store = FakeStore()
        h.current = fresh
        val reply = Reply()
        h.read(reply, HistoryParkRegistry.Wait.SESSION)
        assertTrue(reply.calls.isEmpty())
        assertEquals(1, h.core.registry.size())
    }

    @Test
    fun aPrepareFailureArrivingAfterTheOwnerWasReplacedIsNotKept() {
        // ⑬ (review): the replaced owner is destroyed before onOwnerReplaced is posted, and its late prepare failure is posted after that. The failure must
        // not record the destroyed owner again. Red on ⑫: the owner was added after its removal.
        val h = Harness()
        val old = Owner("a")
        old.store = FakeStore()
        h.current = old
        old.destroyed = true
        h.core.onOwnerReplaced(old)
        h.core.onPrepared(old, false)
        assertEquals(0, h.core.failedOwnerCount)
    }

    @Test
    fun aPrepareFailureOfTheLiveOwnerIsKept() {
        // ⑬ guard, passes on ⑫ too: the same failure for a live owner is still kept, so the fix did not remove the G6 state.
        val h = Harness()
        val owner = Owner("a")
        owner.store = FakeStore()
        h.current = owner
        h.core.onPrepared(owner, false)
        assertEquals(1, h.core.failedOwnerCount)
    }

    @Test
    fun aTeardownClearsTheFailedOwners() {
        // ⑬ guard, passes on ⑫ too: a teardown leaves no failed owner behind.
        val h = Harness()
        val owner = Owner("a")
        owner.store = FakeStore()
        h.current = owner
        h.core.onPrepared(owner, false)
        assertEquals(1, h.core.failedOwnerCount)
        h.core.onTeardown()
        assertEquals(0, h.core.failedOwnerCount)
    }

    @Test
    fun aPageRequestOfAFailedOwnerIsEndedWithItsKindCode() {
        // ⑬ coverage: the servePage branch of waitForPrepareOrEnd. A page whose local store is not open, for a failed owner, is ended with the PAGE code.
        val h = Harness()
        val owner = Owner("a")
        owner.store = FakeStore()
        h.current = owner
        h.core.onPrepared(owner, false)
        val reply = Reply()
        h.core.start("pg", HistoryParkRegistry.Kind.PAGE, HistoryParkRegistry.Wait.SESSION, reply::take) { e ->
            h.core.servePage(e, HistoryParkRegistry.Wait.SESSION) { _ -> null }
        }
        assertEquals(listOf(Triple(false, null, "history_read_failed")), reply.calls)
        assertEquals(0, h.core.registry.size())
    }

    @Test
    fun aStorageFailureAfterAVerifiedPasscodeTakesTheStorePathAndEndsTheLockedWaitsWithTheirKindCodes() {
        // F3: a real storage failure after a verified passcode. The locked waits of the owner take the store path, and end as a failed prepare ends the
        // store waits: with their kind's code.
        val h = Harness()
        val owner = Owner("a")
        val store = FakeStore().apply {
            ready = true
            holdReads = true
            load = BeamioConetChatHistoryStore.LoadOutcome.NOT_READY
        }
        owner.store = store
        h.current = owner
        val read = Reply()
        val load = Reply()
        h.read(read, HistoryParkRegistry.Wait.LOCKED)
        store.held!!.invoke(BeamioConetChatHistoryStore.ReadOutcome.NotReady)
        h.load(load, HistoryParkRegistry.Wait.LOCKED)
        assertEquals("a ready store that reports not ready is locked: both requests wait", 2, h.core.registry.size())
        h.core.onStorageOpenFailed(owner)
        assertEquals(listOf(Triple(false, null, "history_read_failed")), read.calls)
        assertEquals(listOf(Triple(false, null, "history_load_incomplete")), load.calls)
        assertEquals(0, h.core.registry.size())
    }

    @Test
    fun aStorageFailureWithNoSessionEndsTheLockedWaitsTheSameWay() {
        // F3: with no session the locked waits have no owner; the storage failure ends them through the same store path.
        val h = Harness()
        val read = Reply()
        h.read(read, HistoryParkRegistry.Wait.LOCKED)
        assertEquals(1, h.core.registry.size())
        h.core.onStorageOpenFailed(null)
        assertEquals(listOf(Triple(false, null, "history_read_failed")), read.calls)
        assertEquals(0, h.core.registry.size())
    }

    @Test
    fun aFailedPrepareEndsOnlyTheStoreWaitsOfItsOwnerWithTheReadCode() {
        val h = Harness()
        val owner = Owner("a")
        owner.store = FakeStore()
        h.current = owner
        val store = Reply()
        val locked = Reply()
        h.read(store, HistoryParkRegistry.Wait.SESSION)
        // F8: a not-ready store parks STORE, so the locked request is parked the way a storage-locked verdict parks it (judged, Park(LOCKED)).
        h.core.start("l", HistoryParkRegistry.Kind.READ, HistoryParkRegistry.Wait.SESSION, locked::take) { e ->
            h.core.judged(e, HistoryVerdict.Park(HistoryParkRegistry.Wait.LOCKED)) { }
        }
        assertEquals(2, h.core.registry.size())
        h.core.onPrepared(owner, false)
        assertEquals(listOf(Triple(false, null, "history_read_failed")), store.calls)
        assertTrue("a locked wait does not end with the prepare failure", locked.calls.isEmpty())
        assertEquals(1, h.core.registry.size())
    }

    @Test
    fun aTeardownEndsEveryWaitWithOwnerChangedAndNothingIsServedAfterwards() {
        val h = Harness()
        val owner = Owner("a")
        owner.store = FakeStore()
        h.current = owner
        val first = Reply()
        val second = Reply()
        val third = Reply()
        h.read(first, HistoryParkRegistry.Wait.SESSION)
        h.read(second, HistoryParkRegistry.Wait.LOCKED)
        h.load(third, HistoryParkRegistry.Wait.SESSION)
        h.current = null
        h.core.onTeardown()
        for (r in listOf(first, second, third)) assertEquals(listOf(Triple(false, null, "history_owner_changed")), r.calls)
        assertEquals("teardown leaves nothing behind", 0, h.core.registry.size())
        h.core.drain()
        assertEquals(1, first.calls.size)
        assertEquals(1, second.calls.size)
        assertEquals(1, third.calls.size)
    }

    @Test
    fun aReplacedSessionEndsOnlyItsOwnWaits() {
        val h = Harness()
        val a = Owner("a").apply { store = FakeStore() }
        val b = Owner("b").apply { store = FakeStore() }
        h.current = a
        val ra = Reply()
        h.read(ra, HistoryParkRegistry.Wait.SESSION)
        h.current = b
        val rb = Reply()
        h.read(rb, HistoryParkRegistry.Wait.SESSION)
        h.core.onOwnerReplaced(a)
        assertEquals(listOf(Triple(false, null, "history_owner_changed")), ra.calls)
        assertTrue("the other owner's wait keeps waiting", rb.calls.isEmpty())
        assertEquals(1, h.core.registry.size())
    }

    @Test
    fun aSecondAnswerToTheSameRequestIsDropped() {
        val h = Harness()
        val reply = Reply()
        h.core.start("d", HistoryParkRegistry.Kind.READ, HistoryParkRegistry.Wait.SESSION, reply::take) { e ->
            e.answer(false, null, "history_read_failed")
            e.answer(true, JSONArray(), null)
        }
        assertEquals(listOf(Triple(false, null, "history_read_failed")), reply.calls)
    }

    @Test
    fun aFailedLoadEndsWithTheLoadCodeAndACompletedLoadAnswersNullWithItsRowsAsEvents() {
        val h = Harness()
        val owner = Owner("a")
        val store = FakeStore().apply { ready = true; load = BeamioConetChatHistoryStore.LoadOutcome.FAILED }
        owner.store = store
        h.current = owner
        val failed = Reply()
        h.load(failed, HistoryParkRegistry.Wait.SESSION)
        assertEquals(listOf(Triple(false, null, "history_load_incomplete")), failed.calls)
        assertEquals("the rows are events, not the answer", listOf("peer:0"), h.rows)
        store.load = BeamioConetChatHistoryStore.LoadOutcome.ACCEPTED
        val ok = Reply()
        h.load(ok, HistoryParkRegistry.Wait.SESSION)
        assertEquals(listOf(Triple(true, JSONObject.NULL, null)), ok.calls)
    }

    @Test
    fun aPageOfALockedStoreWaitsForItsUnlockAndAMalformedCursorIsBadRequest() {
        val h = Harness()
        val owner = Owner("a")
        val store = FakeStore().apply { ready = true }
        owner.store = store
        h.current = owner
        // F5: a locked data key is a successful-shaped page with source locked; it is a wait, not an answer.
        store.open = LocalPage(emptyList(), null, false, LocalSource.LOCKED, "locked")
        val page = Reply()
        h.core.start("p", HistoryParkRegistry.Kind.PAGE, HistoryParkRegistry.Wait.SESSION, page::take) { e ->
            h.core.servePage(e, HistoryParkRegistry.Wait.SESSION) { it.openPage("c", viewport) }
        }
        assertTrue(page.calls.isEmpty())
        assertEquals(1, h.core.registry.size())
        store.open = LocalPage(emptyList(), null, false, LocalSource.LOCAL, null)
        h.core.drain()
        assertEquals(listOf(Triple(true, "page:0", null)), page.calls)
        val cursor = Reply()
        store.older = LocalPage(emptyList(), null, false, LocalSource.LOCKED, "cursor_invalid")
        h.core.start("q", HistoryParkRegistry.Kind.PAGE, HistoryParkRegistry.Wait.SESSION, cursor::take) { e ->
            h.core.servePage(e, HistoryParkRegistry.Wait.SESSION) { it.olderPage("c", "bad", viewport) }
        }
        assertEquals(listOf(Triple(false, null, "bad_request")), cursor.calls)
    }

    @Test
    fun aCommittedWalletWriteRetriesTheLockedWaitsAndAnswersThemOnceTheStoreReads() {
        // J74: pwaWalletSync accepts unconditionally; a committed write is an unlock event, with no unlock delivered. A wait that is still locked parks
        // again, and a wait the store can now read is answered once.
        val h = Harness()
        val owner = Owner("a")
        val store = FakeStore().apply { ready = true; read = BeamioConetChatHistoryStore.ReadOutcome.NotReady }
        owner.store = store
        h.current = owner
        val reply = Reply()
        h.read(reply, HistoryParkRegistry.Wait.SESSION)
        assertEquals(1, h.core.registry.size())
        h.core.onWalletCommitted()
        assertEquals("the store is still locked: the wait parks again and nothing is answered", 1, h.core.registry.size())
        assertTrue(reply.calls.isEmpty())
        store.read = BeamioConetChatHistoryStore.ReadOutcome.Available(listOf(entry()))
        h.core.onWalletCommitted()
        assertEquals(0, h.core.registry.size())
        assertEquals(1, reply.calls.size)
        assertTrue(reply.calls[0].first)
        h.core.onWalletCommitted()
        assertEquals("a second write after the answer answers nothing again", 1, reply.calls.size)
    }

    @Test
    fun aReadThatCompletesAfterItsOwnerIsReplacedAnswersOwnerChanged() {
        val h = Harness()
        val owner = Owner("a")
        val store = FakeStore().apply {
            ready = true
            read = BeamioConetChatHistoryStore.ReadOutcome.Available(emptyList())
            holdReads = true
        }
        owner.store = store
        h.current = owner
        val reply = Reply()
        h.read(reply, HistoryParkRegistry.Wait.SESSION)
        assertTrue("an in-flight read is not parked", reply.calls.isEmpty())
        assertEquals(0, h.core.registry.size())
        h.current = Owner("b")
        store.held?.invoke(store.read)
        assertEquals(listOf(Triple(false, null, "history_owner_changed")), reply.calls)
    }
}
