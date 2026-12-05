package network.conet.chat

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/** The J71 and J72 wait registry: a history request waits for its end condition, and each end answers it once. */
class HistoryParkRegistryTest {
    private class Owner(val name: String)

    private class Recorder {
        val answers = ArrayList<Triple<Boolean, Any?, String?>>()
        fun reply(ok: Boolean, result: Any?, error: String?) {
            answers.add(Triple(ok, result, error))
        }
    }

    private fun entry(
        kind: HistoryParkRegistry.Kind,
        wait: HistoryParkRegistry.Wait,
        owner: Owner?,
        rec: Recorder,
        serve: (HistoryParkRegistry.Entry<Owner>) -> Unit = {},
    ): HistoryParkRegistry.Entry<Owner> = HistoryParkRegistry.Entry(
        reqId = null,
        kind = kind,
        wait = wait,
        owner = owner,
        serve = serve,
        reply = rec::reply,
    )

    @Test
    fun aWaitingReadIsServedOnceItsStoreIsReadyAndAStillNotReadyOneParksAgain() {
        val reg = HistoryParkRegistry<Owner>()
        val rec = Recorder()
        var ready = false
        val e = entry(HistoryParkRegistry.Kind.READ, HistoryParkRegistry.Wait.STORE, Owner("a"), rec) { x ->
            if (ready) x.answer(true, "rows", null) else reg.park(x)
        }
        reg.park(e)
        assertEquals(1, reg.size())
        reg.drain()
        assertEquals("a still-not-ready request parks again and is not answered", 0, rec.answers.size)
        assertEquals(1, reg.size())
        ready = true
        reg.drain()
        assertEquals(listOf(Triple(true, "rows", null)), rec.answers)
        assertEquals(0, reg.size())
    }

    @Test
    fun aFailureEndsWithTheCodeOfItsKind() {
        val reg = HistoryParkRegistry<Owner>()
        val a = Owner("a")
        val kinds = listOf(
            HistoryParkRegistry.Kind.READ to "history_read_failed",
            HistoryParkRegistry.Kind.LOAD to "history_load_incomplete",
            HistoryParkRegistry.Kind.PAGE to "history_read_failed",
        )
        val recs = kinds.map { (kind, _) ->
            Recorder().also { reg.park(entry(kind, HistoryParkRegistry.Wait.LOCKED, a, it)) }
        }
        // An unlock that fails explicitly ends the locked waits with the code of each kind.
        reg.failWhere({ it.wait == HistoryParkRegistry.Wait.LOCKED }, { it.kind.failCode })
        kinds.forEachIndexed { i, (_, code) -> assertEquals(listOf(Triple(false, null, code)), recs[i].answers) }
        assertEquals(0, reg.size())
    }

    @Test
    fun anOwnerChangeEndsOnlyTheRequestsOfThatOwner() {
        val reg = HistoryParkRegistry<Owner>()
        val a = Owner("a")
        val b = Owner("b")
        val ra = Recorder()
        val rb = Recorder()
        reg.park(entry(HistoryParkRegistry.Kind.READ, HistoryParkRegistry.Wait.LOCKED, a, ra))
        reg.park(entry(HistoryParkRegistry.Kind.LOAD, HistoryParkRegistry.Wait.STORE, b, rb))
        reg.failWhere({ it.owner === a }, { "history_owner_changed" })
        assertEquals(listOf(Triple(false, null, "history_owner_changed")), ra.answers)
        assertTrue(rb.answers.isEmpty())
        assertEquals(1, reg.size())
    }

    @Test
    fun aTeardownEndsEveryRequestAndLeavesNothingBehind() {
        val reg = HistoryParkRegistry<Owner>()
        val a = Owner("a")
        val recs = listOf(
            Recorder().also { reg.park(entry(HistoryParkRegistry.Kind.READ, HistoryParkRegistry.Wait.SESSION, null, it)) },
            Recorder().also { reg.park(entry(HistoryParkRegistry.Kind.LOAD, HistoryParkRegistry.Wait.LOCKED, a, it)) },
            Recorder().also { reg.park(entry(HistoryParkRegistry.Kind.PAGE, HistoryParkRegistry.Wait.STORE, a, it)) },
        )
        reg.failWhere({ true }, { "history_owner_changed" })
        recs.forEach { assertEquals(listOf(Triple(false, null, "history_owner_changed")), it.answers) }
        assertEquals(0, reg.size())
        reg.drain()
        recs.forEach { assertEquals("nothing is served again after the teardown", 1, it.answers.size) }
    }

    @Test
    fun aSessionlessRequestTakesTheSessionOnAdoptionThenItsFailureIsScoped() {
        val reg = HistoryParkRegistry<Owner>()
        val a = Owner("a")
        val b = Owner("b")
        val rec = Recorder()
        reg.park(entry(HistoryParkRegistry.Kind.READ, HistoryParkRegistry.Wait.SESSION, null, rec))
        reg.adoptOwner(a)
        reg.failWhere({ it.owner === b }, { "history_owner_changed" })
        assertTrue(rec.answers.isEmpty())
        assertEquals(1, reg.size())
        reg.failWhere({ it.owner === a }, { it.kind.failCode })
        assertEquals(listOf(Triple(false, null, "history_read_failed")), rec.answers)
    }

    @Test
    fun aStartFromStoreFailureEndsOnlyTheSessionlessRequests() {
        val reg = HistoryParkRegistry<Owner>()
        val a = Owner("a")
        val sessionless = Recorder()
        val withOwner = Recorder()
        reg.park(entry(HistoryParkRegistry.Kind.LOAD, HistoryParkRegistry.Wait.SESSION, null, sessionless))
        reg.park(entry(HistoryParkRegistry.Kind.LOAD, HistoryParkRegistry.Wait.STORE, a, withOwner))
        reg.failWhere({ it.owner == null }, { it.kind.failCode })
        assertEquals(listOf(Triple(false, null, "history_load_incomplete")), sessionless.answers)
        assertTrue(withOwner.answers.isEmpty())
        assertEquals(1, reg.size())
    }

    @Test
    fun aFailedPrepareEndsOnlyTheStoreWaitsOfItsOwner() {
        val reg = HistoryParkRegistry<Owner>()
        val a = Owner("a")
        val b = Owner("b")
        val storeWait = Recorder()
        val lockedWait = Recorder()
        val otherOwner = Recorder()
        reg.park(entry(HistoryParkRegistry.Kind.READ, HistoryParkRegistry.Wait.STORE, a, storeWait))
        reg.park(entry(HistoryParkRegistry.Kind.READ, HistoryParkRegistry.Wait.LOCKED, a, lockedWait))
        reg.park(entry(HistoryParkRegistry.Kind.READ, HistoryParkRegistry.Wait.STORE, b, otherOwner))
        reg.failWhere({ it.owner === a && it.wait == HistoryParkRegistry.Wait.STORE }, { it.kind.failCode })
        assertEquals(listOf(Triple(false, null, "history_read_failed")), storeWait.answers)
        assertTrue(lockedWait.answers.isEmpty())
        assertTrue(otherOwner.answers.isEmpty())
        assertEquals(2, reg.size())
    }

    @Test
    fun theFirstAnswerIsTheOnlyAnswerAndAnAnsweredRequestIsNotParked() {
        val reg = HistoryParkRegistry<Owner>()
        val rec = Recorder()
        val e = entry(HistoryParkRegistry.Kind.READ, HistoryParkRegistry.Wait.STORE, Owner("a"), rec)
        e.answer(false, null, "history_read_failed")
        e.answer(true, "late", null)
        assertEquals(listOf(Triple(false, null, "history_read_failed")), rec.answers)
        assertTrue(e.isAnswered())
        reg.park(e)
        assertEquals(0, reg.size())
    }

    @Test
    fun aRequestIsParkedOnceAndOneEndedByFailureIsNotServedAgain() {
        val reg = HistoryParkRegistry<Owner>()
        var served = 0
        val rec = Recorder()
        val e = entry(HistoryParkRegistry.Kind.LOAD, HistoryParkRegistry.Wait.STORE, Owner("a"), rec) { served++ }
        reg.park(e)
        reg.park(e)
        assertEquals(1, reg.size())
        reg.failWhere({ true }, { it.kind.failCode })
        reg.drain()
        assertEquals("a request ended by failWhere is not served by drain", 0, served)
        assertEquals(listOf(Triple(false, null, "history_load_incomplete")), rec.answers)
    }

    @Test
    fun aConcurrentParkDrainAndEndAnswersEveryRequestExactlyOnce() {
        val reg = HistoryParkRegistry<Owner>()
        val a = Owner("a")
        val n = 300
        val answers = java.util.concurrent.ConcurrentHashMap<Int, Int>()
        val entries = (0 until n).map { i ->
            HistoryParkRegistry.Entry<Owner>(
                reqId = i,
                kind = HistoryParkRegistry.Kind.READ,
                wait = HistoryParkRegistry.Wait.STORE,
                owner = a,
                serve = { x -> reg.park(x) },
                reply = { _, _, _ -> answers.merge(i, 1, Int::plus) },
            )
        }
        val pool = java.util.concurrent.Executors.newFixedThreadPool(8)
        val start = java.util.concurrent.CountDownLatch(1)
        val tasks = ArrayList<java.util.concurrent.Future<*>>()
        for (e in entries) tasks.add(pool.submit(Runnable { start.await(); reg.park(e) }))
        for (t in 0 until 4) tasks.add(pool.submit(Runnable { start.await(); repeat(50) { reg.drain() } }))
        tasks.add(pool.submit(Runnable {
            start.await()
            repeat(20) { reg.failWhere({ it.owner === a && it.wait == HistoryParkRegistry.Wait.STORE }, { it.kind.failCode }) }
        }))
        start.countDown()
        tasks.forEach { it.get(30, java.util.concurrent.TimeUnit.SECONDS) }
        pool.shutdown()
        reg.failWhere({ true }, { "history_owner_changed" })
        assertEquals("every request got exactly one answer", n, answers.size)
        assertTrue(answers.values.all { it == 1 })
        assertEquals(0, reg.size())
    }
}
