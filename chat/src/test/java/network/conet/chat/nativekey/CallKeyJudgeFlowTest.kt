package network.conet.chat.nativekey

import network.conet.chat.VoiceV4CallStage
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger

class CallKeyJudgeFlowTest {
    private val local = "0x" + "11".repeat(20)
    private val from = "0x" + "ab".repeat(20)
    private val callId = "a1".repeat(16)
    private val sessionId = "b2".repeat(16)
    private val now = 1_000_000L
    private val later = now + 600_000L
    private val seen = CopyOnWriteArrayList<String>()
    private lateinit var flow: CallKeyJudgeFlow

    @Before fun setUp() {
        VoiceV4CallStage.clear()
        flow = CallKeyJudgeFlow(boundMs = 200L)
        flow.observer = { c, s, f, v -> seen.add("$c|$s|$f|$v") }
    }

    private fun ask(work: () -> CallerKeyJudge.Verdict, expiresAt: Long = later, c: String = callId, s: String = sessionId): LinkedBlockingQueue<CallerKeyJudge.Verdict> {
        val q = LinkedBlockingQueue<CallerKeyJudge.Verdict>()
        flow.request(local, c, s, from, expiresAt, now, { _, _ -> work() }) { q.add(it) }
        return q
    }

    private fun next(q: LinkedBlockingQueue<CallerKeyJudge.Verdict>): CallerKeyJudge.Verdict? = q.poll(3, TimeUnit.SECONDS)

    @Test fun onlyPassingVerdictsPass() {
        assertTrue(CallerKeyJudge.Verdict.PASS_SAME.passed)
        assertTrue(CallerKeyJudge.Verdict.PASS_FIRST_CONTACT.passed)
        assertTrue(CallerKeyJudge.Verdict.PASS_CHANGED.passed)
        assertFalse(CallerKeyJudge.Verdict.DENY_MISMATCH.passed)
        assertFalse(CallerKeyJudge.Verdict.UNCONFIRMED.passed)
    }

    @Test fun oneJudgementServesEveryRequestForTheSameCall() {
        val runs = AtomicInteger(0)
        val work = { runs.incrementAndGet(); CallerKeyJudge.Verdict.PASS_FIRST_CONTACT }
        assertEquals(CallerKeyJudge.Verdict.PASS_FIRST_CONTACT, next(ask(work)))
        assertEquals(CallerKeyJudge.Verdict.PASS_FIRST_CONTACT, next(ask(work)))
        assertEquals(1, runs.get())
        assertEquals(1, seen.size)
        assertEquals("$callId|$sessionId|$from|pass_first_contact", seen[0])
    }

    @Test fun denyEndsTheCallAndPassDoesNot() {
        VoiceV4CallStage.retain(callId, sessionId, later, "0x2222222222222222222222222222222222222222")
        val c2 = "c3".repeat(16)
        val s2 = "d4".repeat(16)
        VoiceV4CallStage.retain(c2, s2, later, "0x2222222222222222222222222222222222222222")
        assertEquals(CallerKeyJudge.Verdict.PASS_SAME, next(ask({ CallerKeyJudge.Verdict.PASS_SAME })))
        assertEquals(CallerKeyJudge.Verdict.DENY_MISMATCH, next(ask({ CallerKeyJudge.Verdict.DENY_MISMATCH }, c = c2, s = s2)))
        assertTrue(VoiceV4CallStage.isRetainedPreconnect(callId, sessionId, now))
        assertFalse(VoiceV4CallStage.isRetainedPreconnect(c2, s2, now))
    }

    @Test fun aFailedJudgementIsUnconfirmed() {
        val work = { throw RuntimeException("rpc down") }
        assertEquals(CallerKeyJudge.Verdict.UNCONFIRMED, next(ask(work)))
        assertFalse(flow.passed(local, callId, sessionId, now))
    }

    @Test fun boundRecordsUnconfirmedAndALateResultDoesNotOverride() {
        val gate = CountDownLatch(1)
        val work = { gate.await(5, TimeUnit.SECONDS); CallerKeyJudge.Verdict.PASS_CHANGED }
        assertEquals(CallerKeyJudge.Verdict.UNCONFIRMED, next(ask(work)))
        gate.countDown()
        Thread.sleep(300)
        // An unconfirmed verdict is not recorded as settled (PLAN-H46-r2 5.1): the late pass is not kept and does not let the call through.
        assertNull(flow.verdict(local, callId, sessionId, now))
        assertFalse(flow.passed(local, callId, sessionId, now))
        assertEquals(1, seen.size)
        assertTrue(seen[0].endsWith("|unconfirmed"))
    }

    /**
     * The first unconfirmed verdict reaches the observer at once, before any re-judgement is requested (PLAN-H46-r2 5.1). The re-judgement
     * (the cold pull's one re-judge) is then held at a gate: it runs, and the observer still has seen only the first verdict.
     */
    @Test fun theFirstUnconfirmedReachesTheObserverBeforeTheRejudgeIsRequested() {
        val slow = CallKeyJudgeFlow(boundMs = 5_000L)
        slow.observer = { c, s, f, v -> seen.add("$c|$s|$f|$v") }
        val first = LinkedBlockingQueue<CallerKeyJudge.Verdict>()
        slow.request(local, callId, sessionId, from, later, now, { _, _ -> CallerKeyJudge.Verdict.UNCONFIRMED }) { first.add(it) }
        assertEquals(CallerKeyJudge.Verdict.UNCONFIRMED, first.poll(3, TimeUnit.SECONDS))
        assertEquals("the first verdict is with the observer", 1, seen.size)
        assertTrue(seen[0].endsWith("|unconfirmed"))

        val reruns = AtomicInteger(0)
        val gate = CountDownLatch(1)
        val second = LinkedBlockingQueue<CallerKeyJudge.Verdict>()
        slow.request(local, callId, sessionId, from, later, now, { _, _ ->
            reruns.incrementAndGet()
            gate.await(5, TimeUnit.SECONDS)
            CallerKeyJudge.Verdict.UNCONFIRMED
        }, null, recheck = true) { second.add(it) }
        val deadline = System.currentTimeMillis() + 3_000L
        while (reruns.get() == 0 && System.currentTimeMillis() < deadline) Thread.sleep(10)
        assertEquals("the re-judgement runs once", 1, reruns.get())
        assertEquals("the observer has not been told again while the re-judgement is held", 1, seen.size)
        gate.countDown()
        assertEquals(CallerKeyJudge.Verdict.UNCONFIRMED, second.poll(3, TimeUnit.SECONDS))
        assertEquals(1, seen.size)
    }

    /**
     * The page gets a frame only once the judgement has settled. While it is pending, the hand-over of the request (the `onDone` that the listen
     * path uses for the page delivery and the receipt) has not run; it runs once, with the settled verdict.
     */
    @Test fun aFrameIsNotDeliveredToThePageBeforeTheJudgementSettles() {
        val slow = CallKeyJudgeFlow(boundMs = 5_000L)
        val gate = CountDownLatch(1)
        val handedOver = CopyOnWriteArrayList<CallerKeyJudge.Verdict>()
        val work = { gate.await(5, TimeUnit.SECONDS); CallerKeyJudge.Verdict.PASS_FIRST_CONTACT }
        slow.request(local, callId, sessionId, from, later, now, { _, _ -> work() }) { handedOver.add(it) }
        Thread.sleep(150)
        assertTrue("handed over while pending", handedOver.isEmpty())
        gate.countDown()
        val deadline = System.currentTimeMillis() + 3_000L
        while (handedOver.isEmpty() && System.currentTimeMillis() < deadline) Thread.sleep(10)
        assertEquals(listOf(CallerKeyJudge.Verdict.PASS_FIRST_CONTACT), handedOver.toList())
    }

    /**
     * The locked-screen and cold-start requests pass no consumer of the verdict: their `onDone` is empty. The verdict is still recorded, the observer
     * is still told once, and a deny still ends the call. Nothing on this path is handed to the page.
     */
    @Test fun aRequestWithNoConsumerStillRecordsTheDenyAndEndsTheCall() {
        VoiceV4CallStage.retain(callId, sessionId, later, "0x2222222222222222222222222222222222222222")
        val firsts = CopyOnWriteArrayList<CallerKeyJudge.Verdict>()
        flow.request(local, callId, sessionId, from, later, now, { _, _ -> CallerKeyJudge.Verdict.DENY_MISMATCH }, onFirst = { firsts.add(it) }) { }
        val deadline = System.currentTimeMillis() + 3_000L
        while (firsts.isEmpty() && System.currentTimeMillis() < deadline) Thread.sleep(10)
        assertEquals(listOf(CallerKeyJudge.Verdict.DENY_MISMATCH), firsts.toList())
        assertEquals(listOf("$callId|$sessionId|$from|deny_mismatch"), seen.toList())
        assertFalse(flow.passed(local, callId, sessionId, now))
        assertFalse(VoiceV4CallStage.isRetainedPreconnect(callId, sessionId, now))
    }

    /**
     * A locked-screen offer rings first (the call is retained), then a deny closes the system call: the observer is told the deny at once, and the
     * call ends, so no later accept can pass it.
     */
    @Test fun aLockScreenRingThenDenyClosesTheSystemCall() {
        VoiceV4CallStage.retain(callId, sessionId, later, "0x2222222222222222222222222222222222222222")
        assertTrue(VoiceV4CallStage.isRetainedPreconnect(callId, sessionId, now))
        flow.request(local, callId, sessionId, from, later, now, { _, _ -> CallerKeyJudge.Verdict.DENY_MISMATCH }) { }
        val deadline = System.currentTimeMillis() + 3_000L
        while (seen.isEmpty() && System.currentTimeMillis() < deadline) Thread.sleep(10)
        assertEquals(listOf("$callId|$sessionId|$from|deny_mismatch"), seen.toList())
        assertFalse(VoiceV4CallStage.isRetainedPreconnect(callId, sessionId, now))
    }

    @Test fun expiredVerdictIsNotPassed() {
        assertEquals(CallerKeyJudge.Verdict.PASS_SAME, next(ask({ CallerKeyJudge.Verdict.PASS_SAME }, expiresAt = now + 10)))
        assertTrue(flow.passed(local, callId, sessionId, now + 10))
        assertFalse(flow.passed(local, callId, sessionId, now + 11))
    }

    @Test fun verdictIsKeptPerAccount() {
        flow.settleNow(local, callId, sessionId, from, later, CallerKeyJudge.Verdict.PASS_SAME)
        assertTrue(flow.passed(local, callId, sessionId, now))
        assertFalse(flow.passed("0x" + "22".repeat(20), callId, sessionId, now))
        assertNull(flow.verdict("0x" + "22".repeat(20), callId, sessionId, now))
    }

    @Test fun passedIsFalseAfterTheAccountIsCleared() {
        flow.settleNow(local, callId, sessionId, from, later, CallerKeyJudge.Verdict.PASS_SAME)
        assertTrue(flow.passed(local, callId, sessionId, now))
        flow.forget(local)
        assertFalse(flow.passed(local, callId, sessionId, now))
        assertNull(flow.verdict(local, callId, sessionId, now))
    }

    @Test fun aJudgementThatFinishesAfterTheClearDoesNotPass() {
        val gate = CountDownLatch(1)
        val work = { gate.await(5, TimeUnit.SECONDS); CallerKeyJudge.Verdict.PASS_FIRST_CONTACT }
        val q = ask(work)
        flow.forget(local)
        gate.countDown()
        assertEquals(CallerKeyJudge.Verdict.UNCONFIRMED, next(q))
        assertFalse(flow.passed(local, callId, sessionId, now))
        assertEquals(0, seen.size)
    }

    @Test fun theJudgementRunsOffTheRequestingThread() {
        val requester = Thread.currentThread()
        val ran = LinkedBlockingQueue<Thread>()
        val work = { ran.add(Thread.currentThread()); CallerKeyJudge.Verdict.PASS_SAME }
        assertEquals(CallerKeyJudge.Verdict.PASS_SAME, next(ask(work)))
        val where = ran.poll(3, TimeUnit.SECONDS)
        assertFalse(where === requester)
        assertEquals("callkey-judge", where?.name)
    }

    /** The verdict is kept from the offer's createdAt plus the replay window, not from the judgement time. */
    @Test fun aVerdictIsKeptFromTheOffersCreatedAtNotFromTheClock() {
        assertEquals(now + 600_000L, CallKeyJudgeFlow.keepUntil(now - 600_000L, null, now))
    }

    /** The offer's own expiry extends the keep when it is later than the replay window from the createdAt. */
    @Test fun theOffersExpiryExtendsTheKeepWhenItIsLater() {
        assertEquals(now + 5_000_000L, CallKeyJudgeFlow.keepUntil(now, now + 5_000_000L, now))
        assertEquals(now + CallKeyJudgeFlow.REPLAY_WINDOW_MS, CallKeyJudgeFlow.keepUntil(now, now + 10L, now))
    }

    /** Without a createdAt the base is the judgement time: the cold-start open item, kept as the iOS side keeps it. */
    @Test fun withoutACreatedAtTheJudgementTimeIsTheBase() {
        assertEquals(now + CallKeyJudgeFlow.REPLAY_WINDOW_MS, CallKeyJudgeFlow.keepUntil(null, null, now))
    }

    @Test fun theCacheKeyIsTheCallIdAndTheSessionId() {
        val runs = AtomicInteger(0)
        val work = { runs.incrementAndGet(); CallerKeyJudge.Verdict.PASS_SAME }
        assertEquals(CallerKeyJudge.Verdict.PASS_SAME, next(ask(work)))
        assertEquals(CallerKeyJudge.Verdict.PASS_SAME, next(ask(work, s = "c3".repeat(16))))
        assertEquals(2, runs.get())
        assertEquals(CallerKeyJudge.Verdict.PASS_SAME, next(ask(work)))
        assertEquals(2, runs.get())
    }
}
