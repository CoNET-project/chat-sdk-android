package network.conet.chat.nativekey

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger

/**
 * Plan r2 §5 and CONFIRM r4: an unconfirmed verdict is not cached and ends nothing; the cold pull re-judges it once; the accept gate re-checks it once,
 * on a non-main thread, within the internal 4 seconds. A repeated read is counted by the judgement's work.
 */
class CallKeyRecheckTest {
    private val local = "0x" + "11".repeat(20)
    private val caller = "0x" + "ab".repeat(20)
    private val now = System.currentTimeMillis()

    /** One request, waited for; returns the verdict it was given. */
    private fun ask(
        flow: CallKeyJudgeFlow, callId: String, work: JudgeWork, recheck: Boolean,
    ): CallerKeyJudge.Verdict {
        val done = CountDownLatch(1)
        var got: CallerKeyJudge.Verdict? = null
        flow.request(local, callId, "s", caller, now + 60_000, now, work, recheck = recheck) { v ->
            got = v
            done.countDown()
        }
        assertTrue(done.await(3, TimeUnit.SECONDS))
        return got!!
    }

    @Test fun unconfirmedIsNotCachedAndAPlainRequestDoesNotRead() {
        val flow = CallKeyJudgeFlow(boundMs = 5_000L, queueCapMs = 5_000L)
        val reads = AtomicInteger(0)
        val work: JudgeWork = { _, _ -> reads.incrementAndGet(); CallerKeyJudge.Verdict.UNCONFIRMED }
        assertEquals(CallerKeyJudge.Verdict.UNCONFIRMED, ask(flow, "c1", work, recheck = false))
        assertNull(flow.verdict(local, "c1", "s", now))
        assertEquals(CallerKeyJudge.Verdict.UNCONFIRMED, ask(flow, "c1", work, recheck = false))
        assertEquals(1, reads.get())
    }

    @Test fun theColdPullRejudgesAnUnconfirmedVerdictOnceAndNoMore() {
        val flow = CallKeyJudgeFlow(boundMs = 5_000L, queueCapMs = 5_000L)
        val reads = AtomicInteger(0)
        val work: JudgeWork = { _, _ -> reads.incrementAndGet(); CallerKeyJudge.Verdict.UNCONFIRMED }
        assertEquals(CallerKeyJudge.Verdict.UNCONFIRMED, ask(flow, "c2", work, recheck = true))
        assertEquals(1, reads.get())
        // The one cold re-judgement: it reads again; the answer is unconfirmed again, so the cold pull's quota is spent.
        assertEquals(CallerKeyJudge.Verdict.UNCONFIRMED, ask(flow, "c2", work, recheck = true))
        assertEquals(2, reads.get())
        assertEquals(CallerKeyJudge.Verdict.UNCONFIRMED, ask(flow, "c2", work, recheck = true))
        assertEquals(2, reads.get())
    }

    @Test fun aRejudgeThatPassesIsRecordedAndAnswersLaterRequestsWithoutReading() {
        val flow = CallKeyJudgeFlow(boundMs = 5_000L, queueCapMs = 5_000L)
        val reads = AtomicInteger(0)
        val work: JudgeWork = { _, _ ->
            if (reads.incrementAndGet() == 1) CallerKeyJudge.Verdict.UNCONFIRMED else CallerKeyJudge.Verdict.PASS_FIRST_CONTACT
        }
        assertEquals(CallerKeyJudge.Verdict.UNCONFIRMED, ask(flow, "c3", work, recheck = true))
        assertEquals(CallerKeyJudge.Verdict.PASS_FIRST_CONTACT, ask(flow, "c3", work, recheck = true))
        assertEquals(CallerKeyJudge.Verdict.PASS_FIRST_CONTACT, ask(flow, "c3", work, recheck = false))
        assertEquals(2, reads.get())
        assertTrue(flow.passed(local, "c3", "s", now))
    }

    @Test fun theAcceptRechecksAnUnconfirmedVerdictOnceOffTheMainThread() {
        val flow = CallKeyJudgeFlow(boundMs = 5_000L, queueCapMs = 5_000L)
        val reads = AtomicInteger(0)
        val work: JudgeWork = { _, _ ->
            if (reads.incrementAndGet() == 1) CallerKeyJudge.Verdict.UNCONFIRMED else CallerKeyJudge.Verdict.PASS_SAME
        }
        assertEquals(CallerKeyJudge.Verdict.UNCONFIRMED, ask(flow, "c4", work, recheck = false))
        assertTrue(flow.passedOrRecheckedForAccept(local, "c4", "s", now, mainThread = false))
        assertEquals(2, reads.get())
        // A passing verdict is the answer: no further read.
        assertTrue(flow.passedOrRecheckedForAccept(local, "c4", "s", now, mainThread = false))
        assertEquals(2, reads.get())
    }

    @Test fun theAcceptRecheckIsSpentAfterOneRetryAndNeverRunsOnTheMainThread() {
        val flow = CallKeyJudgeFlow(boundMs = 5_000L, queueCapMs = 5_000L)
        val reads = AtomicInteger(0)
        val work: JudgeWork = { _, _ -> reads.incrementAndGet(); CallerKeyJudge.Verdict.UNCONFIRMED }
        assertEquals(CallerKeyJudge.Verdict.UNCONFIRMED, ask(flow, "c5", work, recheck = false))
        assertFalse(flow.passedOrRecheckedForAccept(local, "c5", "s", now, mainThread = true))
        assertEquals(1, reads.get())
        assertFalse(flow.passedOrRecheckedForAccept(local, "c5", "s", now, mainThread = false))
        assertEquals(2, reads.get())
        assertFalse(flow.passedOrRecheckedForAccept(local, "c5", "s", now, mainThread = false))
        assertEquals(2, reads.get())
    }
}
