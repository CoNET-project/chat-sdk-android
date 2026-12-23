package network.conet.chat.nativekey

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger

/**
 * Plan 2.1 and the confirmation: the bound counts from the start of the judgement; a judgement past the bound is abandoned and its late result
 * records nothing; a judgement that waits in the queue past the queue cap is abandoned as UNCONFIRMED and never runs.
 */
class CallKeyJudgeTimingTest {
    private val local = "0x" + "11".repeat(20)
    private val caller = "0x" + "ab".repeat(20)
    private val now = System.currentTimeMillis()

    @Test fun aRunPastTheBoundIsAbandonedAndItsLateResultRecordsNothing() {
        val flow = CallKeyJudgeFlow(boundMs = 200L, queueCapMs = 5_000L)
        val done = CountDownLatch(1)
        var first: CallerKeyJudge.Verdict? = null
        var lateCommit: Boolean? = null
        flow.request(local, "c1", "s1", caller, now + 60_000, now, { _, gate ->
            Thread.sleep(600)
            lateCommit = gate()
            CallerKeyJudge.Verdict.PASS_FIRST_CONTACT
        }) { v ->
            first = v
            done.countDown()
        }
        assertTrue(done.await(3, TimeUnit.SECONDS))
        assertEquals(CallerKeyJudge.Verdict.UNCONFIRMED, first)
        // The late PASS of the run finished after the bound: the key stays UNCONFIRMED, nothing is recorded as a pass.
        Thread.sleep(800)
        val second = CountDownLatch(1)
        var again: CallerKeyJudge.Verdict? = null
        flow.request(local, "c1", "s1", caller, now + 60_000, now, { _, _ -> error("settled keys do not run again") }) { v ->
            again = v
            second.countDown()
        }
        assertTrue(second.await(1, TimeUnit.SECONDS))
        assertEquals(CallerKeyJudge.Verdict.UNCONFIRMED, again)
        // The abandoned run may not write: its commit is refused, and the call has not passed.
        assertEquals(false, lateCommit)
        assertFalse(flow.passed(local, "c1", "s1", now))
    }

    @Test fun aJudgementWaitingPastTheQueueCapIsAbandonedAndNeverRuns() {
        val flow = CallKeyJudgeFlow(boundMs = 5_000L, queueCapMs = 150L)
        val blockerDone = CountDownLatch(1)
        flow.request(local, "blocker", "s", caller, now + 60_000, now, { _, _ ->
            Thread.sleep(500)
            CallerKeyJudge.Verdict.DENY_MISMATCH
        }) { blockerDone.countDown() }
        val ran = AtomicInteger(0)
        val queued = CountDownLatch(1)
        var verdict: CallerKeyJudge.Verdict? = null
        flow.request(local, "queued", "s", caller, now + 60_000, now, { _, _ ->
            ran.incrementAndGet()
            CallerKeyJudge.Verdict.PASS_FIRST_CONTACT
        }) { v ->
            verdict = v
            queued.countDown()
        }
        assertTrue(queued.await(2, TimeUnit.SECONDS))
        assertEquals(CallerKeyJudge.Verdict.UNCONFIRMED, verdict)
        assertTrue(blockerDone.await(3, TimeUnit.SECONDS))
        Thread.sleep(200)
        assertEquals(0, ran.get())
        assertFalse(flow.passed(local, "queued", "s", now))
        // The judgement that was running is not abandoned: its own verdict is the one recorded.
        assertEquals(CallerKeyJudge.Verdict.DENY_MISMATCH, flow.verdict(local, "blocker", "s", now))
    }
}
