package network.conet.chat.nativekey

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.UUID
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

/**
 * The per-callback guards of [CallKeyJudgeFlow]'s settle: a failing callback does not stop the others. A judgement is held on a gate while two later
 * requests join it as waiters, so the settle runs the starter's answer and then both waiters, in that order.
 */
class CallbackGuardTest {
    private val now = 1796256001000L
    private val local = "0x" + "d1".repeat(20)
    private val from = "0x" + "d2".repeat(20)

    /**
     * One judgement on a fresh flow, held until both later requests have joined it as waiters. [onFirst] is the first-verdict callback; [starterDone]
     * is the answer of the request that started the judgement; [laterDone] is the answer of each later request.
     */
    private fun heldJudgement(
        flow: CallKeyJudgeFlow,
        callId: String,
        onFirst: ((CallerKeyJudge.Verdict) -> Unit)?,
        starterDone: (CallerKeyJudge.Verdict) -> Unit,
        laterDone: (CallerKeyJudge.Verdict) -> Unit,
    ) {
        val sessionId = "session-$callId"
        val gate = CountDownLatch(1)
        flow.request(
            local, callId, sessionId, from, now + 60_000L, now,
            { _, _ ->
                gate.await(5, TimeUnit.SECONDS)
                CallerKeyJudge.Verdict.UNCONFIRMED
            },
            onFirst,
            onDone = starterDone,
        )
        flow.request(
            local, callId, sessionId, from, now + 60_000L, now,
            { _, _ -> CallerKeyJudge.Verdict.UNCONFIRMED },
            null,
            onDone = laterDone,
        )
        flow.request(
            local, callId, sessionId, from, now + 60_000L, now,
            { _, _ -> CallerKeyJudge.Verdict.UNCONFIRMED },
            null,
            onDone = laterDone,
        )
        gate.countDown()
    }

    @Test fun aLaterWaiterIsCalledWhenAnEarlierOnDoneFails() {
        val flow = CallKeyJudgeFlow()
        val verdicts = CopyOnWriteArrayList<CallerKeyJudge.Verdict>()
        val called = CountDownLatch(3)
        heldJudgement(
            flow,
            "waiter-${UUID.randomUUID()}",
            onFirst = null,
            starterDone = {
                called.countDown()
                throw RuntimeException("injected")
            },
            laterDone = {
                verdicts.add(it)
                called.countDown()
            },
        )
        assertTrue("both later waiters are called after the failing answer", called.await(5, TimeUnit.SECONDS))
        assertEquals(
            "both later waiters get the recorded verdict",
            listOf(CallerKeyJudge.Verdict.UNCONFIRMED, CallerKeyJudge.Verdict.UNCONFIRMED),
            verdicts.toList(),
        )
    }

    @Test fun aLaterWaiterIsCalledWhenOnFirstFails() {
        val flow = CallKeyJudgeFlow()
        val verdicts = CopyOnWriteArrayList<CallerKeyJudge.Verdict>()
        val called = CountDownLatch(3)
        heldJudgement(
            flow,
            "first-${UUID.randomUUID()}",
            onFirst = { throw RuntimeException("injected") },
            starterDone = { called.countDown() },
            laterDone = {
                verdicts.add(it)
                called.countDown()
            },
        )
        assertTrue("both later waiters are called after the failing onFirst", called.await(5, TimeUnit.SECONDS))
        assertEquals(
            "both later waiters get the recorded verdict",
            listOf(CallerKeyJudge.Verdict.UNCONFIRMED, CallerKeyJudge.Verdict.UNCONFIRMED),
            verdicts.toList(),
        )
    }

    /** The guard's line names the exception's class and never its message, so a message that carries content cannot reach the log through it. */
    @Test fun theFailureLineNamesTheExceptionClassAndNotItsMessage() {
        val secret = "secret-${UUID.randomUUID()}"
        val line = GuardFailureLog.line("judgement callback waiter failed", RuntimeException(secret))
        assertEquals("judgement callback waiter failed: RuntimeException", line)
        assertFalse("the message does not reach the line", line.contains(secret))
    }
}
