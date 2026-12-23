package network.conet.chat.nativekey

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong

/** The cold pull of a verified V4 offer: every cell of the table of plan r2 §5.2, with the bounded wait of ruling r4 item 7. */
class H46ColdPullTest {
    private val local = "0x" + "11".repeat(20)
    private val caller = "0x" + "ab".repeat(20)
    private val other = "0x" + "cd".repeat(20)
    private val now = 1_700_000_000_000L
    private val expiresAt = now + 60_000L
    private val seen = CopyOnWriteArrayList<String>()

    /** The pin check of a verified entry whose pin is usable, and of one whose pin is not. */
    private val goodPin: () -> CallerKeyJudge.Verdict = { CallerKeyJudge.Verdict.PASS_SAME }
    private val noPin: () -> CallerKeyJudge.Verdict = { CallerKeyJudge.Verdict.UNCONFIRMED }

    private fun flow(clock: () -> Long = { System.currentTimeMillis() }): CallKeyJudgeFlow =
        CallKeyJudgeFlow(boundMs = 10_000L, queueCapMs = 10_000L, clock = clock)
            .also { it.observer = { _, _, _, v -> seen.add(v) } }

    /** A round whose two endpoints were both down. It waits at [hold] first. */
    private fun down(reads: AtomicInteger = AtomicInteger(), hold: CountDownLatch? = null): JudgeWork = { _, gate ->
        reads.incrementAndGet()
        hold?.await(3, TimeUnit.SECONDS)
        gate.reportNodesDown()
        CallerKeyJudge.Verdict.UNCONFIRMED
    }

    /** Answers the verdicts in turn, the last one repeating. */
    private fun answers(reads: AtomicInteger, vararg verdicts: CallerKeyJudge.Verdict): JudgeWork = { _, _ ->
        verdicts[minOf(reads.getAndIncrement(), verdicts.size - 1)]
    }

    private fun CallKeyJudgeFlow.ask(
        callId: String,
        work: JudgeWork,
        pin: (() -> CallerKeyJudge.Verdict)? = null,
        from: String = caller,
        recheck: Boolean = false,
        onFirst: ((CallerKeyJudge.Verdict) -> Unit)? = null,
    ): LinkedBlockingQueue<CallerKeyJudge.Verdict> {
        val q = LinkedBlockingQueue<CallerKeyJudge.Verdict>()
        request(local, callId, "s", from, expiresAt, now, work, onFirst, recheck, pin) { q.add(it) }
        return q
    }

    private fun LinkedBlockingQueue<CallerKeyJudge.Verdict>.next(): CallerKeyJudge.Verdict? = poll(3, TimeUnit.SECONDS)

    /** The cold pull as the locked-screen entry runs it: true when the offer is returned Verified, false for the existing failure code. */
    private fun CallKeyJudgeFlow.coldPull(
        callId: String,
        work: JudgeWork,
        pin: () -> CallerKeyJudge.Verdict = noPin,
        from: String = caller,
        mainThread: Boolean = false,
        onFirst: ((CallerKeyJudge.Verdict) -> Unit)? = null,
    ): Boolean {
        val verified = VoiceOfferDecrypt.V4Result.Verified(JSONObject(), callId, "s", from)
        val result = VoiceOfferDecrypt.gateVerified(this, verified, local, expiresAt, now, work, pin, mainThread, onFirst)
        if (result is VoiceOfferDecrypt.V4Result.Fail) {
            assertEquals(VoiceOfferDecrypt.INVALID_V4_OFFER, result.code)
            return false
        }
        return result === verified
    }

    private fun inThread(body: () -> Boolean): LinkedBlockingQueue<Boolean> {
        val q = LinkedBlockingQueue<Boolean>()
        Thread { q.add(body()) }.apply { isDaemon = true }.start()
        return q
    }

    private fun LinkedBlockingQueue<Boolean>.result(): Boolean? = poll(3, TimeUnit.SECONDS)

    /** Waits until the judgements queued before this point have run. */
    private fun settleAll(flow: CallKeyJudgeFlow) {
        val done = CountDownLatch(1)
        flow.serial { done.countDown() }
        assertTrue(done.await(3, TimeUnit.SECONDS))
    }

    // ---- A4: the cold pull's table (plan r2 §5.2, r4 7) ------------------------------------------------------------------

    /** A refused offer still completes the note of a refusal found without the offer's time: nothing returns before the offer is seen. */
    @Test fun theLockedScreenPathRefusesADeniedCallOnlyAfterTheOfferIsSeen() {
        val source = File("src/main/java/network/conet/chat/nativekey/VoiceOfferDecrypt.kt").readText(Charsets.UTF_8)
        val body = source.substring(source.indexOf("fun decryptVerifiedV4Offer("), source.indexOf("internal fun gateVerified("))
        val seenAt = body.indexOf("CallKeyNotes.offerSeen(")
        assertTrue("the offer is reported as seen", seenAt >= 0)
        assertTrue("the judgement is asked after that", body.indexOf("result = gateVerified(") > seenAt)
        assertFalse("no refusal returns before the offer is seen", body.substring(0, seenAt).contains("return V4Result"))
    }

    @Test fun aCallNeverJudgedOrInItsFirstJudgementIsReturnedAtOnce() {
        val flow = flow()
        val hold = CountDownLatch(1)
        val reads = AtomicInteger()
        val slow = down(reads, hold)
        assertTrue(flow.coldPull("a1", slow))
        assertTrue(flow.coldPull("a1", slow))
        assertTrue(flow.coldPull("a1", slow, mainThread = true))
        hold.countDown()
        settleAll(flow)
        assertEquals(1, reads.get())
    }

    /**
     * The decline of a held offer fetches it through the same entry. After a process restart the call is never judged, and while its first judgement
     * runs it is returned too, so the decline is sent. It does not wait.
     */
    @Test fun theDeclineFetchStillGetsVerifiedWhenNeverJudgedAndDuringTheFirstJudgement() {
        val flow = flow()
        val hold = CountDownLatch(1)
        val work = down(hold = hold)
        try {
            assertEquals(true, inThread { flow.coldPull("a10", work) }.poll(1, TimeUnit.SECONDS))
            assertEquals(true, inThread { flow.coldPull("a10", work) }.poll(1, TimeUnit.SECONDS))
        } finally {
            hold.countDown()
        }
    }

    @Test fun aPassedCallIsReturnedAndADeniedOneIsNot() {
        val flow = flow()
        val pass = answers(AtomicInteger(), CallerKeyJudge.Verdict.PASS_SAME)
        val deny = answers(AtomicInteger(), CallerKeyJudge.Verdict.DENY_MISMATCH)
        assertEquals(CallerKeyJudge.Verdict.PASS_SAME, flow.ask("a2", pass).next())
        assertEquals(CallerKeyJudge.Verdict.DENY_MISMATCH, flow.ask("a3", deny).next())
        assertTrue(flow.coldPull("a2", pass))
        assertFalse(flow.coldPull("a3", deny))
        assertFalse(flow.coldPull("a3", deny, mainThread = true))
        assertTrue(flow.denied(local, "a3", "s", now))
    }

    @Test fun anUnconfirmedCallIsRejudgedOnceAndReturnedOnlyOnAPass() {
        val flow = flow()
        val passing = AtomicInteger()
        val pass = answers(passing, CallerKeyJudge.Verdict.UNCONFIRMED, CallerKeyJudge.Verdict.PASS_SAME)
        assertEquals(CallerKeyJudge.Verdict.UNCONFIRMED, flow.ask("a4", pass).next())
        settleAll(flow)
        assertTrue(flow.coldPull("a4", pass))
        assertEquals(2, passing.get())

        val failing = AtomicInteger()
        val still = answers(failing, CallerKeyJudge.Verdict.UNCONFIRMED)
        assertEquals(CallerKeyJudge.Verdict.UNCONFIRMED, flow.ask("a5", still).next())
        settleAll(flow)
        assertFalse(flow.coldPull("a5", still))
        assertEquals(2, failing.get())
    }

    @Test fun aSpentRejudgementNeitherReadsNorReturnsTheOffer() {
        val flow = flow()
        val reads = AtomicInteger()
        val still = answers(reads, CallerKeyJudge.Verdict.UNCONFIRMED)
        assertEquals(CallerKeyJudge.Verdict.UNCONFIRMED, flow.ask("a8", still).next())
        settleAll(flow)
        flow.coldPull("a8", still)
        assertFalse(flow.coldPull("a8", still))
        assertFalse(flow.coldPull("a8", still))
        assertEquals(2, reads.get())
    }

    @Test fun theMainThreadNeverRejudgesAndDoesNotSpendTheRejudgement() {
        val flow = flow()
        val reads = AtomicInteger()
        val work = answers(reads, CallerKeyJudge.Verdict.UNCONFIRMED, CallerKeyJudge.Verdict.PASS_SAME)
        assertEquals(CallerKeyJudge.Verdict.UNCONFIRMED, flow.ask("a6", work).next())
        settleAll(flow)
        assertFalse(flow.coldPull("a6", work, mainThread = true))
        assertEquals(1, reads.get())
        assertTrue(flow.coldPull("a6", work))
        assertEquals(2, reads.get())
    }

    @Test fun aColdPullDuringARejudgementWaitsForItsResult() {
        val flow = flow()
        val reads = AtomicInteger()
        val hold = CountDownLatch(1)
        val work: JudgeWork = { _, _ ->
            if (reads.incrementAndGet() == 1) {
                CallerKeyJudge.Verdict.UNCONFIRMED
            } else {
                hold.await(3, TimeUnit.SECONDS)
                CallerKeyJudge.Verdict.PASS_SAME
            }
        }
        assertEquals(CallerKeyJudge.Verdict.UNCONFIRMED, flow.ask("a7", work).next())
        settleAll(flow)
        val first = inThread { flow.coldPull("a7", work) }
        Thread.sleep(200)
        val second = inThread { flow.coldPull("a7", work) }
        assertFalse("the main thread does not wait", flow.coldPull("a7", work, mainThread = true))
        Thread.sleep(200)
        assertTrue("both wait while the re-judgement runs", first.isEmpty() && second.isEmpty())
        hold.countDown()
        assertEquals(true, first.result())
        assertEquals(true, second.result())
        assertEquals(2, reads.get())
    }

    /** The wait is what is left of the round's bound: a round already past its bound on the flow's clock is not waited for. */
    @Test fun aColdPullWaitsNoLongerThanWhatIsLeftOfTheRound() {
        val time = AtomicLong(now)
        val flow = flow(time::get)
        val reads = AtomicInteger()
        val hold = CountDownLatch(1)
        val work: JudgeWork = { _, _ ->
            if (reads.incrementAndGet() > 1) hold.await(5, TimeUnit.SECONDS)
            CallerKeyJudge.Verdict.UNCONFIRMED
        }
        assertEquals(CallerKeyJudge.Verdict.UNCONFIRMED, flow.ask("a9", work).next())
        settleAll(flow)
        val first = inThread { flow.coldPull("a9", work) }
        Thread.sleep(200)
        time.addAndGet(10_000L)
        try {
            assertEquals(false, inThread { flow.coldPull("a9", work) }.poll(1, TimeUnit.SECONDS))
        } finally {
            hold.countDown()
        }
        assertEquals(false, first.result())
    }
}
