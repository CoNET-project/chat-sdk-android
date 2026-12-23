package network.conet.chat.nativekey

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong

/**
 * Entries of one call (rulings H46 r3 and r4): the offline release belongs to the entry that verified the offer, every round and record carries its
 * caller, and the accept waits and re-checks within its 4 seconds.
 */
class H46JudgeEntriesTest {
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

    private fun CallKeyJudgeFlow.accept(callId: String, from: String = caller, mainThread: Boolean = false): Boolean =
        passedOrRecheckedForAccept(local, callId, "s", from, now, mainThread)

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

    // ---- A1 and r4 4, 5: the release belongs to the entry that verified the offer, in all three orders -------------------------

    @Test fun unverifiedFirstThenVerifiedJoinsOnlyTheVerifiedEntryIsReleasedAndItIsAnnouncedOnce() {
        val flow = flow()
        val hold = CountDownLatch(1)
        val unverified = flow.ask("o1", down(hold = hold))
        val verified = flow.ask("o1", down(), goodPin)
        hold.countDown()
        assertEquals(CallerKeyJudge.Verdict.PASS_SAME, verified.next())
        assertEquals(CallerKeyJudge.Verdict.UNCONFIRMED, unverified.next())
        settleAll(flow)
        assertEquals(listOf("pass_same"), seen.toList())
        assertTrue(flow.passed(local, "o1", "s", now))
    }

    @Test fun verifiedFirstThenUnverifiedJoinsAndGetsUnconfirmed() {
        val flow = flow()
        val hold = CountDownLatch(1)
        val verified = flow.ask("o2", down(hold = hold), goodPin)
        val unverified = flow.ask("o2", down())
        hold.countDown()
        assertEquals(CallerKeyJudge.Verdict.PASS_SAME, verified.next())
        assertEquals(CallerKeyJudge.Verdict.UNCONFIRMED, unverified.next())
        settleAll(flow)
        assertEquals(listOf("pass_same"), seen.toList())
    }

    @Test fun aVerifiedEntryAfterTheUnverifiedRoundSettledIsReleasedWithoutAnotherRead() {
        val flow = flow()
        val reads = AtomicInteger()
        assertEquals(CallerKeyJudge.Verdict.UNCONFIRMED, flow.ask("o3", down(reads)).next())
        settleAll(flow)
        assertEquals(CallerKeyJudge.Verdict.PASS_SAME, flow.ask("o3", down(reads), goodPin).next())
        assertEquals(1, reads.get())
        assertEquals(listOf("unconfirmed", "pass_same"), seen.toList())
        // An entry without its own check does not get the released pass.
        assertEquals(CallerKeyJudge.Verdict.UNCONFIRMED, flow.ask("o3", down(reads)).next())
        assertEquals(1, reads.get())
    }

    @Test fun aVerifiedEntryWithoutAUsablePinStaysUnconfirmed() {
        val flow = flow()
        val reads = AtomicInteger()
        assertEquals(CallerKeyJudge.Verdict.UNCONFIRMED, flow.ask("o4", down(reads), noPin).next())
        settleAll(flow)
        assertEquals(CallerKeyJudge.Verdict.UNCONFIRMED, flow.ask("o4", down(reads), noPin).next())
        assertEquals(1, reads.get())
        assertEquals(listOf("unconfirmed"), seen.toList())
    }

    // ---- r4 1: every round and record carries its caller ------------------------------------------------------------------

    @Test fun anotherCallerUnderTheSameIdsDoesNotJoinAndItsPinIsNotUsed() {
        val flow = flow()
        val hold = CountDownLatch(1)
        val first = flow.ask("c1", down(hold = hold))
        val pinAsked = AtomicInteger()
        val otherPin: () -> CallerKeyJudge.Verdict = {
            pinAsked.incrementAndGet()
            CallerKeyJudge.Verdict.PASS_SAME
        }
        assertEquals(CallerKeyJudge.Verdict.UNCONFIRMED, flow.ask("c1", down(), otherPin, from = other).next())
        assertFalse(flow.accept("c1", from = other))
        hold.countDown()
        assertEquals(CallerKeyJudge.Verdict.UNCONFIRMED, first.next())
        settleAll(flow)
        assertEquals(CallerKeyJudge.Verdict.UNCONFIRMED, flow.ask("c1", down(), otherPin, from = other).next())
        assertEquals(0, pinAsked.get())
        assertFalse(flow.passed(local, "c1", "s", now))
    }

    @Test fun aKeptPassBelongsToItsCallerCaseIgnored() {
        val flow = flow()
        val reads = AtomicInteger()
        val pass = answers(reads, CallerKeyJudge.Verdict.PASS_FIRST_CONTACT)
        assertEquals(CallerKeyJudge.Verdict.PASS_FIRST_CONTACT, flow.ask("c2", pass).next())
        assertEquals(CallerKeyJudge.Verdict.UNCONFIRMED, flow.ask("c2", pass, from = other).next())
        assertFalse(flow.accept("c2", from = other))
        assertEquals(CallerKeyJudge.Verdict.UNCONFIRMED, flow.ask("c2", pass, goodPin, from = other, recheck = true).next())
        assertTrue(flow.accept("c2", from = "0x" + "AB".repeat(20)))
        assertEquals(1, reads.get())
    }

    // ---- r4 3: a record once read bars the offline release of this call in every later round -----------------------------

    @Test fun aRecordReadInAnEarlierRoundBarsTheReleaseButAnAnswerWithoutARecordDoesNot() {
        val flow = flow()
        val readRecord: JudgeWork = { _, gate ->
            gate.reportRecordRead()
            CallerKeyJudge.Verdict.UNCONFIRMED
        }
        assertEquals(CallerKeyJudge.Verdict.UNCONFIRMED, flow.ask("r1", readRecord).next())
        settleAll(flow)
        // The next round, the cold pull's, has both endpoints down.
        assertEquals(CallerKeyJudge.Verdict.UNCONFIRMED, flow.ask("r1", down(), goodPin, recheck = true).next())
        assertFalse(flow.passed(local, "r1", "s", now))

        // A round that read no record (only the chain id, say) affects itself alone: the next round may still release.
        assertEquals(CallerKeyJudge.Verdict.UNCONFIRMED, flow.ask("r2", answers(AtomicInteger(), CallerKeyJudge.Verdict.UNCONFIRMED)).next())
        settleAll(flow)
        assertEquals(CallerKeyJudge.Verdict.PASS_SAME, flow.ask("r2", down(), goodPin, recheck = true).next())
        assertTrue(flow.passed(local, "r2", "s", now))
    }

    @Test fun clearingTheAccountDropsTheFactAnEarlierRoundLeft() {
        val flow = flow()
        assertEquals(CallerKeyJudge.Verdict.UNCONFIRMED, flow.ask("f1", down()).next())
        settleAll(flow)
        flow.forget(local)
        val reads = AtomicInteger()
        val after = answers(reads, CallerKeyJudge.Verdict.UNCONFIRMED)
        assertEquals(CallerKeyJudge.Verdict.UNCONFIRMED, flow.ask("f1", after, goodPin).next())
        assertEquals("a new round runs; nothing is kept from before the clear", 1, reads.get())
    }

    // ---- A6: the first deny is noted and announced whichever round finds it ----------------------------------------------

    @Test fun aDenyFoundByTheColdRejudgementIsNotedAndAnnouncedOnce() {
        val flow = flow()
        val noted = CopyOnWriteArrayList<CallerKeyJudge.Verdict>()
        val reads = AtomicInteger()
        val work = answers(reads, CallerKeyJudge.Verdict.UNCONFIRMED, CallerKeyJudge.Verdict.DENY_MISMATCH)
        assertEquals(CallerKeyJudge.Verdict.UNCONFIRMED, flow.ask("d1", work).next())
        settleAll(flow)
        repeat(2) {
            assertEquals(CallerKeyJudge.Verdict.DENY_MISMATCH, flow.ask("d1", work, recheck = true, onFirst = { noted.add(it) }).next())
        }
        settleAll(flow)
        assertEquals(listOf(CallerKeyJudge.Verdict.DENY_MISMATCH), noted.toList())
        assertEquals(listOf("unconfirmed", "deny_mismatch"), seen.toList())
    }

    @Test fun aDenyFoundByTheAcceptRecheckIsNotedByTheFirstRequestsCallback() {
        val flow = flow()
        val noted = CopyOnWriteArrayList<CallerKeyJudge.Verdict>()
        val work = answers(AtomicInteger(), CallerKeyJudge.Verdict.UNCONFIRMED, CallerKeyJudge.Verdict.DENY_MISMATCH)
        assertEquals(CallerKeyJudge.Verdict.UNCONFIRMED, flow.ask("d2", work, onFirst = { noted.add(it) }).next())
        settleAll(flow)
        assertFalse(flow.accept("d2"))
        assertFalse(flow.accept("d2"))
        assertEquals(listOf(CallerKeyJudge.Verdict.UNCONFIRMED, CallerKeyJudge.Verdict.DENY_MISMATCH), noted.toList())
        assertEquals(listOf("unconfirmed", "deny_mismatch"), seen.toList())
    }

    // ---- A2, A3 and r4 6: the accept ------------------------------------------------------------------------------------

    /** A first judgement that waits at [hold]; later rounds pass and record the budget they got. */
    private fun heldThenPass(reads: AtomicInteger, hold: CountDownLatch, budget: AtomicLong): JudgeWork = { b, _ ->
        if (reads.incrementAndGet() == 1) {
            hold.await(3, TimeUnit.SECONDS)
            CallerKeyJudge.Verdict.UNCONFIRMED
        } else {
            budget.set(b)
            CallerKeyJudge.Verdict.PASS_SAME
        }
    }

    @Test fun theAcceptWaitsForTheRunningRoundAndRechecksWithWhatIsLeft() {
        val time = AtomicLong(now)
        val flow = flow(time::get)
        val reads = AtomicInteger()
        val hold = CountDownLatch(1)
        val budget = AtomicLong(-1L)
        flow.ask("w1", heldThenPass(reads, hold, budget))
        val accepted = inThread { flow.accept("w1") }
        Thread.sleep(200)
        time.addAndGet(1_000L)
        hold.countDown()
        assertEquals(true, accepted.result())
        assertEquals(2, reads.get())
        assertEquals(CallKeyJudgeFlow.ACCEPT_RECHECK_MS - 1_000L, budget.get())
    }

    @Test fun withLessThanASecondLeftNothingIsRecheckedAndTheRecheckIsNotSpent() {
        val time = AtomicLong(now)
        val flow = flow(time::get)
        val reads = AtomicInteger()
        val hold = CountDownLatch(1)
        val budget = AtomicLong(-1L)
        flow.ask("w2", heldThenPass(reads, hold, budget))
        val accepted = inThread { flow.accept("w2") }
        Thread.sleep(200)
        time.addAndGet(3_500L)
        hold.countDown()
        assertEquals(false, accepted.result())
        assertEquals(1, reads.get())
        assertTrue(flow.accept("w2"))
        assertEquals(2, reads.get())
        assertEquals(CallKeyJudgeFlow.ACCEPT_RECHECK_MS, budget.get())
    }

    @Test fun theAcceptRecheckIsNeverReleasedOfflineEvenWhenAVerifiedColdPullJoinsIt() {
        val flow = flow()
        val reads = AtomicInteger()
        val hold = CountDownLatch(1)
        val work: JudgeWork = { _, gate ->
            if (reads.incrementAndGet() > 1) {
                hold.await(3, TimeUnit.SECONDS)
                gate.reportNodesDown()
            }
            CallerKeyJudge.Verdict.UNCONFIRMED
        }
        assertEquals(CallerKeyJudge.Verdict.UNCONFIRMED, flow.ask("w3", work, noPin).next())
        settleAll(flow)
        val accepted = inThread { flow.accept("w3") }
        Thread.sleep(200)
        val pulled = flow.ask("w3", work, goodPin, recheck = true)
        hold.countDown()
        assertEquals(false, accepted.result())
        assertEquals(CallerKeyJudge.Verdict.UNCONFIRMED, pulled.next())
        assertFalse(flow.passed(local, "w3", "s", now))
    }

    @Test fun theAcceptPassesARoundAVerifiedEntryReleased() {
        val flow = flow()
        val hold = CountDownLatch(1)
        flow.ask("w4", down(hold = hold), goodPin)
        val accepted = inThread { flow.accept("w4") }
        Thread.sleep(200)
        hold.countDown()
        assertEquals(true, accepted.result())
    }
}
