package network.conet.chat.nativekey

import network.conet.chat.VoiceV4CallStage
import org.junit.Assert.assertEquals
import org.junit.Before
import org.junit.Test
import java.util.concurrent.CopyOnWriteArrayList

/** Verdicts that come before the shell registers its observer are held (once per call id, at most 50) and given to it in order at registration. */
class CallKeyVerdictQueueTest {
    private val local = "0x" + "11".repeat(20)
    private val from = "0x" + "ab".repeat(20)
    private val later = 1_000_000_000_000L
    private val seen = CopyOnWriteArrayList<String>()
    private var nowMs = 1_000_000L
    private lateinit var flow: CallKeyJudgeFlow

    @Before fun setUp() {
        VoiceV4CallStage.clear()
        nowMs = 1_000_000L
        flow = CallKeyJudgeFlow(boundMs = 200L, clock = { nowMs })
    }

    private fun id(n: Int): String = "%032x".format(n)

    private fun settle(callId: String, sessionId: String, verdict: CallerKeyJudge.Verdict) {
        flow.settleNow(local, callId, sessionId, from, later, verdict)
    }

    private fun register() {
        flow.observer = { c, s, f, v -> seen.add("$c|$s|$f|$v") }
    }

    @Test fun verdictsWithoutAnObserverAreHeldAndGivenOnceInOrderAtRegistration() {
        settle(id(1), id(101), CallerKeyJudge.Verdict.PASS_SAME)
        settle(id(2), id(102), CallerKeyJudge.Verdict.DENY_MISMATCH)
        assertEquals(0, seen.size)
        assertEquals(2, flow.undeliveredCount)
        register()
        assertEquals(listOf("${id(1)}|${id(101)}|$from|pass_same", "${id(2)}|${id(102)}|$from|deny_mismatch"), seen.toList())
        assertEquals(0, flow.undeliveredCount)
        register()
        assertEquals(2, seen.size)
    }

    @Test fun aRegisteredObserverGetsTheVerdictDirectlyAndNothingIsHeld() {
        register()
        settle(id(3), id(103), CallerKeyJudge.Verdict.UNCONFIRMED)
        assertEquals(1, seen.size)
        assertEquals(0, flow.undeliveredCount)
    }

    @Test fun onlyTheNewestVerdictPerCallIdIsDelivered() {
        settle(id(4), id(104), CallerKeyJudge.Verdict.PASS_FIRST_CONTACT)
        settle(id(4), id(204), CallerKeyJudge.Verdict.DENY_MISMATCH)
        assertEquals(1, flow.undeliveredCount)
        register()
        assertEquals(listOf("${id(4)}|${id(204)}|$from|deny_mismatch"), seen.toList())
    }

    @Test fun aSecondRegistrationDoesNotRedeliver() {
        settle(id(10), id(110), CallerKeyJudge.Verdict.DENY_MISMATCH)
        register()
        assertEquals(1, seen.size)
        register()
        assertEquals(1, seen.size)
        assertEquals(0, flow.undeliveredCount)
    }

    @Test fun aVerdictPastTheRingWindowIsNotDelivered() {
        settle(id(8), id(108), CallerKeyJudge.Verdict.DENY_MISMATCH)
        nowMs += CallKeyJudgeFlow.RING_WINDOW_MS
        settle(id(9), id(109), CallerKeyJudge.Verdict.PASS_SAME)
        nowMs += 1
        register()
        assertEquals(listOf("${id(9)}|${id(109)}|$from|pass_same"), seen.toList())
        assertEquals(0, flow.undeliveredCount)
    }

    @Test fun aClearedAccountsHeldVerdictsAreNotDelivered() {
        val other = "0x" + "22".repeat(20)
        settle(id(6), id(106), CallerKeyJudge.Verdict.DENY_MISMATCH)
        flow.settleNow(other, id(7), id(107), from, later, CallerKeyJudge.Verdict.PASS_SAME)
        flow.forget(local)
        assertEquals(1, flow.undeliveredCount)
        register()
        assertEquals(listOf("${id(7)}|${id(107)}|$from|pass_same"), seen.toList())
    }

    @Test fun theQueueKeepsTheNewestFiftyAndCountsTheDropped() {
        for (i in 1..51) settle(id(i), id(i + 1000), CallerKeyJudge.Verdict.DENY_MISMATCH)
        assertEquals(50, flow.undeliveredCount)
        assertEquals(1, flow.droppedUndelivered)
        register()
        assertEquals(50, seen.size)
        assertEquals("${id(2)}|${id(1002)}|$from|deny_mismatch", seen[0])
    }
}
