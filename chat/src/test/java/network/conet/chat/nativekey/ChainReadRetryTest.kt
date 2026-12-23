package network.conet.chat.nativekey

import org.json.JSONArray
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.io.File
import java.net.UnknownHostException
import java.nio.file.Files

/**
 * The read policy of a caller-key judgement (CoNET RPC rules 1–4; plan 2.1 with the r1 confirmation). The clock is fake and a sleep only moves it,
 * and a request's wall-clock cap is checked against the fake clock, so nothing waits.
 */
class ChainReadRetryTest {
    private class Clock {
        var t = 0L
        val sleeps = mutableListOf<Long>()
        fun now(): Long = t
        fun sleep(ms: Long) {
            sleeps += ms
            t += ms
        }

        /** Moves the clock without recording a sleep: the time a fake request takes. */
        fun advance(ms: Long) {
            t += ms
        }

        /**
         * The request runner of the tests: a request longer than its cap is given up at the cap, the way the real runner stops waiting: the clock
         * stops at t0 + cap, and the request is a timeout.
         */
        fun bounded(capMs: Long, body: () -> Any?): Any? {
            val t0 = t
            val v = body()
            if (t - t0 > capMs) {
                t = t0 + capMs
                throw AttemptTimeout()
            }
            return v
        }
    }

    /** Each call takes the next entry: a Throwable is thrown, anything else returned; the last entry repeats. */
    private class Scripted(private val script: List<Any>) : AddressPgpRead.Rpc {
        var calls = 0
        override fun call(method: String, params: JSONArray): Any? {
            val e = script[minOf(calls, script.size - 1)]
            calls++
            if (e is Throwable) throw e
            return e
        }
    }

    /** Fails its first [failures] calls with a DNS error, then answers as [inner]. */
    private class Flaky(private val failures: Int, private val inner: AddressPgpRead.Rpc) : AddressPgpRead.Rpc {
        private var calls = 0
        override fun call(method: String, params: JSONArray): Any? {
            calls++
            if (calls <= failures) throw UnknownHostException("rpc1")
            return inner.call(method, params)
        }
    }

    /** Answers [answer] after [delayMs] on the fake clock. */
    private class Slow(private val c: Clock, private val delayMs: Long, private val answer: Any) : AddressPgpRead.Rpc {
        var calls = 0
        override fun call(method: String, params: JSONArray): Any? {
            calls++
            c.advance(delayMs)
            return answer
        }
    }

    private val primaryUrl = "https://rpc1.conet.network"
    private val secondaryUrl = "https://publicrpc.conet.network"

    private fun policy(primary: AddressPgpRead.Rpc, secondary: AddressPgpRead.Rpc?, c: Clock, schedule: ReadSchedule = ReadSchedule.JUDGEMENT): ReadRetryPolicy =
        ReadRetryPolicy(
            primary = RegistryEndpoint(primaryUrl, 12_000),
            secondary = if (secondary == null) null else RegistryEndpoint(secondaryUrl, 12_000),
            rpcFor = { ep -> if (ep.url == primaryUrl) primary else secondary!! },
            schedule = schedule,
            nowMs = c::now,
            sleepMs = c::sleep,
            jitterMs = { 0L },
            runBounded = c::bounded,
        )

    @Test fun dnsFailureRecoversOnAPrimaryRetryWithoutTheSecondary() {
        val c = Clock()
        val primary = Scripted(listOf(UnknownHostException(), UnknownHostException(), "0x36ca6"))
        val secondary = Scripted(listOf("unused"))
        assertEquals("0x36ca6", policy(primary, secondary, c).rpc().call("eth_chainId", JSONArray()))
        assertEquals(3, primary.calls)
        assertEquals(0, secondary.calls)
        assertEquals(listOf(1_200L, 1_100L), c.sleeps)
    }

    @Test fun secondaryIsTriedAfterThePrimaryAndHonoursRetryAfter() {
        val c = Clock()
        val primary = Scripted(listOf(UnknownHostException()))
        val secondary = Scripted(listOf(HttpStatusException(429, 2_000L), "0x36ca6"))
        assertEquals("0x36ca6", policy(primary, secondary, c).rpc().call("eth_chainId", JSONArray()))
        assertEquals(3, primary.calls)
        assertEquals(2, secondary.calls)
        assertEquals(listOf(1_200L, 1_100L, 2_000L), c.sleeps)
    }

    @Test fun aJsonRpcErrorWithoutRetryAfterBacksOffOneThenTwoSeconds() {
        val c = Clock()
        val primary = Scripted(listOf(UnknownHostException()))
        val secondary = Scripted(listOf(IllegalStateException("json-rpc error"), IllegalStateException("json-rpc error"), "0x36ca6"))
        assertEquals("0x36ca6", policy(primary, secondary, c).rpc().call("eth_chainId", JSONArray()))
        assertEquals(3, secondary.calls)
        assertEquals(listOf(1_200L, 1_100L, 1_000L, 2_000L), c.sleeps)
    }

    @Test fun theBudgetOfElevenSecondsStopsEveryAttempt() {
        val c = Clock()
        val primary = Scripted(listOf(UnknownHostException()))
        val secondary = Scripted(listOf(IllegalStateException("down")))
        try {
            policy(primary, secondary, c).rpc().call("eth_chainId", JSONArray())
            fail("every attempt failed, so the call must throw")
        } catch (e: IllegalStateException) {
            assertTrue(c.t <= ReadSchedule.JUDGEMENT.budgetMs)
            assertEquals(3, primary.calls)
            assertEquals(3, secondary.calls)
        }
    }

    @Test fun theChainIdIsReadOnceAndReused() {
        val c = Clock()
        val primary = Scripted(listOf("0x36ca6"))
        val rpc = policy(primary, null, c).rpc()
        assertEquals("0x36ca6", rpc.call("eth_chainId", JSONArray()))
        assertEquals("0x36ca6", rpc.call("eth_chainId", JSONArray()))
        assertEquals(1, primary.calls)
    }

    @Test fun aResultIsNeverRetried() {
        val c = Clock()
        val primary = Scripted(listOf("0xabc"))
        assertEquals("0xabc", policy(primary, null, c).rpc().call("eth_call", JSONArray()))
        assertEquals(1, primary.calls)
        assertTrue(c.sleeps.isEmpty())
    }

    @Test fun theRecordOnlyReadNeverCallsTheBackup() {
        val inner = ChainFixture.Endpoint(record = ChainFixture.recordHex(null), backup = ChainFixture.backupHex(""))
        val seen = mutableListOf<String>()
        val rpc = AddressPgpRead.Rpc { method, params ->
            if (method == "eth_call") seen += params.getJSONObject(0).getString("data")
            inner.call(method, params)
        }
        val chain = AddressPgpChain.readSingleRecordOnly("0x" + "ab".repeat(20), AddressPgpConfig.default) { rpc }
        assertTrue(chain.answeredRecord())
        assertTrue(seen.any { it.startsWith(AddressPgpRead.selector(AddressPgpRead.SIG_PGP_KEYS)) })
        assertTrue(seen.none { it.startsWith(AddressPgpRead.selector(AddressPgpRead.SIG_ENCRYPTED_BACKUP)) })
    }

    /** Plan 2.1: a DNS failure that recovers on the second primary try is a result, not an unconfirmed chain. */
    @Test fun aJudgementSurvivesAPrimaryDnsFailureAndDoesNotReturnUnconfirmed() {
        val c = Clock()
        val dir = Files.createTempDirectory(File("build").apply { mkdirs() }.toPath(), "h46-judge").toFile()
        try {
            val inner = ChainFixture.Endpoint(record = ChainFixture.recordHex(null), backup = ChainFixture.backupHex(""))
            // One instance for the whole judgement: its first two calls fail, the rest answer.
            val flaky = Flaky(failures = 2, inner = inner)
            val verdict = CallerKeyJudge.judge(
                "0x" + "ab12".repeat(10), "0x" + "11".repeat(20), c.now(), CallKeyStore(dir),
                rpcFor = { ep -> if (ep.url == primaryUrl) flaky else error("no secondary expected") },
                epoch = CallKeyStore.epochOf("0x" + "11".repeat(20)),
                clockMs = c::now, sleepMs = c::sleep, parallel = false,
            )
            assertEquals(CallerKeyJudge.Verdict.DENY_MISMATCH, verdict)
            assertEquals(listOf(1_200L, 1_100L), c.sleeps)
        } finally {
            dir.deleteRecursively()
        }
    }

    /** Plan 2.1 (r1 item 2): a 3-second answer on a slow network still succeeds on the first attempt; the cap is 3.5 s. */
    @Test fun aSlowAnswerOfAboutThreeSecondsStillSucceeds() {
        val c = Clock()
        val primary = Slow(c, 3_000L, "0x36ca6")
        assertEquals("0x36ca6", policy(primary, null, c).rpc().call("eth_chainId", JSONArray()))
        assertEquals(1, primary.calls)
        assertTrue(c.sleeps.isEmpty())
        assertEquals(3_000L, c.t)
    }

    /** Two primary timeouts (cap 4.0 s, then 3.0 s) end the primary; a timeout is retried at once, with no wait. The secondary gets what is left. */
    @Test fun twoPrimaryTimeoutsFallBackToTheSecondaryInsideTheBudget() {
        val c = Clock()
        val primary = Slow(c, 4_500L, "0x36ca6")
        val secondary = Scripted(listOf("0x1"))
        assertEquals("0x1", policy(primary, secondary, c).rpc().call("eth_chainId", JSONArray()))
        assertEquals(2, primary.calls)
        assertEquals(1, secondary.calls)
        assertTrue(c.sleeps.isEmpty())
        assertTrue(c.t <= ReadSchedule.JUDGEMENT.budgetMs)
    }

    /** Plan 2.1: an answer that is not a 0x string is retried, and the judgement records that it saw one. */
    @Test fun anAnswerOfAnUnusableShapeIsRetriedAndRecorded() {
        val c = Clock()
        val primary = Scripted(listOf(7, "0x36ca6"))
        val p = policy(primary, null, c)
        assertEquals("0x36ca6", p.rpc().call("eth_chainId", JSONArray()))
        assertTrue(p.sawBadShape)
        assertEquals(listOf(1_200L), c.sleeps)
    }

    /** CONFIRM r3 item 6: a reject preparation whose every attempt times out stays within 8 seconds on the fake clock, and never runs past it. */
    @Test fun aRejectPreparationWithEveryAttemptTimingOutEndsWithinEightSeconds() {
        val c = Clock()
        val primary = Slow(c, 9_000L, "0x36ca6")
        val secondary = Slow(c, 9_000L, "0x36ca6")
        try {
            policy(primary, secondary, c, ReadSchedule.REJECT).rpc().call("eth_chainId", JSONArray())
            fail("every attempt times out, so the reject read must throw")
        } catch (_: IllegalStateException) {
            assertEquals(2, primary.calls)
            assertEquals(1, secondary.calls)
            assertTrue("clock ${c.t}", c.t <= 8_000L)
        }
    }

    /** Plan r2 §2.2 and CONFIRM r2 item 1: the reject path uses the 8-second table: its primary retries, then one secondary try, within 8 seconds. */
    @Test fun theRejectScheduleStaysWithinEightSeconds() {
        val c = Clock()
        val primary = Scripted(listOf(UnknownHostException()))
        val secondary = Scripted(listOf(IllegalStateException("down")))
        try {
            policy(primary, secondary, c, ReadSchedule.REJECT).rpc().call("eth_chainId", JSONArray())
            fail("both endpoints fail, so the reject read must throw")
        } catch (_: IllegalStateException) {
            assertEquals(3, primary.calls)
            assertEquals(1, secondary.calls)
            assertEquals(listOf(1_200L, 1_100L), c.sleeps)
            assertTrue(c.t <= ReadSchedule.REJECT.budgetMs)
        }
    }

    // ---- one round of the parallel phases counts one primary timeout at most (ruling r2 (d)) --------------------------------

    @Test fun twoRequestsOfARoundThatBothTimeOutCountOnce() {
        val c = Clock()
        val primary = Scripted(listOf(AttemptTimeout(), "0x36ca6", AttemptTimeout(), "0x2a"))
        val secondary = Scripted(listOf("unused"))
        val p = policy(primary, secondary, c)
        assertEquals("0x36ca6", p.rpc().call("eth_chainId", JSONArray()))
        assertEquals("0x2a", p.rpc().call("eth_blockNumber", JSONArray()))
        assertEquals(4, primary.calls)
        assertEquals(0, secondary.calls)
        assertTrue(!p.onSecondary)
    }

    @Test fun aTimeoutBesideASuccessCountsOnceAndTheSuccessIsKept() {
        val c = Clock()
        val primary = Scripted(listOf("0x2a", AttemptTimeout(), "0x36ca6"))
        val secondary = Scripted(listOf("unused"))
        val p = policy(primary, secondary, c)
        assertEquals("0x2a", p.rpc().call("eth_blockNumber", JSONArray()))
        assertEquals("0x36ca6", p.rpc().call("eth_chainId", JSONArray()))
        assertEquals("0x2a", p.rpc().call("eth_blockNumber", JSONArray()))
        assertEquals(3, primary.calls)
        assertEquals(0, secondary.calls)
        assertTrue(!p.onSecondary)
    }

    // ---- the accept re-check's table (CONFIRM r4 item 2) --------------------------------------------------------------------

    @Test fun theAcceptBudgetPicksTheAcceptTableAndALargerOneTheJudgementTable() {
        assertEquals(ReadSchedule.ACCEPT, ReadSchedule.forBudget(4_000L))
        assertEquals(0L, ReadSchedule.forBudget(1_500L).reserveMs)
        assertEquals(1_500L, ReadSchedule.forBudget(1_500L).budgetMs)
        assertEquals(ReadSchedule.JUDGEMENT, ReadSchedule.forBudget(ReadSchedule.JUDGEMENT.budgetMs))
    }

    @Test fun aHangingPrimaryIsTriedOnceByTheAcceptAndItEndsWithinFourSeconds() {
        val c = Clock()
        val primary = Slow(c, 9_000L, "0x36ca6")
        val secondary = Scripted(listOf("0x36ca6"))
        try {
            policy(primary, secondary, c, ReadSchedule.forBudget(4_000L)).rpc().call("eth_chainId", JSONArray())
            fail("the primary takes the whole budget")
        } catch (_: IllegalStateException) {
            assertEquals(1, primary.calls)
            assertEquals(0, secondary.calls)
            assertEquals(4_000L, c.t)
        }
    }

    /** A budget below the old 3-second reserve plus 1 second must still try the primary first. */
    @Test fun theAcceptNeverSkipsThePrimary() {
        val c = Clock()
        val primary = Scripted(listOf("0x36ca6"))
        val secondary = Scripted(listOf("0x1"))
        assertEquals("0x36ca6", policy(primary, secondary, c, ReadSchedule.forBudget(3_999L)).rpc().call("eth_chainId", JSONArray()))
        assertEquals(1, primary.calls)
        assertEquals(0, secondary.calls)
    }

    @Test fun fastFailuresOnTheAcceptFollowTheOffsetsThenTryTheSecondaryOnceWithinFourSeconds() {
        val c = Clock()
        val primary = Scripted(listOf(UnknownHostException()))
        val secondary = Scripted(listOf(HttpStatusException(429, 1_000L), "0x36ca6"))
        try {
            policy(primary, secondary, c, ReadSchedule.forBudget(4_000L)).rpc().call("eth_chainId", JSONArray())
            fail("a second secondary attempt does not fit")
        } catch (_: IllegalStateException) {
            assertEquals(3, primary.calls)
            assertEquals(1, secondary.calls)
            assertEquals(listOf(1_200L, 1_100L), c.sleeps)
            assertTrue(c.t <= 4_000L)
        }
    }

    @Test fun theAcceptDoesNotTryTheSecondaryWithLessThanOneSecondLeft() {
        val c = Clock()
        val primary = AddressPgpRead.Rpc { _, _ ->
            c.advance(3_200L)
            throw UnknownHostException("rpc1")
        }
        val secondary = Scripted(listOf("0x36ca6"))
        try {
            policy(primary, secondary, c, ReadSchedule.forBudget(4_000L)).rpc().call("eth_chainId", JSONArray())
            fail("800 ms are left")
        } catch (_: java.io.IOException) {
            assertEquals(0, secondary.calls)
        }
    }

    // ---- a switch to the secondary reads again from the first phase (ruling r4 item 8) ------------------------------------

    private fun judgeAcrossEndpoints(secondaryChainId: String, asked: MutableList<String>): CallerKeyJudge.Verdict {
        val c = Clock()
        val dir = Files.createTempDirectory(File("build").apply { mkdirs() }.toPath(), "h46-switch").toFile()
        try {
            val primary = ChainFixture.Endpoint(record = ChainFixture.recordHex(null), backup = ChainFixture.backupHex(""))
            val second = ChainFixture.Endpoint(chainId = secondaryChainId, record = ChainFixture.recordHex(null), backup = ChainFixture.backupHex(""))
            return CallerKeyJudge.judge(
                "0x" + "ab12".repeat(10), "0x" + "11".repeat(20), c.now(), CallKeyStore(dir),
                rpcFor = { ep ->
                    if (ep.url == primaryUrl) AddressPgpRead.Rpc { m, p -> if (m == "eth_call") throw UnknownHostException("rpc1") else primary.call(m, p) }
                    else AddressPgpRead.Rpc { m, p -> asked += m; second.call(m, p) }
                },
                epoch = CallKeyStore.epochOf("0x" + "11".repeat(20)),
                clockMs = c::now, sleepMs = c::sleep, parallel = false,
            )
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test fun aSwitchInTheSecondPhaseChecksTheChainIdOnTheSecondaryAgain() {
        val asked = mutableListOf<String>()
        assertEquals(CallerKeyJudge.Verdict.DENY_MISMATCH, judgeAcrossEndpoints("0x36ca6", asked))
        assertEquals(1, asked.count { it == "eth_chainId" })
        assertEquals(1, asked.count { it == "eth_blockNumber" })
        assertEquals(2, asked.count { it == "eth_call" })
    }

    @Test fun aSecondaryOnAnotherChainIsUnconfirmedAfterTheSwitch() {
        val asked = mutableListOf<String>()
        assertEquals(CallerKeyJudge.Verdict.UNCONFIRMED, judgeAcrossEndpoints("0x1", asked))
    }

    /** Plan 2.1 (r1 item 10, locked): the default config and every single read keep the primary endpoint only; the judgement has both. */
    @Test fun theDefaultConfigAndTheSingleReadsUseOnlyThePrimary() {
        assertEquals(1, AddressPgpConfig.default.endpoints.size)
        assertEquals(2, AddressPgpConfig.judgement.endpoints.size)
        assertEquals(secondaryUrl, AddressPgpConfig.judgement.endpoints[1].url)
        val inner = ChainFixture.Endpoint(record = ChainFixture.recordHex(null), backup = ChainFixture.backupHex(""))
        val chain = AddressPgpChain.readSingleRecordOnly("0x" + "ab".repeat(20), AddressPgpConfig.default) { ep ->
            if (ep.url != primaryUrl) error("the single read must not use ${ep.url}")
            inner
        }
        assertTrue(chain.answeredRecord())
    }
}
