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
 * The read policy of a caller-key judgement (CoNET RPC rules 1–4): the primary retried at 1.2 and 2.3 seconds, then the secondary with a backoff,
 * one budget, the chain id read once. The clock and the sleep are fake: a sleep only moves the clock, so nothing waits.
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

    private val primaryUrl = "https://rpc1.conet.network"
    private val secondaryUrl = "https://publicrpc.conet.network"

    private fun policy(primary: AddressPgpRead.Rpc, secondary: AddressPgpRead.Rpc?, c: Clock, budget: Long = ReadRetryPolicy.BUDGET_MS): AddressPgpRead.Rpc {
        val p = RegistryEndpoint(primaryUrl, 12_000)
        val s = RegistryEndpoint(secondaryUrl, 12_000)
        return ReadRetryPolicy(
            primary = p,
            secondary = if (secondary == null) null else s,
            rpcFor = { ep -> if (ep.url == primaryUrl) primary else secondary!! },
            budgetMs = budget,
            nowMs = c::now,
            sleepMs = c::sleep,
            jitterMs = { 0L },
        ).rpc()
    }

    @Test fun dnsFailureRecoversOnAPrimaryRetryWithoutTheSecondary() {
        val c = Clock()
        val primary = Scripted(listOf(UnknownHostException(), UnknownHostException(), "0x36ca6"))
        val secondary = Scripted(listOf("unused"))
        val got = policy(primary, secondary, c).call("eth_chainId", JSONArray())
        assertEquals("0x36ca6", got)
        assertEquals(3, primary.calls)
        assertEquals(0, secondary.calls)
        assertEquals(listOf(1_200L, 1_100L), c.sleeps)
    }

    @Test fun secondaryIsTriedAfterThePrimaryAndHonoursRetryAfter() {
        val c = Clock()
        val primary = Scripted(listOf(UnknownHostException()))
        val secondary = Scripted(listOf(HttpStatusException(429, 2_000L), "0x36ca6"))
        assertEquals("0x36ca6", policy(primary, secondary, c).call("eth_chainId", JSONArray()))
        assertEquals(3, primary.calls)
        assertEquals(2, secondary.calls)
        assertEquals(listOf(1_200L, 1_100L, 2_000L), c.sleeps)
    }

    @Test fun aJsonRpcErrorWithoutRetryAfterBacksOffOneThenTwoSeconds() {
        val c = Clock()
        val primary = Scripted(listOf(UnknownHostException()))
        val secondary = Scripted(listOf(IllegalStateException("json-rpc error"), IllegalStateException("json-rpc error"), "0x36ca6"))
        assertEquals("0x36ca6", policy(primary, secondary, c).call("eth_chainId", JSONArray()))
        assertEquals(3, secondary.calls)
        assertEquals(listOf(1_200L, 1_100L, 1_000L, 2_000L), c.sleeps)
    }

    @Test fun theBudgetStopsEveryAttempt() {
        val c = Clock()
        val primary = Scripted(listOf(UnknownHostException()))
        val secondary = Scripted(listOf(IllegalStateException("down")))
        try {
            policy(primary, secondary, c, budget = 2_500L).call("eth_chainId", JSONArray())
            fail("every attempt failed, so the call must throw")
        } catch (e: IllegalStateException) {
            assertTrue(c.t <= 2_500L)
        }
    }

    @Test fun theChainIdIsReadOnceAndReused() {
        val c = Clock()
        val primary = Scripted(listOf("0x36ca6"))
        val rpc = policy(primary, null, c)
        assertEquals("0x36ca6", rpc.call("eth_chainId", JSONArray()))
        assertEquals("0x36ca6", rpc.call("eth_chainId", JSONArray()))
        assertEquals(1, primary.calls)
    }

    @Test fun aResultIsNeverRetried() {
        val c = Clock()
        val primary = Scripted(listOf("0xabc"))
        assertEquals("0xabc", policy(primary, null, c).call("eth_call", JSONArray()))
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

    @Test fun aJudgementSurvivesAPrimaryDnsFailureAndDoesNotReturnUnconfirmed() {
        val c = Clock()
        val dir = Files.createTempDirectory(File("build").apply { mkdirs() }.toPath(), "h46-judge").toFile()
        try {
            val inner = ChainFixture.Endpoint(record = ChainFixture.recordHex(null), backup = ChainFixture.backupHex(""))
            val flaky = Flaky(failures = 2, inner = inner)
            val verdict = CallerKeyJudge.judge(
                "0x" + "ab12".repeat(10), "0x" + "11".repeat(20), c.now(), CallKeyStore(dir),
                rpcFor = { ep -> if (ep.url == primaryUrl) flaky else error("no secondary expected") },
                epoch = CallKeyStore.epochOf("0x" + "11".repeat(20)),
                clockMs = c::now, sleepMs = c::sleep,
            )
            assertEquals(CallerKeyJudge.Verdict.DENY_MISMATCH, verdict)
            assertEquals(listOf(1_200L, 1_100L), c.sleeps)
        } finally {
            dir.deleteRecursively()
        }
    }
}
