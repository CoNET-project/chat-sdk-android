package network.conet.chat.nativekey

import network.conet.chat.BeamioOwnRouteCheck
import network.conet.chat.VoiceV4PreconnectReject
import org.junit.After
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.io.File
import java.nio.file.Files
import java.util.concurrent.CountDownLatch
import java.util.concurrent.CyclicBarrier
import java.util.concurrent.TimeUnit

/**
 * The pre-connection reject judges its caller on [VoiceV4PreconnectReject.worker], which must be the call-key flow's single judging thread, so
 * the read-modify-write of one account's pins never runs in two threads at once.
 *
 * Two callers, one local account. Each route read waits at a barrier (up to 300 ms, then goes on), so both judgements reach the store read together.
 * Both pins must be kept. With a second thread (the old cached pool), both read the empty store before either writes, and the later write drops the
 * earlier pin. On the single thread the barrier times out and the judgements run one after the other: both pins are kept.
 */
class CallKeyJudgeSerialTest {
    private val day = 86_400_000L
    private val now = System.currentTimeMillis()
    private val local = "0x" + "11".repeat(20)
    private val callerX = "0x" + "a1".repeat(20)
    private val callerY = "0x" + "b2".repeat(20)
    private val solo = SubkeyFixture.build(listOf(SubSpec(1 * day)), now)
    private val route = ChainFixture.searchKeyHex("0A1F020087998A06", solo.armor)
    private lateinit var dir: File

    @Before fun setUp() {
        dir = Files.createTempDirectory("callkey-serial").toFile()
    }

    @After fun tearDown() {
        dir.deleteRecursively()
    }

    /** One chain answer for any caller: the record is the solo key, and the route read of [caller] waits at [meet] before it is answered. */
    private fun meetingRpc(caller: String, meet: CyclicBarrier): AddressPgpRead.Rpc {
        val inner = ChainFixture.Endpoint(
            chainId = "0x36ca6",
            record = ChainFixture.recordHex(ChainFixture.base64Of(solo.armor), solo.subKeyIds[0]),
            backup = ChainFixture.backupHex(""),
            callFails = false,
            searchKey = route,
        )
        val routeData = BeamioOwnRouteCheck.searchKeyCallData(caller)
        return AddressPgpRead.Rpc { method, params ->
            if (params.toString().contains(routeData)) {
                try {
                    meet.await(300, TimeUnit.MILLISECONDS)
                } catch (_: Exception) {
                    // Timed out or broken: the judgement goes on, so a single thread still finishes.
                }
            }
            inner.call(method, params)
        }
    }

    private fun assertPinKept(store: CallKeyStore, caller: String, round: Int) {
        val pin = (store.read(local) as? CallKeyStore.Read.Ok)?.account?.contacts?.get(caller.lowercase())
        assertNotNull("the pin of $caller is kept in round $round", pin)
    }

    @Test fun twoCallersJudgedAtOnceKeepBothPins() {
        val epoch = CallKeyStore.epochOf(local)
        val expiresAt = now + 60_000L
        for (round in 0 until ROUNDS) {
            val roundDir = File(dir, "round$round").apply { mkdirs() }
            val meet = CyclicBarrier(2)
            // X: the incoming judgement, run on the call-key flow's judging thread as CallKeyJudgeFlow.request runs it.
            val xDone = CountDownLatch(1)
            CallKeyJudgeFlow.shared.request(
                local, "cx$round", "sx$round", callerX, expiresAt, now,
                { budget, commit -> CallerKeyJudge.judge(callerX, local, now, CallKeyStore(roundDir), rpcFor = { meetingRpc(callerX, meet) }, epoch = epoch, budgetMs = budget, commit = commit) },
            ) { xDone.countDown() }
            // Y: the pre-connection reject judges its caller on the reject's worker.
            val yDone = CountDownLatch(1)
            VoiceV4PreconnectReject.worker.execute {
                CallerKeyJudge.judge(callerY, local, now, CallKeyStore(roundDir), rpcFor = { meetingRpc(callerY, meet) }, epoch = epoch)
                yDone.countDown()
            }
            assertTrue("X is judged in round $round", xDone.await(20, TimeUnit.SECONDS))
            assertTrue("Y is judged in round $round", yDone.await(20, TimeUnit.SECONDS))
            assertPinKept(CallKeyStore(roundDir), callerX, round)
            assertPinKept(CallKeyStore(roundDir), callerY, round)
        }
    }

    private companion object {
        const val ROUNDS = 5
    }
}
