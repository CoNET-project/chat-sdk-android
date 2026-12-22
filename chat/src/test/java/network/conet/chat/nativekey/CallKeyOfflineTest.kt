package network.conet.chat.nativekey

import org.json.JSONArray
import org.junit.Assert.assertEquals
import org.junit.Test
import java.io.File
import java.net.UnknownHostException
import java.nio.file.Files

/**
 * PLAN-H46-r2 §4.1 and CONFIRM r5: the offline release. A pin of this caller decides when no endpoint answered at all and the offer identity was
 * verified; nothing is written. Every other case stays unconfirmed, and a valid on-chain mismatch is still a deny.
 */
class CallKeyOfflineTest {
    private val local = "0x" + "11".repeat(20)
    private val caller = "0x" + "ab".repeat(20)
    private val now = 1_700_000_000_000L
    private val goodFp = "openpgp:" + "cd".repeat(20)

    private fun dir(): File = Files.createTempDirectory(File("build").apply { mkdirs() }.toPath(), "h46-offline").toFile()

    private fun seed(d: File, fp: String, chainId: Long = AddressPgpChain.CONET_CHAIN_ID) {
        val store = CallKeyStore(d)
        val account = CallKeyStore.Account(local.lowercase())
        account.pin(caller, CallKeyStore.Pin(fp = fp, encFp = "ef".repeat(20), recordKeyId = "0123456789abcdef", chainId = chainId, pinnedAt = now, via = "first_contact", prev = null))
        check(store.writeIfCurrent(account, now, CallKeyStore.epochOf(local)))
    }

    private fun dead(): AddressPgpRead.Rpc = AddressPgpRead.Rpc { _, _ -> throw UnknownHostException("rpc1") }

    private fun judge(d: File, offline: Boolean = true, rpcFor: (RegistryEndpoint) -> AddressPgpRead.Rpc = { _ -> dead() }): CallerKeyJudge.Verdict =
        CallerKeyJudge.judge(
            caller, local, now, CallKeyStore(d), rpcFor = rpcFor, epoch = CallKeyStore.epochOf(local),
            clockMs = { now }, sleepMs = { }, offlineIdentityVerified = offline, parallel = false,
        )

    private fun snapshot(d: File): Map<String, String> =
        d.walkTopDown().filter { it.isFile }.associate { it.path to it.readText(Charsets.UTF_8) }

    /** Positive: both endpoints down, a usable pin, verified identity: pass_same, and the store is byte-identical afterwards. */
    @Test fun both_down_pin_hit_passes_no_write() {
        val d = dir()
        seed(d, goodFp)
        val before = snapshot(d)
        assertEquals(CallerKeyJudge.Verdict.PASS_SAME, judge(d))
        assertEquals(before, snapshot(d))
    }

    /** Negative: a missing, non-hex, unprefixed or other-chain pin is unconfirmed. */
    @Test fun both_down_pin_missing_or_broken_refused() {
        assertEquals(CallerKeyJudge.Verdict.UNCONFIRMED, judge(dir()))
        val nonHex = dir()
        seed(nonHex, "openpgp:zz")
        assertEquals(CallerKeyJudge.Verdict.UNCONFIRMED, judge(nonHex))
        val noPrefix = dir()
        seed(noPrefix, "cd".repeat(20))
        assertEquals(CallerKeyJudge.Verdict.UNCONFIRMED, judge(noPrefix))
        val wrongChain = dir()
        seed(wrongChain, goodFp, chainId = 1L)
        assertEquals(CallerKeyJudge.Verdict.UNCONFIRMED, judge(wrongChain))
    }

    /** Negative: any answer, a wrong chain, a bad shape, an internal error, or a record read keeps unconfirmed; a valid mismatch is a deny. */
    @Test fun no_offline_pass_after_record_read_or_bad_answer() {
        val wrongChainId = dir()
        seed(wrongChainId, goodFp)
        assertEquals(CallerKeyJudge.Verdict.UNCONFIRMED, judge(wrongChainId, rpcFor = { _ ->
            AddressPgpRead.Rpc { m, _ -> if (m == "eth_chainId") "0x1" else throw UnknownHostException("rpc1") }
        }))
        val blockFails = dir()
        seed(blockFails, goodFp)
        assertEquals(CallerKeyJudge.Verdict.UNCONFIRMED, judge(blockFails, rpcFor = { _ ->
            AddressPgpRead.Rpc { m, _ ->
                if (m == "eth_chainId") "0x" + AddressPgpChain.CONET_CHAIN_ID.toString(16) else throw UnknownHostException("rpc1")
            }
        }))
        val badShape = dir()
        seed(badShape, goodFp)
        assertEquals(CallerKeyJudge.Verdict.UNCONFIRMED, judge(badShape, rpcFor = { _ -> AddressPgpRead.Rpc { _, _ -> 7 } }))
        val internal = dir()
        seed(internal, goodFp)
        assertEquals(CallerKeyJudge.Verdict.UNCONFIRMED, judge(internal, rpcFor = { _ ->
            AddressPgpRead.Rpc { _, _ -> throw IllegalArgumentException("internal") }
        }))
        // A chain that answers and says the key is not there is a valid on-chain mismatch: deny, never the offline pass.
        val denied = dir()
        seed(denied, goodFp)
        val endpoint = ChainFixture.Endpoint(record = ChainFixture.recordHex(null), backup = ChainFixture.backupHex(""))
        assertEquals(CallerKeyJudge.Verdict.DENY_MISMATCH, judge(denied, rpcFor = { _ -> endpoint }))
    }

    /** Negative: without the shell's verified offer identity (signer, from and offer.to checked before the judgement), a pin alone never passes. */
    @Test fun no_offline_pass_when_the_offer_identity_is_not_verified() {
        val d = dir()
        seed(d, goodFp)
        assertEquals(CallerKeyJudge.Verdict.UNCONFIRMED, judge(d, offline = false))
    }
}
