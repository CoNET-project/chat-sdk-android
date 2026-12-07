package network.conet.chat.nativekey

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.io.File
import java.nio.file.Files

/**
 * A clear of an account and a write of that account do not interleave. A write that started before the clear does not recreate the file: the
 * write checks, inside the store lock, that the account was not cleared since the write started.
 *
 * The fixture keys here are temporary (synthetic keys); they are replaced when the shared cross-platform vectors v3 land.
 */
class CallKeyClearRaceTest {
    private val day = 86_400_000L
    private val now = System.currentTimeMillis()
    private val local = "0x" + "11".repeat(20)
    private val caller = "0x" + "ab12".repeat(10)
    private lateinit var dir: File

    @Before fun setUp() {
        dir = Files.createTempDirectory("callkeys-clear").toFile()
    }

    private fun store() = CallKeyStore(dir)

    private fun accountWithPin(): CallKeyStore.Account {
        val acc = CallKeyStore.Account(local.lowercase())
        acc.pin(
            caller.lowercase(),
            CallKeyStore.Pin("openpgp:" + "ab".repeat(20), "", "", AddressPgpChain.CONET_CHAIN_ID, now, "first_contact", null),
        )
        return acc
    }

    @Test fun aWriteFromBeforeAClearDoesNotRecreateTheFile() {
        val epoch = CallKeyStore.epochOf(local)
        store().clear(local)
        assertFalse(store().writeIfCurrent(accountWithPin(), now, epoch))
        assertTrue(store().read(local) is CallKeyStore.Read.Missing)
    }

    @Test fun aWriteWithTheCurrentEpochGoesThrough() {
        store().clear(local)
        assertTrue(store().writeIfCurrent(accountWithPin(), now, CallKeyStore.epochOf(local)))
        assertTrue(store().read(local) is CallKeyStore.Read.Ok)
    }

    @Test fun aJudgementThatRunsAcrossAClearWritesNothing() {
        val fixture = SubkeyFixture.build(listOf(SubSpec(1 * day)), now)
        val endpoint = ChainFixture.Endpoint(
            chainId = "0x36ca6",
            record = ChainFixture.recordHex(ChainFixture.base64Of(fixture.armor), fixture.subKeyIds[0]),
            backup = ChainFixture.backupHex(""),
            callFails = false,
            searchKey = ChainFixture.searchKeyHex("0A1F020087998A06", fixture.armor),
        )
        val epoch = CallKeyStore.epochOf(local)
        // The clear happens while the judgement reads the chain, i.e. after the judgement started and before its pin is written.
        val verdict = CallerKeyJudge.judge(caller, local, now, store(), rpcFor = { _ -> store().clear(local); endpoint }, epoch = epoch)
        assertEquals(CallerKeyJudge.Verdict.PASS_FIRST_CONTACT, verdict)
        assertTrue(store().read(local) is CallKeyStore.Read.Missing)
    }
}
