package network.conet.chat.nativekey

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.assertNull
import org.junit.Assert.assertNotNull
import org.junit.Before
import org.junit.Test
import java.io.File
import java.nio.file.Files

/**
 * The caller judgement: each case is one fixed chain answer and one local pin state. The chain is a fake RPC
 * (ChainFixture) on the production read path; nothing else is injected.
 */
class CallerKeyJudgeTest {
    private val day = 86_400_000L
    private val now = System.currentTimeMillis()
    private val local = "0x" + "11".repeat(20)
    private val caller = "0x" + "ab12".repeat(10)
    private val fixture = SubkeyFixture.build(
        listOf(
            SubSpec(20 * day), // A: first, valid, old (not the encryption key)
            SubSpec(1 * day), // B: the newest valid encryption subkey: the one that encrypts
            SubSpec(2 * day, expireSec = 86_400), // C: expired
            SubSpec(12 * 3_600_000L, expireSec = 3_600), // D: newest created, expired
        ),
        now,
    )
    private val primaryFp = fixture.primaryFingerprint
    private val primaryId = primaryFp.takeLast(16).uppercase()
    private val firstSubId = fixture.subKeyIds[0]
    private val encSubId = fixture.subKeyIds[1]
    private val expiredSubId = fixture.subKeyIds[2]
    private lateinit var dir: File

    @Before fun setUp() {
        dir = Files.createTempDirectory("callkeys-judge").toFile()
    }

    private fun store() = CallKeyStore(dir)

    private fun rpc(recordKeyId: String, armor: String? = fixture.armor, chainId: String? = "0x36ca6", callFails: Boolean = false): AddressPgpRead.Rpc =
        ChainFixture.Endpoint(
            chainId = chainId,
            record = ChainFixture.recordHex(armor?.let { ChainFixture.base64Of(it) }, recordKeyId),
            backup = ChainFixture.backupHex(""),
            callFails = callFails,
        )

    private fun judge(rpc: AddressPgpRead.Rpc): CallerKeyJudge.Verdict =
        CallerKeyJudge.judge(caller, local, now, store(), rpcFor = { rpc }, epoch = CallKeyStore.epochOf(local))

    private fun pinOf(): CallKeyStore.Pin? =
        (store().read(local) as? CallKeyStore.Read.Ok)?.account?.contacts?.get(caller.lowercase())

    private fun seedPin(fp: String) {
        val acc = CallKeyStore.Account(local.lowercase())
        acc.pin(caller.lowercase(), CallKeyStore.Pin(fp, "", "", AddressPgpChain.CONET_CHAIN_ID, now - 1000, "first_contact", null))
        assertTrue(store().write(acc, now))
    }

    @Test fun absentRecordIsDeniedAndWritesNothing() {
        assertEquals(CallerKeyJudge.Verdict.DENY_MISMATCH, judge(rpc("", armor = null)))
        assertTrue(store().read(local) is CallKeyStore.Read.Missing)
    }

    @Test fun encryptionSubkeyIdPassesFirstContactAndPinsThePrimary() {
        assertEquals(CallerKeyJudge.Verdict.PASS_FIRST_CONTACT, judge(rpc(encSubId)))
        val pin = pinOf()
        assertNotNull(pin)
        assertEquals("openpgp:$primaryFp", pin!!.fp)
        assertEquals(fixture.subFingerprints[1], pin.encFp)
        assertEquals("first_contact", pin.via)
        assertNull(pin.prev)
    }

    @Test fun primaryKeyIdIsDenied() {
        assertEquals(CallerKeyJudge.Verdict.DENY_MISMATCH, judge(rpc(primaryId)))
        assertTrue(store().read(local) is CallKeyStore.Read.Missing)
    }

    @Test fun olderValidSubkeyIdIsDenied() {
        assertEquals(CallerKeyJudge.Verdict.DENY_MISMATCH, judge(rpc(firstSubId)))
    }

    @Test fun expiredSubkeyIdIsDenied() {
        assertEquals(CallerKeyJudge.Verdict.DENY_MISMATCH, judge(rpc(expiredSubId)))
    }

    @Test fun samePinPassesWithoutTheChainConditions() {
        seedPin("openpgp:$primaryFp")
        assertEquals(CallerKeyJudge.Verdict.PASS_SAME, judge(rpc(primaryId)))
    }

    @Test fun differentPinPassesWhenTheConditionsHoldAndRecordsThePrevious() {
        val old = "openpgp:" + "00".repeat(20)
        seedPin(old)
        assertEquals(CallerKeyJudge.Verdict.PASS_CHANGED, judge(rpc(encSubId)))
        val pin = pinOf()
        assertNotNull(pin)
        assertEquals("openpgp:$primaryFp", pin!!.fp)
        assertEquals(old, pin.prev)
        assertEquals("changed", pin.via)
    }

    @Test fun differentPinWithFailingConditionsIsDeniedAndKeepsThePin() {
        val old = "openpgp:" + "00".repeat(20)
        seedPin(old)
        assertEquals(CallerKeyJudge.Verdict.DENY_MISMATCH, judge(rpc(firstSubId)))
        assertEquals(old, pinOf()!!.fp)
    }

    @Test fun unreadableChainIsUnconfirmedAndWritesNothing() {
        assertEquals(CallerKeyJudge.Verdict.UNCONFIRMED, judge(rpc(encSubId, callFails = true)))
        assertTrue(store().read(local) is CallKeyStore.Read.Missing)
    }

    @Test fun wrongChainIdIsUnconfirmed() {
        assertEquals(CallerKeyJudge.Verdict.UNCONFIRMED, judge(rpc(encSubId, chainId = "0x1")))
    }

    @Test fun corruptStoreReadsAsNoRecordAndIsKeptAsBad() {
        val garbage = "{ not json"
        File(dir, local.lowercase() + ".json").writeText(garbage, Charsets.UTF_8)
        assertEquals(CallerKeyJudge.Verdict.PASS_FIRST_CONTACT, judge(rpc(encSubId)))
        val bad = File(dir, local.lowercase() + ".json.bad")
        assertTrue(bad.exists())
        assertEquals(garbage, bad.readText(Charsets.UTF_8))
        assertNotNull(pinOf())
    }

    @Test fun unknownVersionStoreReadsAsNoRecordAndIsKeptAsBad() {
        val future = """{"v":2,"eoa":"${local.lowercase()}","contacts":{}}"""
        File(dir, local.lowercase() + ".json").writeText(future, Charsets.UTF_8)
        assertEquals(CallerKeyJudge.Verdict.PASS_FIRST_CONTACT, judge(rpc(encSubId)))
        assertTrue(File(dir, local.lowercase() + ".json.bad").exists())
    }

    @Test fun unparseableRegisteredArmorIsUnconfirmedAsAnUnreadableChain() {
        // The chain reader makes a record that does not parse unreadable (never absent), so no verdict is taken on the key.
        assertEquals(CallerKeyJudge.Verdict.UNCONFIRMED, judge(rpc(encSubId, armor = "not a public key")))
        assertTrue(store().read(local) is CallKeyStore.Read.Missing)
    }
}
