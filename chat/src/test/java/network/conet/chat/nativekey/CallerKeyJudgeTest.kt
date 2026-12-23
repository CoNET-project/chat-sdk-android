package network.conet.chat.nativekey

import org.bouncycastle.bcpg.ArmoredOutputStream
import org.bouncycastle.bcpg.sig.KeyFlags
import org.junit.Assert.assertEquals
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

    /** Four subkeys. The chain conditions need exactly one encryption subkey, so this key is never a first-contact pass. */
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

    /** One encryption subkey: the first-contact and changed-pin cases pass on this key only. */
    private val solo = SubkeyFixture.build(listOf(SubSpec(1 * day)), now)
    private val soloEncId = solo.subKeyIds[0]

    /** The caller's route on the chain, present: a real route armor (the judgement decodes it). */
    private val routeOk = ChainFixture.searchKeyHex("0A1F020087998A06", solo.armor)
    private lateinit var dir: File

    @Before fun setUp() {
        dir = Files.createTempDirectory("callkeys-judge").toFile()
    }

    private fun store() = CallKeyStore(dir)

    private fun rpc(
        recordKeyId: String,
        armor: String? = fixture.armor,
        chainId: String? = "0x36ca6",
        callFails: Boolean = false,
        searchKey: String = routeOk,
    ): AddressPgpRead.Rpc =
        ChainFixture.Endpoint(
            chainId = chainId,
            record = ChainFixture.recordHex(armor?.let { ChainFixture.base64Of(it) }, recordKeyId),
            backup = ChainFixture.backupHex(""),
            callFails = callFails,
            searchKey = searchKey,
        )

    private fun soloRpc(): AddressPgpRead.Rpc = rpc(soloEncId, armor = solo.armor)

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
        assertEquals(CallerKeyJudge.Verdict.PASS_FIRST_CONTACT, judge(soloRpc()))
        val pin = pinOf()
        assertNotNull(pin)
        assertEquals("openpgp:${solo.primaryFingerprint}", pin!!.fp)
        assertEquals(solo.subFingerprints[0], pin.encFp)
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

    /** A pinned contact whose key holds one valid encryption subkey passes on the pin alone. */
    @Test fun samePinPassesWithoutTheChainConditions() {
        seedPin("openpgp:${solo.primaryFingerprint}")
        assertEquals(CallerKeyJudge.Verdict.PASS_SAME, judge(soloRpc()))
    }

    @Test fun differentPinPassesWhenTheConditionsHoldAndRecordsThePrevious() {
        val old = "openpgp:" + "00".repeat(20)
        seedPin(old)
        assertEquals(CallerKeyJudge.Verdict.PASS_CHANGED, judge(soloRpc()))
        val pin = pinOf()
        assertNotNull(pin)
        assertEquals("openpgp:${solo.primaryFingerprint}", pin!!.fp)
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
        assertEquals(CallerKeyJudge.Verdict.PASS_FIRST_CONTACT, judge(soloRpc()))
        val bad = File(dir, local.lowercase() + ".json.bad")
        assertTrue(bad.exists())
        assertEquals(garbage, bad.readText(Charsets.UTF_8))
        assertNotNull(pinOf())
    }

    @Test fun unknownVersionStoreReadsAsNoRecordAndIsKeptAsBad() {
        val future = """{"v":2,"eoa":"${local.lowercase()}","contacts":{}}"""
        File(dir, local.lowercase() + ".json").writeText(future, Charsets.UTF_8)
        assertEquals(CallerKeyJudge.Verdict.PASS_FIRST_CONTACT, judge(soloRpc()))
        assertTrue(File(dir, local.lowercase() + ".json.bad").exists())
    }

    /** A readable chain answer whose armor is not a public key is a deny: the chain was read, the key cannot be used. */
    @Test fun unparseableRegisteredArmorIsDenied() {
        assertEquals(CallerKeyJudge.Verdict.DENY_MISMATCH, judge(rpc(encSubId, armor = "not a public key")))
        assertTrue(store().read(local) is CallKeyStore.Read.Missing)
    }

    /**
     * The sixteen-octet case at the judgement (the same fixture as the iOS side): the chain holds the key, which is read and not refused as short, and
     * its binding does not verify, so the judgement is deny_mismatch and nothing is written.
     */
    @Test fun aPrimaryBodyOfExactlySixteenOctetsIsReadAndDenied() {
        val text = armoredOf(SubkeyFixture.sixteenOctetPrimaryRing())
        assertEquals(CallerKeyJudge.Verdict.DENY_MISMATCH, judge(rpc("0000000000000000", armor = text)))
        assertTrue(store().read(local) is CallKeyStore.Read.Missing)
    }

    private fun armoredOf(bytes: ByteArray): String {
        val out = java.io.ByteArrayOutputStream()
        ArmoredOutputStream.builder().clearHeaders().build(out).use { it.write(bytes) }
        return out.toString(Charsets.UTF_8.name())
    }

    /** A key with only its primary key (no subkey) is denied on first contact: the record never names a usable subkey. */
    @Test fun primaryOnlyKeyIsDenied() {
        val primaryOnly = SubkeyFixture.build(emptyList(), now)
        assertEquals(
            CallerKeyJudge.Verdict.DENY_MISMATCH,
            judge(rpc(primaryOnly.primaryFingerprint.takeLast(16).uppercase(), armor = primaryOnly.armor)),
        )
        assertTrue(store().read(local) is CallKeyStore.Read.Missing)
    }

    /**
     * Two valid encryption subkeys: the chain conditions need exactly one subkey, so the key is denied even when the record names the first of
     * them.
     */
    @Test fun multipleEncryptionSubkeysAreDenied() {
        val two = SubkeyFixture.build(listOf(SubSpec(2 * day), SubSpec(1 * day)), now)
        assertEquals(CallerKeyJudge.Verdict.DENY_MISMATCH, judge(rpc(two.subKeyIds[0], armor = two.armor)))
    }

    /** The older encryption subkey is the record's, but a newer sign-only subkey is also present: denied (no other subkey may exist). */
    @Test fun aSignOnlySecondSubkeyIsDenied() {
        val k = SubkeyFixture.build(listOf(SubSpec(2 * day), SubSpec(1 * day, flags = KeyFlags.SIGN_DATA)), now)
        assertEquals(CallerKeyJudge.Verdict.DENY_MISMATCH, judge(rpc(k.subKeyIds[0], armor = k.armor)))
    }

    /** The older encryption subkey is the record's, but a newer expired subkey is also present: denied. */
    @Test fun anExpiredSecondSubkeyIsDenied() {
        val k = SubkeyFixture.build(listOf(SubSpec(2 * day), SubSpec(12 * 3_600_000L, expireSec = 3_600)), now)
        assertEquals(CallerKeyJudge.Verdict.DENY_MISMATCH, judge(rpc(k.subKeyIds[0], armor = k.armor)))
    }

    /**
     * A pinned primary whose key holds expired subkeys beside a valid newest encryption subkey passes the same pin (pass_same), and the stored pin
     * is kept.
     */
    @Test fun aPinnedPrimaryWithAnExpiredOldSubkeyAndAValidNewSubkeyPassesSame() {
        seedPin("openpgp:$primaryFp")
        assertEquals(CallerKeyJudge.Verdict.PASS_SAME, judge(rpc(primaryId)))
        assertEquals("openpgp:$primaryFp", pinOf()!!.fp)
    }

    /**
     * A pinned primary whose sign-only subkey has expired, beside a valid encryption subkey, passes the same pin (pass_same). Only the
     * encryption-capable subkeys decide expiry and revocation; a sign-only subkey does not.
     */
    @Test fun aPinnedPrimaryWithAnExpiredSignOnlySubkeyAndAValidEncryptionSubkeyPassesSame() {
        val k = SubkeyFixture.build(listOf(SubSpec(2 * day, flags = KeyFlags.SIGN_DATA, expireSec = 86_400), SubSpec(1 * day)), now)
        seedPin("openpgp:${k.primaryFingerprint}")
        assertEquals(CallerKeyJudge.Verdict.PASS_SAME, judge(rpc(k.subKeyIds[1], armor = k.armor)))
        assertEquals("openpgp:${k.primaryFingerprint}", pinOf()!!.fp)
    }

    /**
     * An empty route on the chain is unconfirmed, and nothing is written: the key is on the chain, the caller's route is not. (The route is the
     * chain's own `searchKey`; the configured endpoint never stands in for it.)
     */
    @Test fun anEmptyRouteIsUnconfirmedAndWritesNothing() {
        val emptyRoute = rpc(soloEncId, armor = solo.armor, searchKey = ChainFixture.searchKeyHex("", ""))
        assertEquals(CallerKeyJudge.Verdict.UNCONFIRMED, judge(emptyRoute))
        assertTrue(store().read(local) is CallKeyStore.Read.Missing)
    }

    /** A route that does not decode is unconfirmed, and nothing is written. */
    @Test fun aRouteThatDoesNotDecodeIsUnconfirmedAndWritesNothing() {
        val badRoute = rpc(soloEncId, armor = solo.armor, searchKey = ChainFixture.searchKeyHex("0A1F020087998A06", "not an armor"))
        assertEquals(CallerKeyJudge.Verdict.UNCONFIRMED, judge(badRoute))
        assertTrue(store().read(local) is CallKeyStore.Read.Missing)
    }

    /**
     * The production entry judges the single-subkey key from the configured primary endpoint: the record, then the route at the record's block, so the
     * endpoint is asked at least twice.
     */
    @Test fun theProductionEntryWithTheConfiguredEndpointJudgesTheRead() {
        val reads = IntArray(1)
        val work = CallKeyJudgeFlow.incomingWorkWith(store(), caller, local, CallKeyStore.epochOf(local), rpcFor = {
            reads[0]++
            soloRpc()
        })
        assertEquals(CallerKeyJudge.Verdict.PASS_FIRST_CONTACT, work(11_000L, RoundGate({ true })))
        assertTrue("record and route are both read", reads[0] >= 2)
    }
    /**
     * The round closes at the bound while the chain read is still running, and the read returns a valid record after the deadline. The
     * round's commit then refuses: nothing is written and the verdict is unconfirmed (plan 3.2). The same read with the round still open
     * passes and pins the key. The clock is a fake one that moves past the judgement's budget after the read has returned.
     */
    @Test fun aValidRecordReadAfterTheDeadlineWritesNoPin() {
        var fakeNow = now
        var deadlinePassed = false
        val late = CallerKeyJudge.judge(
            caller, local, now, store(), rpcFor = { soloRpc() }, epoch = CallKeyStore.epochOf(local),
            clockMs = { fakeNow },
            afterRead = { chain -> fakeNow = now + ReadSchedule.JUDGEMENT.budgetMs + 1L; deadlinePassed = true; chain },
            commit = { !deadlinePassed },
        )
        assertEquals(CallerKeyJudge.Verdict.UNCONFIRMED, late)
        assertNull("no pin is written for a round that closed", pinOf())
        assertTrue(store().read(local) is CallKeyStore.Read.Missing)

        // The control: the same record read while the round is open passes and pins the primary.
        assertEquals(CallerKeyJudge.Verdict.PASS_FIRST_CONTACT, judge(soloRpc()))
        assertNotNull(pinOf())
    }
}
