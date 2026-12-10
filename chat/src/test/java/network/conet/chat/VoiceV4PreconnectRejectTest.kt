package network.conet.chat

import network.conet.chat.nativekey.AddressPgpConfig
import network.conet.chat.nativekey.AddressPgpRead
import network.conet.chat.nativekey.CallKeyStore
import network.conet.chat.nativekey.ChainFixture
import network.conet.chat.nativekey.NativePgp
import network.conet.chat.nativekey.SubSpec
import network.conet.chat.nativekey.SubkeyFixture
import org.bouncycastle.bcpg.ArmoredOutputStream
import org.bouncycastle.bcpg.SymmetricKeyAlgorithmTags
import org.bouncycastle.openpgp.PGPEncryptedDataGenerator
import org.bouncycastle.openpgp.PGPLiteralData
import org.bouncycastle.openpgp.PGPLiteralDataGenerator
import org.bouncycastle.openpgp.PGPPublicKey
import org.bouncycastle.openpgp.PGPPublicKeyRing
import org.bouncycastle.openpgp.PGPUtil
import org.bouncycastle.openpgp.operator.bc.BcKeyFingerprintCalculator
import org.bouncycastle.openpgp.operator.bc.BcPGPDataEncryptorBuilder
import org.bouncycastle.openpgp.operator.bc.BcPublicKeyKeyEncryptionMethodGenerator
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.nio.file.Files
import java.util.Date

/**
 * The pre-connection reject prepared by the SDK. Each case is one offer from the frozen wire vector, one caller record on a fake chain
 * (the production reader path), and one local account. Nothing is sent: the test checks the prepared text and what it decrypts to.
 * The test names are the names of the iOS cases, so the two platforms can be read side by side. The public entry
 * (`voiceV4PreparePreconnectReject`) needs a Context and the shared OpenPGP host, so the JVM cases run the seam behind it.
 */
class VoiceV4PreconnectRejectTest {
    @get:org.junit.Rule
    val relayFixtures = VoiceV4RelayTestFixtures.rule()
    private val day = 86_400_000L
    /** The clock of the frozen offer: the offer is valid at this time and expires after it. */
    private val now = 1796256001000L

    private val offer: JSONObject by lazy {
        JSONObject(readResource("voice-v4/vectors/wire/offer-accept.json")).getJSONObject("offer")
    }
    private val local: String by lazy { offer.getString("to") }
    private val caller: String by lazy { offer.getString("from") }

    /** The caller's registered key: one valid encryption subkey, so the first-contact chain conditions pass. */
    private val record = SubkeyFixture.build(listOf(SubSpec(1 * day)), now)
    private val recordKeyId = record.subKeyIds[0]
    private val route = ChainFixture.searchKeyHex("0A1F020087998A06", record.armor)

    private lateinit var dir: File
    private var encryptCalls = 0
    private var rpcCalls = 0

    @Before fun setUp() {
        dir = Files.createTempDirectory("reject-prepare").toFile()
    }

    @After fun tearDown() {
        dir.deleteRecursively()
    }

    private fun readResource(name: String): String =
        javaClass.classLoader!!.getResource(name)!!.readText()

    /** The test-only temporary key of [role] from the frozen fixture (public and private armor). */
    private fun testKey(role: String, private: Boolean): String {
        val keys = JSONObject(readResource("voice-v4/fixtures/test-only-pgp.json")).getJSONArray("keys")
        for (i in 0 until keys.length()) {
            val k = keys.getJSONObject(i)
            if (k.getString("role") == role) return k.getString(if (private) "privateKey" else "publicKey")
        }
        error("no test-only key for $role")
    }

    /** The offer's channel key for [role] must be the frozen test-only key, so the decrypt checks below are meaningful. */
    private fun assertFixtureKeysMatchOffer() {
        assertEquals(offer.getJSONObject("cv").getString("tempPgpArmor").trim(), testKey("cv", private = false).trim())
        assertEquals(offer.getJSONObject("cV").getString("tempPgpArmor").trim(), testKey("cV", private = false).trim())
    }

    /** One chain: the record of [recordArmor] under [keyId] (null armor is no record), the route [searchKey]. Each call is counted. */
    private fun rpc(
        recordArmor: String? = record.armor,
        keyId: String = recordKeyId,
        callFails: Boolean = false,
        searchKey: String = route,
    ): AddressPgpRead.Rpc {
        val inner = ChainFixture.Endpoint(
            chainId = "0x36ca6",
            record = ChainFixture.recordHex(recordArmor?.let { ChainFixture.base64Of(it) }, if (recordArmor == null) "" else keyId),
            backup = ChainFixture.backupHex(""),
            callFails = callFails,
            searchKey = searchKey,
        )
        return AddressPgpRead.Rpc { method, params ->
            rpcCalls++
            inner.call(method, params)
        }
    }

    /** The production reading and the SDK's own encryption seam. The seam encrypts with the JVM OpenPGP library to the given armor. */
    private fun deps(
        rpcFor: AddressPgpRead.Rpc = rpc(),
        cache: VoiceV4PreconnectReject.JudgeCache = VoiceV4PreconnectReject.JudgeCache(),
    ): VoiceV4PreconnectReject.Deps = VoiceV4PreconnectReject.Deps(
        store = CallKeyStore(dir),
        config = AddressPgpConfig.default,
        rpcFor = { rpcFor },
        epochOf = { eoa -> CallKeyStore.epochOf(eoa) },
        encrypt = { text, armor, done ->
            encryptCalls++
            done(runCatching { encryptTo(armor, text) })
        },
        cache = cache,
    )

    /** Runs the preparation once and returns its answer; the callback must be given exactly once. */
    private fun prepare(
        localEoa: String? = local,
        offer: JSONObject = this.offer,
        reason: String = "declined",
        nowMs: Long = now,
        deps: VoiceV4PreconnectReject.Deps = deps(),
    ): VoiceV4PreparedReject? {
        var answer: VoiceV4PreparedReject? = null
        var answers = 0
        VoiceV4PreconnectReject.prepare(deps, localEoa, offer, reason, nowMs) {
            answer = it
            answers++
        }
        assertEquals("the preparation answers exactly once", 1, answers)
        return answer
    }

    private fun decryptWith(privateArmor: String, armor: String): String? {
        val secret = NativePgp.parseSecret(privateArmor) ?: return null
        val out = NativePgp.decryptMessage(secret, "", armor)
        return if (out.code == "ok") out.value else null
    }

    /** OpenPGP armor of [plain] to the first encryption key of [publicArmor] (the JVM stand-in for the OpenPGP host's armoring). */
    private fun encryptTo(publicArmor: String, plain: String): String {
        val ring = PGPPublicKeyRing(PGPUtil.getDecoderStream(ByteArrayInputStream(publicArmor.toByteArray(Charsets.UTF_8))), BcKeyFingerprintCalculator())
        val key: PGPPublicKey = ring.publicKeys.asSequence().first { it.isEncryptionKey }
        val gen = PGPEncryptedDataGenerator(BcPGPDataEncryptorBuilder(SymmetricKeyAlgorithmTags.AES_256).setWithIntegrityPacket(true))
        gen.addMethod(BcPublicKeyKeyEncryptionMethodGenerator(key))
        val out = ByteArrayOutputStream()
        val armored = ArmoredOutputStream(out)
        val encOut = gen.open(armored, ByteArray(4096))
        val data = plain.toByteArray(Charsets.UTF_8)
        val litOut = PGPLiteralDataGenerator().open(encOut, PGPLiteralData.BINARY, "", data.size.toLong(), Date())
        litOut.write(data)
        litOut.close()
        encOut.close()
        armored.close()
        return out.toString(Charsets.UTF_8.name())
    }

    @Test fun testAcceptedOfferSealsTheTenKeyDeclinedRejectToTheCallerChannelKey() {
        assertFixtureKeysMatchOffer()
        val reject = prepare()!!
        val plain = decryptWith(testKey("cv", private = true), reject.text)
        assertNotNull("the reject decrypts with the cv channel key", plain)
        val j = JSONObject(plain!!)
        assertEquals(setOf("type", "proto", "callId", "sessionId", "from", "to", "createdAt", "expiresAt", "timestamp", "reason"),
            j.keys().asSequence().toSet())
        assertEquals("voice_call_reject_v1", j.getString("type"))
        assertEquals(4, j.getInt("proto"))
        assertEquals(offer.getString("callId"), j.getString("callId"))
        assertEquals(offer.getString("sessionId"), j.getString("sessionId"))
        assertEquals(local, j.getString("from"))
        assertEquals(caller, j.getString("to"))
        assertEquals(now, j.getLong("createdAt"))
        assertEquals(offer.getLong("expiresAt"), j.getLong("expiresAt"))
        assertEquals(now, j.getLong("timestamp"))
        assertEquals("declined", j.getString("reason"))
    }

    @Test fun testTheSealedRejectPassesTheCallerSideAdmission() {
        val reject = prepare()!!
        val j = JSONObject(decryptWith(testKey("cv", private = true), reject.text)!!)
        assertTrue("the caller's preconnect guard accepts the reject", VoiceV4PreconnectGuard.valid(j, local, caller, now))
    }

    @Test fun testBusyReasonIsSealedWithBusyAndPassesTheCallerSideAdmission() {
        val reject = prepare(reason = "busy")!!
        val j = JSONObject(decryptWith(testKey("cv", private = true), reject.text)!!)
        assertEquals("busy", j.getString("reason"))
        assertTrue(VoiceV4PreconnectGuard.valid(j, local, caller, now))
    }

    @Test fun testTheSealedTextDoesNotOpenWithTheOtherChannelKey() {
        val reject = prepare()!!
        assertNotNull(decryptWith(testKey("cv", private = true), reject.text))
        assertNull("the cV channel key cannot read a reject sent to cv", decryptWith(testKey("cV", private = true), reject.text))
    }

    /** A record that is present but names another key ID is a deny: the judgement fails, so nothing is prepared even though the record reads. */
    @Test fun testDenyMismatchPreparesNothing() {
        assertNull(prepare(deps = deps(rpcFor = rpc(keyId = "0000000000000000"))))
        assertEquals(0, encryptCalls)
    }

    @Test fun testUnconfirmedPreparesNothing() {
        assertNull(prepare(deps = deps(rpcFor = rpc(callFails = true))))
        assertEquals(0, encryptCalls)
    }

    /** An empty caller route is not a route: the judgement is unconfirmed, so nothing is prepared. */
    @Test fun testAnEmptyCallerRouteIsUnconfirmedAndPreparesNothing() {
        assertNull(prepare(deps = deps(rpcFor = rpc(searchKey = ChainFixture.searchKeyHex("", "")))))
        assertEquals(0, encryptCalls)
    }

    @Test fun testAnOfferAddressedToAnotherAccountPreparesNothing() {
        assertNull(prepare(localEoa = "0x" + "22".repeat(20)))
        assertEquals(0, encryptCalls)
    }

    @Test fun testAnEmptyAccountPreparesNothing() {
        assertNull(prepare(localEoa = ""))
        assertEquals(0, encryptCalls)
    }

    /** The seam the public entry uses for an absent account: the entry passes null when the account pointer is empty or missing. */
    @Test fun testThePublicEntryPreparesNothingForAnEmptyAccount() {
        assertNull(prepare(localEoa = null))
        assertEquals(0, encryptCalls)
    }

    @Test fun testAnExpiredOfferPreparesNothing() {
        assertNull(prepare(nowMs = offer.getLong("expiresAt") + 1))
        assertEquals(0, encryptCalls)
    }

    @Test fun testAnOfferWithABadSignaturePreparesNothing() {
        val sig = offer.getString("sig")
        val flipped = sig.dropLast(1) + (if (sig.last() == '0') '1' else '0')
        val bad = JSONObject(offer.toString()).put("sig", flipped)
        assertNull(prepare(offer = bad))
        assertEquals(0, encryptCalls)
    }

    /** A reason outside the closed set, timeout included, prepares nothing: a ring timeout sends no reject. */
    @Test fun testAReasonOutsideTheClosedSetPreparesNothing() {
        for (reason in listOf("timeout", "", "Declined", "ringing", "callTimedOut")) {
            assertNull("reason $reason", prepare(reason = reason))
        }
        assertEquals(0, encryptCalls)
    }

    /**
     * The pin of this caller changes after the judgement: the judgement's cached pass must not carry the reject to the other key.
     * The reject is not armored for the changed pin, and the second request answers nothing.
     */
    @Test fun testACallerKeyChangedAfterTheJudgementPreparesNothing() {
        val d = deps(rpcFor = rpc(), cache = VoiceV4PreconnectReject.JudgeCache())
        assertNotNull("the first judgement passes and pins the caller", prepare(deps = d))
        assertEquals(1, encryptCalls)

        val store = CallKeyStore(dir)
        val account = (store.read(local) as CallKeyStore.Read.Ok).account
        val old = account.contacts[caller.lowercase()]!!
        account.pin(
            caller.lowercase(),
            CallKeyStore.Pin(
                fp = "openpgp:" + "a".repeat(40),
                encFp = old.encFp,
                recordKeyId = old.recordKeyId,
                chainId = old.chainId,
                pinnedAt = now,
                via = "changed",
                prev = old.fp,
            ),
        )
        assertTrue(store.writeIfCurrent(account, now, CallKeyStore.epochOf(local)))

        assertNull("the cached pass does not carry the reject to the changed pin", prepare(reason = "busy", deps = d))
        assertEquals("nothing is armored after the pin changed", 1, encryptCalls)
    }

    /** The judgement of one call is run once and kept by callId: a second request of the same call reads no chain. */
    @Test fun judgementOfOneCallIsCachedByCallId() {
        val cache = VoiceV4PreconnectReject.JudgeCache()
        val d = deps(rpcFor = rpc(), cache = cache)
        assertNotNull(prepare(deps = d))
        val afterFirst = rpcCalls
        assertTrue("the first request reads the chain", afterFirst > 0)
        assertNotNull(prepare(reason = "busy", deps = d))
        assertEquals("the second request of the same call reads no chain", afterFirst, rpcCalls)
    }

    /** A caller with no record at all is a deny: nothing is prepared, nothing is encrypted. */
    @Test fun deniedCallerGetsNoRejectAndEncryptsNothing() {
        assertNull(prepare(deps = deps(rpcFor = rpc(recordArmor = null))))
        assertEquals(0, encryptCalls)
    }

    /** A passing caller gives the record armor and the route armor the judgement read at the record's block. */
    @Test fun passingCallerGivesTheRecordArmorAndTheRouteArmor() {
        val reject = prepare()!!
        assertEquals(local, reject.localEoa)
        assertEquals(record.armor.trim(), reject.callerUserPgp.trim())
        assertEquals(record.armor.trim(), reject.callerRoute.trim())
    }

    /**
     * Relay miss alone is not a silent drop for declined/busy: the host still prepares the
     * reject so I-6 can seal it after the key gate.
     */
    @Test fun relayKeyCheckFailedStillPreparesDeclined() {
        val prevLoader = VoiceV4Wire.relayNodeLoader
        val prevRefresh = VoiceV4Wire.relayRefreshOnce
        try {
            VoiceV4Wire.relayNodeLoader = { emptyList() }
            VoiceV4Wire.relayRefreshOnce = {}
            assertEquals(
                VoiceV4Wire.RELAY_KEY_CHECK_FAILED,
                VoiceV4Wire.verifyOffer(offer, local, now),
            )
            assertNull(VoiceV4Wire.verifyOfferWireFailureCode(offer, local, now))
            assertFalse(VoiceV4Wire.offerRelayKeyCheckPasses(offer, local))
            assertNotNull(prepare(reason = "declined"))
            assertNotNull(prepare(reason = "busy"))
        } finally {
            VoiceV4Wire.relayNodeLoader = prevLoader
            VoiceV4Wire.relayRefreshOnce = prevRefresh
        }
    }
}
