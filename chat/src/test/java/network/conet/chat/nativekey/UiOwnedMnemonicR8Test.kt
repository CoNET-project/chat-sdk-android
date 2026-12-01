package network.conet.chat.nativekey

import android.content.Context
import android.content.ContextWrapper
import java.io.File
import network.conet.chat.BeamioConetChatModule
import network.conet.chat.MainPoster
import network.conet.chat.passcode.PasscodeCodes
import network.conet.chat.passcode.PasscodeCommandFlow
import network.conet.chat.passcode.PasscodeRecordStore
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

/**
 * r8 (owner decisions 9–12, DECISIONS-owner-sdk-20261201): on the sync path the shell's only input check is the trusted origin.
 * Format, derivation, address agreement, a passcode that does not open the envelope, a plaintext that carries a passcode, a cipher that
 * also carries a plaintext, extra key-like fields and the sequence are not refusals. The stale sequence is gone from the pre-read.
 * Byte-identical content is not stored twice. A successful sync starts the existing warm-up.
 *
 * Each test is one simulated process (restart() keeps the files). Tests marked CHARACTERIZATION pin behaviour that r8 keeps; they
 * pass before the change and are kept so the change cannot silently alter them.
 *
 * Synthetic phrases, accounts and passcodes only.
 */
class UiOwnedMnemonicR8Test {
    private val vec = JSONObject(javaClass.getResource("/vectors/mnemonic-cipher-format.v3.json")!!.readText())
    private val inputs = vec.getJSONObject("syntheticInputs")
    private val phraseA = inputs.getString("phrase")
    private val eoaA = inputs.getString("eoa").lowercase()
    private val passcode = inputs.getString("sixDigitPasscode")
    private val wrongPasscode = if (passcode == "111111") "222222" else "111111"
    private val envelopeA = vec.getJSONArray("cases").getJSONObject(0).getJSONObject("envelope")
    private val phraseB = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
    private val eoaB: String = checkNotNull(WalletAddress.fromPrivateKey(checkNotNull(MnemonicDerivation.deriveKey(phraseB)))).lowercase()
    private lateinit var context: Context
    private lateinit var dir: File
    private var reqId = 1200
    private var seq = 90000L

    /** One entry per VaultWarmUp.start call: the current pointer at that moment, and whether the K trigger was given. */
    private data class WarmUpStart(val pointerAtStart: String?, val withKTrigger: Boolean)
    private val warmUpStarts = mutableListOf<WarmUpStart>()

    private class TestContext(private val dir: File) : ContextWrapper(null) {
        override fun getApplicationContext(): Context = this
        override fun getFilesDir(): File = dir
        override fun getCacheDir(): File = dir
        override fun getNoBackupFilesDir(): File = dir
    }

    /** A context whose vault directory cannot be named: the vault factory throws (the store is still reachable through noBackupFilesDir). */
    private class VaultlessContext(private val dir: File) : ContextWrapper(null) {
        override fun getApplicationContext(): Context = this
        override fun getFilesDir(): File = throw IllegalStateException("vault directory unavailable (test)")
        override fun getCacheDir(): File = dir
        override fun getNoBackupFilesDir(): File = dir
    }

    @Before
    fun setUp() {
        dir = kotlin.io.path.createTempDirectory("r8-ui-owned").toFile()
        context = TestContext(dir)
        MainPoster.runner = { it.run() }
        setAppContext(context)
        restart()
        val vault = NativeWalletVault(NativeTestWrap(), AndroidVaultFiles(File(dir, "native_vault_v1").also { it.mkdirs() }))
        NativeWallet.installVaultForTest(vault)
        vault.state()
        check(LegacyStoreReport.reportLegacyStore(context, LegacyStoreReport.ABSENT) == "ok")
        VaultWarmUp.startObserverForTests = { k -> warmUpStarts.add(WarmUpStart(pointerOrNull(), k)) }
    }

    @After
    fun tearDown() {
        MainPoster.runner = null
        NativeSessionState.reset()
        NativeWallet.installVaultForTest(null)
        MnemonicPreread.resetForTests()
        VaultWarmUp.startObserverForTests = null
        setAppContext(context)
    }

    private fun setAppContext(c: Context) {
        BeamioConetChatModule::class.java.getDeclaredField("appContext").apply { isAccessible = true }.set(BeamioConetChatModule, c)
    }

    /** A new process: in-memory session and pre-read state are gone; the files stay. */
    private fun restart() {
        NativeSessionState.reset()
        MnemonicPreread.resetForTests()
    }

    private fun ackWith(c: Context, body: JSONObject): JSONObject {
        val out = mutableListOf<JSONObject>()
        BeamioConetChatModule.handleCommand(c, body) { out.add(it) }
        return out.mapNotNull { it.optJSONObject("event") }.lastOrNull { it.optString("type") == "ack" } ?: error("no ack: $out")
    }

    private fun ack(body: JSONObject): JSONObject = ackWith(context, body)

    private fun cmd(type: String, vararg kv: Pair<String, Any?>) = JSONObject().put("type", type).put("reqId", reqId++).also { b -> kv.forEach { b.put(it.first, it.second) } }

    private fun sync(vararg kv: Pair<String, Any?>) = ack(cmd("pwaWalletSync", *kv, "trustedOrigin" to true, "seq" to seq++))

    private fun syncPhrase(phrase: String, eoa: String) = sync("phrase" to phrase, "eoa" to eoa)

    private fun syncCipher(env: JSONObject = envelopeA, passcode: String? = null, eoa: String? = null): JSONObject {
        val kv = arrayListOf<Pair<String, Any?>>("cipher" to JSONObject(env.toString()))
        if (eoa != null) kv.add("eoa" to eoa)
        if (passcode != null) kv.add("passcode" to passcode)
        return sync(*kv.toTypedArray())
    }

    private fun envelopeJson(eoa: String, pass: String, phrase: String): JSONObject {
        val e = MnemonicCipherV3.seal(eoa, pass, phrase, MnemonicCipherV3.newSalt(), MnemonicCipherV3.newIv())
        return JSONObject().put("v", e.v).put("mode", e.mode).put("eoa", e.eoa).put("kdf", e.kdf).put("salt", e.saltB64).put("iv", e.ivB64).put("alg", e.alg).put("ct", e.ctB64)
    }

    private fun sets(): File = File(dir, MnemonicSetStore.DIRECTORY)
    private fun names(): List<String> = (sets().list() ?: emptyArray()).sorted()
    private fun currentPointer(): String = File(sets(), "current.v1").readText().trim()
    private fun fileBytes(name: String): ByteArray = File(sets(), name).readBytes()
    private fun pointerOrNull(): String? = File(sets(), "current.v1").takeIf { it.isFile }?.readText()?.trim()

    /** Nothing the SDK wrote under the context directory contains the passcode (standalone) or a phrase. */
    private fun assertNoSecretOnDisk(vararg phrases: String) {
        dir.walkTopDown().filter { it.isFile }.forEach { f ->
            val text = String(f.readBytes(), Charsets.ISO_8859_1)
            for (p in listOf(passcode, wrongPasscode)) {
                val standalone = Regex("(?<![A-Za-z0-9+/=])" + Regex.escape(p) + "(?![A-Za-z0-9+/=])")
                assertFalse("the passcode is in ${f.name}", standalone.containsMatchIn(text))
            }
            for (p in phrases) assertFalse("a phrase is in ${f.name}", text.contains(p))
        }
    }

    private fun resultOf(r: JSONObject): JSONObject? = r.optJSONObject("result")

    // ---- decision 9: the sync refuses nothing but an untrusted source ----

    /** Decision 9 (format). Red on the base: stagePlain refuses a phrase that does not derive the account (bad_request). */
    @Test
    fun aPlaintextThatIsNotAPhraseIsStoredUnderTheRequestedAccount() {
        val r = syncPhrase("this is not a recovery phrase at all", eoaA)
        assertTrue(r.toString(), r.optBoolean("ok"))
        assertTrue("the text is stored as sent under the requested account", names().contains("set.$eoaA.plain.1.v1"))
        assertEquals("$eoaA|plain|1", currentPointer())
    }

    /**
     * Decision 9 (address agreement). The reading taken for r8, to be confirmed as a question: the requested account is the key the UI
     * named, so the text is stored under it as sent. The phrase's own address does not win, and a session for the requested account is
     * not made, because the key is not that account's key. Red on the base: eoaRefusal (eoa mismatch) and nothing is written.
     */
    @Test
    fun aPlaintextWhoseAddressDiffersFromTheRequestIsStoredUnderTheRequestAccountWithoutASession() {
        val r = syncPhrase(phraseA, eoaB)
        assertTrue(r.toString(), r.optBoolean("ok"))
        assertEquals("$eoaB|plain|1", currentPointer())
        assertFalse("no session for the requested account: its key is not the phrase's key", NativeSessionState.isReadyFor(eoaB))
        assertFalse(NativeSessionState.isReadyFor(eoaA))
    }

    /** Decision 9 (plaintext with a passcode, owner item 1: the UI has removed the passcode). Red on the base: BAD_REQUEST. */
    @Test
    fun aPlaintextThatCarriesAPasscodeIgnoresThePasscodeAndStoresThePlaintext() {
        val r = sync("phrase" to phraseA, "eoa" to eoaA, "passcode" to passcode)
        assertTrue(r.toString(), r.optBoolean("ok"))
        assertEquals("$eoaA|plain|1", currentPointer())
        assertNoSecretOnDisk()
    }

    /** Decision 9 (cipher with a plaintext). Red on the base: BAD_REQUEST. The cipher is kept, the plaintext is not written. */
    @Test
    fun aCipherThatAlsoCarriesAPlaintextStoresTheCipherAndNoPlaintext() {
        val env = envelopeJson(eoaA, passcode, phraseA)
        val r = sync("cipher" to JSONObject(env.toString()), "phrase" to phraseB, "passcode" to passcode, "eoa" to eoaA)
        assertTrue(r.toString(), r.optBoolean("ok"))
        assertEquals("$eoaA|v3|1", currentPointer())
        assertNoSecretOnDisk(phraseB)
    }

    /**
     * Decision 9 (cipher format). Red on the base: envelopeOf needs every field, so a cipher without `ct` is refused. Owner item 1 makes
     * the UI responsible for the envelope; the shell stores it as sent (canonical field order, extra fields sorted after the fixed ones).
     */
    @Test
    fun aCipherWithIncompleteFieldsIsStoredAsSent() {
        val partial = JSONObject(envelopeA.toString()).also { it.remove("ct") }
        val r = syncCipher(partial, eoa = eoaA)
        assertTrue(r.toString(), r.optBoolean("ok"))
        assertEquals("$eoaA|v3|1", currentPointer())
        val stored = JSONObject(String(fileBytes(names().single { it.startsWith("set.$eoaA.v3.") }), Charsets.UTF_8))
        assertFalse("the field the UI did not send is not invented", stored.has("ct"))
        assertEquals(envelopeA.getString("salt"), stored.getString("salt"))
    }

    /**
     * Decision 9 (open with a passcode that does not match the address). Red on the base: VERIFY_FAILED, nothing written. The envelope is
     * stored under the requested account as sent, with no session and decrypted=false.
     */
    @Test
    fun aCipherWhosePhraseDerivesAnotherAddressIsStoredAndGivesNoSession() {
        val env = envelopeJson(eoaA, passcode, phraseB) // the envelope names A but holds B's phrase
        val r = syncCipher(env, passcode, eoa = eoaA)
        assertTrue(r.toString(), r.optBoolean("ok"))
        assertEquals("$eoaA|v3|1", currentPointer())
        assertEquals("the envelope is not opened to a phrase here", false, resultOf(r)?.opt("decrypted"))
        assertFalse(NativeSessionState.isReadyFor(eoaA))
        assertFalse(NativeSessionState.isReadyFor(eoaB))
    }

    /** Decision 9 (extra key-like fields, the SDK side). Red on the base: credentialRefusal (KEY_REFUSED) for a `privateKey` field. */
    @Test
    fun extraKeyLikeFieldsAreIgnoredAndTheSyncStillWrites() {
        val r = sync("phrase" to phraseA, "eoa" to eoaA, "privateKey" to "0x" + "11".repeat(32))
        assertTrue(r.toString(), r.optBoolean("ok"))
        assertEquals("$eoaA|plain|1", currentPointer())
    }

    /** Decision 9 (sequence). Red on the base: seqOf refuses a non-integer as bad_request. The sequence is correlation only. */
    @Test
    fun aSequenceThatIsNotAnIntegerDoesNotRefuseTheWrite() {
        val r = ack(cmd("pwaWalletSync", "phrase" to phraseA, "eoa" to eoaA, "trustedOrigin" to true, "seq" to "not-a-number"))
        assertTrue(r.toString(), r.optBoolean("ok"))
        assertEquals("$eoaA|plain|1", currentPointer())
    }

    /** CHARACTERIZATION: the trusted origin is the one input check that stays. Passes on the base and after r8. */
    @Test
    fun anUntrustedSourceIsStillRefusedAndWritesNothing() {
        val r = ack(cmd("pwaWalletSync", "phrase" to phraseA, "eoa" to eoaA, "seq" to seq++))
        assertFalse(r.toString(), r.optBoolean("ok"))
        assertEquals("untrusted_source", r.optString("error"))
        assertTrue("nothing is written", names().isEmpty())
    }

    // ---- decision 3: the pre-read does not refuse an older sequence ----

    /** Decision 3 (pre-read). Red on the base: prereadStorePayload answers stale_seq for a sequence older than the newest sync. */
    @Test
    fun aPreReadAfterANewerSyncIsNotRefusedAsStale() {
        assertTrue(syncPhrase(phraseA, eoaA).optBoolean("ok"))
        val r = ack(cmd("nativeMnemonicPreread", "trustedOrigin" to true, "seq" to 5L))
        assertNotEquals(r.toString(), "stale_seq", r.optString("error"))
        assertTrue(r.toString(), r.optBoolean("ok"))
    }

    // ---- decision 11: byte-identical content is not stored twice ----

    /**
     * Decision 11 (any older version, plaintext). Plaintext A (v1), then a different text for A (v2, stored as sent, decision 9), then
     * the phrase again: it equals v1, an older version, so no new file. Red on the base: the second text is refused (bad_request), and the
     * base compares only with the newest version of the same kind.
     */
    @Test
    fun aPlaintextThatMatchesAnOlderPlaintextVersionWritesNoNewFile() {
        assertTrue(syncPhrase(phraseA, eoaA).optBoolean("ok"))
        assertTrue("a second text for the account is stored as sent", syncPhrase("not the phrase, sent as text", eoaA).optBoolean("ok"))
        val before = names()
        val r = syncPhrase(phraseA, eoaA)
        assertTrue(r.toString(), r.optBoolean("ok"))
        assertEquals("no new file for a text that is already stored", before, names())
        assertEquals("$eoaA|plain|1", currentPointer())
    }

    /** CHARACTERIZATION (decision 11, across kinds): plaintext A, cipher A, then the same plaintext: no new file. Passes on the base. */
    @Test
    fun aPlaintextAfterACipherOfTheSameAccountWritesNoNewFileWhenTheSameTextIsStored() {
        assertTrue(syncPhrase(phraseA, eoaA).optBoolean("ok"))
        assertTrue(syncCipher(envelopeA, passcode).optBoolean("ok"))
        val before = names()
        val r = syncPhrase(phraseA, eoaA)
        assertTrue(r.toString(), r.optBoolean("ok"))
        assertEquals("no new file for a text that is already stored", before, names())
    }

    /** CHARACTERIZATION (decision 11, cipher): an identical cipher writes no new file. Passes on the base. */
    @Test
    fun aByteIdenticalCipherWritesNoNewFile() {
        assertTrue(syncCipher(envelopeA, passcode).optBoolean("ok"))
        val before = names()
        val r = syncCipher(envelopeA)
        assertTrue(r.toString(), r.optBoolean("ok"))
        assertEquals(before, names())
    }

    // ---- decision 10: a successful sync starts the existing warm-up (wallet snapshot, public identity, K upgrade) ----

    /**
     * Decision 10. The base already starts the warm-up on every command, before the dispatch, so the store is still the old one when it
     * runs. Red on the base: no start is asked after the commit. The last start must see the committed pointer and carry the K trigger.
     */
    @Test
    fun aSuccessfulSyncStartsTheExistingWarmUpAfterTheStoreCommit() {
        assertTrue(syncPhrase(phraseA, eoaA).optBoolean("ok"))
        val last = warmUpStarts.lastOrNull() ?: error("no warm-up start was asked for")
        assertEquals("the last warm-up run sees the committed pointer", "$eoaA|plain|1", last.pointerAtStart)
        assertTrue("the last warm-up run carries the K trigger", last.withKTrigger)
    }

    // ---- the vault cannot be built: the sync still stores and answers ok (reproduced, not argued) ----

    /**
     * CHARACTERIZATION (the vault-construction failure path): with a context whose vault directory throws and no vault instance, the sync
     * stores the set and answers ok. Passes on the base (reproduced by the probe in the r8 log); kept so the store stays independent of the vault.
     */
    @Test
    fun aSyncStoresAndAnswersOkWhenTheVaultCannotBeBuilt() {
        NativeWallet.installVaultForTest(null)
        val vaultless = VaultlessContext(dir)
        setAppContext(vaultless)
        try {
            assertTrue("the vault cannot be built in this context", runCatching { NativeWallet.vault(vaultless) }.isFailure)
            val out = ackWith(vaultless, cmd("pwaWalletSync", "phrase" to phraseA, "eoa" to eoaA, "trustedOrigin" to true, "seq" to seq++))
            assertTrue(out.toString(), out.optBoolean("ok"))
            assertEquals("$eoaA|plain|1", currentPointer())
        } finally {
            setAppContext(context)
        }
    }

    // ---- passcodeChange / passcodeDisable and passcodeProvision (verified in r8) ----

    /**
     * CHARACTERIZATION (verified): passcodeChange and passcodeDisable are named in the module's command list but are not in
     * BridgeCommandTable.DISPATCH and have no branch in the module dispatch; they answer unknown_command and write nothing.
     */
    @Test
    fun passcodeChangeAndDisableAnswerUnknownCommandAndWriteNothing() {
        for (name in listOf("passcodeChange", "passcodeDisable")) {
            val r = ack(cmd(name, "eoa" to eoaA, "passcode" to passcode))
            assertFalse(r.toString(), r.optBoolean("ok"))
            assertEquals(name, "unknown_command", r.optString("error"))
        }
        assertTrue("nothing is written", names().isEmpty())
    }

    /**
     * CHARACTERIZATION (verified): a second passcodeProvision for an account that already has a record answers already_set and leaves the
     * record bytes unchanged. Passes on the base (PasscodeDecisions refuses when hasOwnRecord).
     */
    @Test
    fun passcodeProvisionNeverOverwritesAnExistingAccountRecord() {
        val files = NativeTestFiles()
        val store = PasscodeRecordStore(files)
        val first = PasscodeCommandFlow.provision(phraseA, "51738642", eoaA, store, pointerEoa = null, files = files)
        assertTrue(first.toString(), first is PasscodeCommandFlow.Provision.Set)
        val before = store.read(eoaA) as PasscodeRecordStore.Read.Record
        val second = PasscodeCommandFlow.provision(phraseA, "73916254", eoaA, store, pointerEoa = null, files = files)
        assertEquals(PasscodeCodes.ALREADY_SET, (second as PasscodeCommandFlow.Provision.Fail).code)
        val after = store.read(eoaA) as PasscodeRecordStore.Read.Record
        assertArrayEquals("the salt is unchanged", before.salt, after.salt)
        assertArrayEquals("the record is unchanged", before.blob, after.blob)
    }

    // ---- decision 3 for the empty signal: its stale check stays (it discards private material; see the r8 report) ----

    /** CHARACTERIZATION: an older pwaEmptySignal after a sync is still stale_seq. r8 keeps this check and lists it as a question. */
    @Test
    fun anOlderEmptySignalAfterASyncIsStillStale() {
        assertTrue(syncPhrase(phraseA, eoaA).optBoolean("ok"))
        val r = ack(cmd("pwaEmptySignal", "trustedOrigin" to true, "seq" to 1L, "pwaState" to "explicit_empty"))
        assertFalse(r.toString(), r.optBoolean("ok"))
        assertEquals("stale_seq", r.optString("error"))
    }
}
