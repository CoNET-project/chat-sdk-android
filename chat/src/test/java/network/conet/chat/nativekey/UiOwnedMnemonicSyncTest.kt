package network.conet.chat.nativekey

import android.content.Context
import android.content.ContextWrapper
import java.io.File
import java.security.MessageDigest
import network.conet.chat.BeamioConetChatModule
import network.conet.chat.MainPoster
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

/**
 * r7 (owner decisions 2026-12-01, DECISIONS-owner-sdk-20261201 items 1–8): the UI owns the mnemonic and its passcode.
 * The shell accepts what the UI sends and keeps it as the current account; it does not check passcodes, does not refuse on the
 * state of the store, does not refuse on the sequence, and does not keep a passcode. Old records stay on disk.
 *
 * Synthetic phrases, accounts and passcodes only (the shared test vector). Each test is one simulated process (restart() keeps the files).
 */
class UiOwnedMnemonicSyncTest {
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
    private var reqId = 900
    private var seq = 50000L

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
        dir = kotlin.io.path.createTempDirectory("r7-ui-owned").toFile()
        context = TestContext(dir)
        MainPoster.runner = { it.run() }
        setAppContext(context)
        restart()
        val vault = NativeWalletVault(NativeTestWrap(), AndroidVaultFiles(File(dir, "native_vault_v1").also { it.mkdirs() }))
        NativeWallet.installVaultForTest(vault)
        vault.state()
        check(LegacyStoreReport.reportLegacyStore(context, LegacyStoreReport.ABSENT) == "ok")
    }

    @After
    fun tearDown() {
        MainPoster.runner = null
        NativeSessionState.reset()
        NativeWallet.installVaultForTest(null)
        MnemonicPreread.resetForTests()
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

    /** A sync with an explicit sequence number (the owner decision: the sequence is correlation only, it is never a reason to refuse). */
    private fun syncAt(sequence: Long, vararg kv: Pair<String, Any?>) = ack(cmd("pwaWalletSync", *kv, "trustedOrigin" to true, "seq" to sequence))

    private fun cipherOf(env: JSONObject) = JSONObject(env.toString())

    private fun syncCipher(env: JSONObject = envelopeA, passcode: String? = null, eoa: String? = null): JSONObject {
        val kv = arrayListOf<Pair<String, Any?>>("cipher" to cipherOf(env))
        if (eoa != null) kv.add("eoa" to eoa)
        if (passcode != null) kv.add("passcode" to passcode)
        return sync(*kv.toTypedArray())
    }

    private fun syncPhrase(phrase: String, eoa: String) = sync("phrase" to phrase, "eoa" to eoa)

    private fun envelopeJson(eoa: String, pass: String, phrase: String): JSONObject {
        val e = MnemonicCipherV3.seal(eoa, pass, phrase, MnemonicCipherV3.newSalt(), MnemonicCipherV3.newIv())
        return JSONObject().put("v", e.v).put("mode", e.mode).put("eoa", e.eoa).put("kdf", e.kdf).put("salt", e.saltB64).put("iv", e.ivB64).put("alg", e.alg).put("ct", e.ctB64)
    }

    private fun envelopeB(): JSONObject = envelopeJson(eoaB, passcode, phraseB)

    private fun sets(): File = File(dir, MnemonicSetStore.DIRECTORY)
    private fun names(): List<String> = (sets().list() ?: emptyArray()).sorted()
    private fun currentPointer(): String = File(sets(), "current.v1").readText().trim()
    private fun hasPlainSet(eoa: String) = names().any { it.startsWith("set.$eoa.plain.") }
    private fun hasV3Set(eoa: String) = names().any { it.startsWith("set.$eoa.v3.") }
    private fun fileBytes(name: String): ByteArray = File(sets(), name).readBytes()

    /** Every file written under the context directory, by relative path and content digest. */
    private fun snapshot(): Map<String, String> {
        val out = linkedMapOf<String, String>()
        dir.walkTopDown().filter { it.isFile }.forEach { f ->
            val md = MessageDigest.getInstance("SHA-256").digest(f.readBytes())
            out[f.relativeTo(dir).path] = md.joinToString("") { "%02x".format(it) }
        }
        return out
    }

    /** The closed answer of a sync (SPEC-v2 §2): "ok" when it was written (the label is in result.sync), otherwise the error code. */
    private fun code(r: JSONObject): String = if (r.optBoolean("ok")) "ok" else r.optString("error")

    /** Nothing the SDK wrote under the context directory contains the passcode (standalone) or a phrase. */
    private fun assertNoSecretOnDisk(vararg phrases: String, passcodes: List<String> = listOf(passcode, wrongPasscode)) {
        dir.walkTopDown().filter { it.isFile }.forEach { f ->
            val text = String(f.readBytes(), Charsets.ISO_8859_1)
            for (p in passcodes) {
                val standalone = Regex("(?<![A-Za-z0-9+/=])" + Regex.escape(p) + "(?![A-Za-z0-9+/=])")
                assertFalse("the passcode is in ${f.name}", standalone.containsMatchIn(text))
            }
            for (p in phrases) assertFalse("a phrase is in ${f.name}", text.contains(p))
        }
    }

    // ---- decision 1, 5: a plain phrase is saved as the current account; the session is ready (preheated) ----

    @Test
    fun plainWithAnEmptyStoreIsSavedCurrentAndTheSessionIsReady() {
        val r = syncPhrase(phraseA, eoaA)
        assertTrue(r.toString(), r.optBoolean("ok"))
        assertEquals("updated", r.getJSONObject("result").getString("sync"))
        assertEquals("$eoaA|plain|1", currentPointer())
        assertTrue("the session of the synced account is ready without an init", NativeSessionState.isReadyFor(eoaA))
    }

    @Test
    fun plainArrivingForAnAccountWithAV3CurrentIsSavedAsPlainAndCurrentKeepingTheV3() {
        assertEquals("ok", code(syncCipher(envelopeA, passcode)))
        val v3Before = names().filter { it.startsWith("set.$eoaA.v3.") }.associateWith { fileBytes(it) }
        val r = syncPhrase(phraseA, eoaA)
        assertTrue(r.toString(), r.optBoolean("ok"))
        assertEquals("the plain set is written", true, hasPlainSet(eoaA))
        assertEquals("$eoaA|plain|1", currentPointer())
        v3Before.forEach { (n, b) -> assertTrue("the v3 record $n is kept byte for byte", fileBytes(n).contentEquals(b)) }
        assertTrue("the session is ready", NativeSessionState.isReadyFor(eoaA))
    }

    @Test
    fun plainArrivingForAnAccountWhoseV3IsSavedButNotCurrentBecomesCurrent() {
        assertEquals("ok", code(syncCipher(envelopeA, passcode)))
        assertEquals("ok", code(syncCipher(envelopeB(), passcode, eoaB)))
        assertTrue(currentPointer().startsWith("$eoaB|v3|"))
        val r = syncPhrase(phraseA, eoaA)
        assertTrue(r.toString(), r.optBoolean("ok"))
        assertEquals("$eoaA|plain|1", currentPointer())
        assertTrue("the v3 of A is kept", hasV3Set(eoaA))
        assertTrue("the v3 of B is kept", hasV3Set(eoaB))
    }

    @Test
    fun theSamePlainTwiceIsIdempotentAndAddsNoFile() {
        assertTrue(syncPhrase(phraseA, eoaA).optBoolean("ok"))
        val before = names()
        val r = syncPhrase(phraseA, eoaA)
        assertTrue(r.toString(), r.optBoolean("ok"))
        assertEquals("idempotent", r.getJSONObject("result").getString("sync"))
        assertEquals(before, names())
        assertTrue(NativeSessionState.isReadyFor(eoaA))
    }

    @Test
    fun aPlainTextThatDiffersFromTheStoredOneWritesANewVersionAndKeepsTheOld() {
        assertTrue(syncPhrase(phraseA, eoaA).optBoolean("ok"))
        // a stored set whose text is not the canonical phrase (a damaged or non-canonical copy of the same key)
        val old = File(sets(), "set.$eoaA.plain.1.v1")
        old.writeText("$phraseA ", Charsets.UTF_8)
        val oldBytes = old.readBytes()
        val r = syncPhrase(phraseA, eoaA)
        assertTrue(r.toString(), r.optBoolean("ok"))
        assertEquals("$eoaA|plain|2", currentPointer())
        assertTrue("the old version is kept byte for byte", old.readBytes().contentEquals(oldBytes))
        assertEquals(phraseA, fileBytes("set.$eoaA.plain.2.v1").toString(Charsets.UTF_8))
    }

    // ---- decision 1, 2, 6, 8: a cipher is saved and made current with or without a passcode; the passcode is never kept ----

    @Test
    fun cipherWithThePasscodeIsStoredAndTheSessionIsReady() {
        val r = syncCipher(envelopeA, passcode)
        assertTrue(r.toString(), r.optBoolean("ok"))
        assertEquals("ok", code(r))
        assertEquals("updated", r.getJSONObject("result").getString("sync"))
        assertEquals("$eoaA|v3|1", currentPointer())
        assertTrue(NativeSessionState.isReadyFor(eoaA))
        assertNoSecretOnDisk(phraseA)
    }

    /** SPEC-v2 A3: a wrong passcode is refused as unlock_failed; nothing is stored, the current set does not exist, and no session is made. */
    @Test
    fun cipherWithAWrongPasscodeIsRefusedAsUnlockFailedAndWritesNothing() {
        val r = syncCipher(envelopeA, wrongPasscode)
        assertFalse(r.toString(), r.optBoolean("ok"))
        assertEquals("unlock_failed", code(r))
        assertTrue("nothing is written", names().isEmpty())
        assertFalse("no session without the passcode that opens it", NativeSessionState.isReadyFor(eoaA))
        assertNoSecretOnDisk(phraseA)
    }

    @Test
    fun cipherWithDifferentBytesIsStoredAsANewVersionAndCurrent() {
        assertEquals("ok", code(syncCipher(envelopeA, passcode)))
        val first = fileBytes("set.$eoaA.v3.1.v1")
        val other = envelopeJson(eoaA, passcode, phraseA) // the same account, another salt and iv: the UI re-sealed it
        val r = syncCipher(other, passcode)
        assertTrue(r.toString(), r.optBoolean("ok"))
        assertEquals("ok", code(r))
        assertEquals("$eoaA|v3|2", currentPointer())
        assertTrue("the earlier version is kept", fileBytes("set.$eoaA.v3.1.v1").contentEquals(first))
    }

    @Test
    fun cipherIdenticalToAStoredVersionMovesOnlyThePointer() {
        assertEquals("ok", code(syncCipher(envelopeA, passcode)))
        assertEquals("ok", code(syncCipher(envelopeB(), passcode, eoaB)))
        val before = names()
        val r = syncCipher(envelopeA, passcode)
        assertTrue(r.toString(), r.optBoolean("ok"))
        assertEquals("$eoaA|v3|1", currentPointer())
        assertEquals("no version is added", before, names())
    }

    @Test
    fun aResealWithThePasscodeWritesANewVersion() {
        assertEquals("ok", code(syncCipher(envelopeA, passcode)))
        val reseal = envelopeJson(eoaA, passcode, phraseA)
        val r = syncCipher(reseal, passcode)
        assertTrue(r.toString(), r.optBoolean("ok"))
        assertEquals("updated", r.getJSONObject("result").getString("sync"))
        assertEquals("$eoaA|v3|2", currentPointer())
    }

    // ---- decision 3: a sequence is correlation only; an older one is accepted ----

    @Test
    fun anOlderSequenceIsAcceptedAndTheWriteApplies() {
        assertTrue(syncAt(100L, "phrase" to phraseA, "eoa" to eoaA).optBoolean("ok"))
        val r = syncAt(5L, "phrase" to phraseB, "eoa" to eoaB)
        assertTrue("an older sequence is not refused: $r", r.optBoolean("ok"))
        assertEquals("$eoaB|plain|1", currentPointer())
    }

    // ---- decision 4: the state of the stored record never refuses a write ----

    @Test
    fun anUnreadablePointerIsReplacedByAWrite() {
        assertTrue(syncPhrase(phraseA, eoaA).optBoolean("ok"))
        File(sets(), "current.v1").writeText("garbage", Charsets.UTF_8)
        val r = syncPhrase(phraseA, eoaA)
        assertTrue(r.toString(), r.optBoolean("ok"))
        assertEquals("$eoaA|plain|1", currentPointer())
    }

    @Test
    fun aMissingPointerIsRepairedByAWrite() {
        assertTrue(syncPhrase(phraseA, eoaA).optBoolean("ok"))
        assertTrue(File(sets(), "current.v1").delete())
        val r = syncPhrase(phraseA, eoaA)
        assertTrue(r.toString(), r.optBoolean("ok"))
        assertEquals("$eoaA|plain|1", currentPointer())
    }

    @Test
    fun aPlainWriteReleasesTheIdentityClearedMarkerAndBecomesCurrent() {
        assertTrue(syncPhrase(phraseA, eoaA).optBoolean("ok"))
        assertTrue(MnemonicSetStore(sets()).markIdentityCleared())
        val r = syncPhrase(phraseA, eoaA)
        assertTrue(r.toString(), r.optBoolean("ok"))
        assertFalse(File(sets(), MnemonicSetStore.IDENTITY_CLEARED).exists())
        assertEquals("$eoaA|plain|1", currentPointer())
    }

    // ---- decision 4 (write-side): the vault is not needed to write the store ----

    @Test
    fun aVaultConstructionFailureDoesNotBlockTheStoreWrite() {
        NativeWallet.installVaultForTest(null)
        val vaultless = VaultlessContext(dir)
        setAppContext(vaultless)
        try {
            // the precondition of the case: the vault cannot be built in this context
            assertTrue("the vault must be unbuildable here", runCatching { NativeWallet.vault(vaultless) }.isFailure)
            val out = ackWith(vaultless, cmd("pwaWalletSync", "phrase" to phraseA, "eoa" to eoaA, "trustedOrigin" to true, "seq" to seq++))
            assertTrue(out.toString(), out.optBoolean("ok"))
            assertEquals("$eoaA|plain|1", currentPointer())
        } finally {
            setAppContext(context)
        }
    }

    // ---- decision 7: the sync deletes no existing record ----

    @Test
    fun aSyncNeverDeletesOrRewritesAnExistingSetFile() {
        assertEquals("ok", code(syncCipher(envelopeA, passcode)))
        assertTrue(syncPhrase(phraseA, eoaA).optBoolean("ok"))
        assertEquals("ok", code(syncCipher(envelopeB(), passcode, eoaB)))
        val before = snapshot().filterKeys { it.contains("/set.") }
        assertTrue(syncPhrase(phraseA, eoaA).optBoolean("ok"))
        assertEquals("ok", code(syncCipher(envelopeA, passcode)))
        val after = snapshot().filterKeys { it.contains("/set.") }
        before.forEach { (k, v) -> assertEquals("set file $k is unchanged", v, after[k]) }
    }

    // ---- decision 8: a read with a passcode record returns only the ciphertext ----

    @Test
    fun theReadAfterACipherWithThePasscodeReturnsTheCipherOnly() {
        assertEquals("ok", code(syncCipher(envelopeA, passcode)))
        val r = ack(cmd("nativeMnemonicPreread", "trustedOrigin" to true, "seq" to seq++))
        val result = r.getJSONObject("result")
        assertEquals("ok", result.getString("code"))
        assertNotNull(result.optJSONObject("cipher"))
        assertNull(result.opt("mnemonic"))
    }

    // ---- the store itself (no shell) ----

    @Test
    fun theStoreStagesAPlainSetEvenWhenAV3IsSavedForTheSameAccount() {
        assertEquals("ok", code(syncCipher(envelopeA, passcode)))
        val store = MnemonicSetStore(sets())
        val stage = store.stagePlain(eoaA, phraseA)
        assertTrue("the store stages the plain set (a refusal is not allowed): $stage", stage is MnemonicSetStore.Stage.Ready)
        assertEquals(MnemonicSetStore.Commit.OK, (stage as MnemonicSetStore.Stage.Ready).staged.commitOutcome())
        assertTrue(hasPlainSet(eoaA))
        assertEquals("$eoaA|plain|1", currentPointer())
        assertTrue("the v3 set is kept", hasV3Set(eoaA))
    }

    @Test
    fun theStoreStagesANewVersionWhenTheStoredPlainTextDiffers() {
        assertTrue(syncPhrase(phraseA, eoaA).optBoolean("ok"))
        File(sets(), "set.$eoaA.plain.1.v1").writeText("$phraseA ", Charsets.UTF_8)
        val stage = MnemonicSetStore(sets()).stagePlain(eoaA, phraseA)
        assertTrue("a different stored text is a new version, not a refusal: $stage", stage is MnemonicSetStore.Stage.Ready)
        assertTrue((stage as MnemonicSetStore.Stage.Ready).staged.isNew)
        assertEquals(MnemonicSetStore.Commit.OK, stage.staged.commitOutcome())
        assertEquals("$eoaA|plain|2", currentPointer())
    }
}
