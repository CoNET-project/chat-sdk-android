package network.conet.chat.nativekey

import android.content.Context
import android.content.ContextWrapper
import java.io.File
import network.conet.chat.BeamioConetChatModule
import network.conet.chat.MainPoster
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

/**
 * r10 (review 2026-12-01, Android SDK items 1, 2; dispatch decision 27):
 *  - a plaintext branch with no usable phrase (missing, not a string, blank) answers bad_request and writes nothing (review item 1, iOS testD9C);
 *  - the pre-read has no vault lock branch: a locked vault answers from its own reads, as an unlocked one does (decision 27, iOS NP-21/NP-22).
 * A cipher that is JSON null answers bad_request and writes nothing (review item 2: a characterization, the behaviour does not change).
 *
 * Synthetic phrases, accounts and passcodes only.
 */
class UiOwnedMnemonicR10Test {
    private val phraseB = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
    private val eoaB: String = checkNotNull(WalletAddress.fromPrivateKey(checkNotNull(MnemonicDerivation.deriveKey(phraseB)))).lowercase()
    private val vec = JSONObject(javaClass.getResource("/vectors/mnemonic-cipher-format.v3.json")!!.readText())
    private val inputs = vec.getJSONObject("syntheticInputs")
    private val phraseA = inputs.getString("phrase")
    private val eoaA = inputs.getString("eoa").lowercase()
    private lateinit var context: Context
    private lateinit var dir: File
    private var reqId = 1700
    private var seq = 96000L

    private class TestContext(private val dir: File) : ContextWrapper(null) {
        override fun getApplicationContext(): Context = this
        override fun getFilesDir(): File = dir
        override fun getCacheDir(): File = dir
        override fun getNoBackupFilesDir(): File = dir
    }

    @Before
    fun setUp() {
        dir = kotlin.io.path.createTempDirectory("r10-ui-owned").toFile()
        context = TestContext(dir)
        MainPoster.runner = { it.run() }
        setAppContext(context)
        NativeSessionState.reset()
        MnemonicPreread.resetForTests()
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
        setAppContext(context)
    }

    private fun setAppContext(c: Context) {
        BeamioConetChatModule::class.java.getDeclaredField("appContext").apply { isAccessible = true }.set(BeamioConetChatModule, c)
    }

    private fun ack(body: JSONObject): JSONObject {
        val out = mutableListOf<JSONObject>()
        BeamioConetChatModule.handleCommand(context, body) { out.add(it) }
        return out.mapNotNull { it.optJSONObject("event") }.lastOrNull { it.optString("type") == "ack" } ?: error("no ack: $out")
    }

    private fun cmd(type: String, vararg kv: Pair<String, Any?>) = JSONObject().put("type", type).put("reqId", reqId++).also { b -> kv.forEach { b.put(it.first, it.second) } }

    private fun sync(vararg kv: Pair<String, Any?>) = ack(cmd("pwaWalletSync", *kv, "trustedOrigin" to true, "seq" to seq++))

    private fun sets(): File = File(dir, MnemonicSetStore.DIRECTORY)
    private fun names(): List<String> = (sets().list() ?: emptyArray()).sorted()
    private fun currentPointer(): String = File(sets(), "current.v1").readText().trim()

    private fun stateName(s: NativeWalletVault.State): String = when (s) {
        is NativeWalletVault.State.NoKey -> "NoKey"
        is NativeWalletVault.State.Ready -> "Ready(${s.eoa})"
        is NativeWalletVault.State.Locked -> "Locked(${s.reason})"
    }

    /** A vault holding [phrase] with its key record removed: the residue, a locked vault whose phrase reads (phrase_only). */
    private fun residueVault(wrap: NativeTestWrap, phrase: String, eoa: String): Pair<NativeWalletVault, NativeTestFiles> {
        val files = NativeTestFiles()
        val key = checkNotNull(MnemonicDerivation.deriveKey(phrase))
        assertEquals(NativeWalletVault.Import.OK, NativeWalletVault(wrap, files).importMnemonicKey(eoa, key, phrase))
        files.map.remove(NativeWalletVault.REC)
        return NativeWalletVault(wrap, files) to files
    }

    // ---- review item 1: a plaintext branch needs a phrase; without one nothing is written ----

    @Test
    fun aPlainBranchWithoutAPhraseIsBadRequestAndWritesNothing() {
        val r = sync("eoa" to eoaA)
        assertFalse(r.toString(), r.optBoolean("ok"))
        assertEquals(r.toString(), "bad_request", r.optString("error"))
        assertTrue("nothing is written", names().isEmpty())
    }

    @Test
    fun aPlainBranchWithABlankPhraseDoesNotMoveTheCurrentAccount() {
        assertTrue(sync("phrase" to phraseA, "eoa" to eoaA).optBoolean("ok"))
        val before = names()
        val pointer = currentPointer()
        val r = sync("phrase" to "   ", "eoa" to eoaB)
        assertFalse(r.toString(), r.optBoolean("ok"))
        assertEquals(r.toString(), "bad_request", r.optString("error"))
        assertEquals("no empty version is written", before, names())
        assertEquals("the current account is not moved", pointer, currentPointer())
    }

    @Test
    fun aPlainBranchWithANonStringPhraseIsBadRequestAndWritesNothing() {
        val r = sync("phrase" to 123456, "eoa" to eoaA)
        assertFalse(r.toString(), r.optBoolean("ok"))
        assertEquals(r.toString(), "bad_request", r.optString("error"))
        assertTrue("the number is not stored as text", names().isEmpty())
    }

    /** CHARACTERIZATION (review item 2): a JSON null cipher is a cipher branch that answers bad_request; the plaintext beside it is not stored. */
    @Test
    fun aNullCipherWithAPhraseIsBadRequestAndWritesNothing() {
        val r = sync("cipher" to JSONObject.NULL, "phrase" to phraseA, "eoa" to eoaA)
        assertFalse(r.toString(), r.optBoolean("ok"))
        assertEquals(r.toString(), "bad_request", r.optString("error"))
        assertTrue("nothing is written", names().isEmpty())
    }

    // ---- decision 27: the pre-read has no vault lock branch ----

    /** NP-21 analogue: an absent store and a locked vault whose phrase reads: ok with the phrase and its account (as NP-21 for the store). */
    @Test
    fun aPreReadWithAnAbsentStoreAndALockedVaultWithAReadablePhraseAnswersTheVaultPhrase() {
        val (vault, _) = residueVault(NativeTestWrap(), phraseB, eoaB)
        val state = vault.state()
        assertTrue("the fixture is locked: ${stateName(state)}", state is NativeWalletVault.State.Locked)
        NativeWallet.installVaultForTest(vault)
        val r = ack(cmd("nativeMnemonicPreread", "trustedOrigin" to true, "seq" to 99999L))
        assertTrue(r.toString(), r.optBoolean("ok"))
        val result = r.getJSONObject("result")
        assertEquals(r.toString(), "ok", result.getString("code"))
        assertEquals(phraseB, result.getString("mnemonic"))
        assertEquals(eoaB, result.getString("eoa"))
    }

    /**
     * CHARACTERIZATION (NoKey): an absent store and a vault with no key record answer confirmed_missing. A locked vault with an empty read has no
     * reachable state of its own in this build: an empty read is the NoKey shape (the residue shape reports NoKey, verdict MISSING), so the NP-22
     * analogue is recorded here instead of a red test.
     */
    @Test
    fun aPreReadWithAnAbsentStoreAndNoKeyIsConfirmedMissing() {
        NativeWallet.installVaultForTest(NativeWalletVault(NativeTestWrap(), NativeTestFiles()))
        val r = ack(cmd("nativeMnemonicPreread", "trustedOrigin" to true, "seq" to 99999L))
        assertTrue(r.toString(), r.optBoolean("ok"))
        assertEquals(r.toString(), "confirmed_missing", r.getJSONObject("result").getString("code"))
    }

    /**
     * CHARACTERIZATION (locked, unknown verdict): an absent store and a locked vault whose key record and marker are present but whose phrase item is
     * missing (marker_mismatch, verdict unknown) answer read_error: a lock does not turn an unknown read into absent.
     */
    @Test
    fun aPreReadWithAnAbsentStoreAndALockedVaultWithAnUnknownVerdictIsReadError() {
        val wrap = NativeTestWrap()
        val files = NativeTestFiles()
        val key = checkNotNull(MnemonicDerivation.deriveKey(phraseB))
        assertEquals(NativeWalletVault.Import.OK, NativeWalletVault(wrap, files).importMnemonicKey(eoaB, key, phraseB))
        files.map.remove(NativeWalletVault.MNEM)
        val vault = NativeWalletVault(wrap, files)
        val state = vault.state()
        assertTrue("the fixture is locked: ${stateName(state)}", state is NativeWalletVault.State.Locked)
        NativeWallet.installVaultForTest(vault)
        val r = ack(cmd("nativeMnemonicPreread", "trustedOrigin" to true, "seq" to 99999L))
        assertTrue(r.toString(), r.optBoolean("ok"))
        assertEquals(r.toString(), "read_error", r.getJSONObject("result").getString("code"))
    }

    /** CHARACTERIZATION: a locked vault whose phrase item is unreadable is read_error, never confirmed_missing and never a phrase. */
    @Test
    fun aPreReadWithAnAbsentStoreAndALockedVaultWithAnUnreadablePhraseIsReadError() {
        val wrap = NativeTestWrap()
        val (_, files) = residueVault(wrap, phraseB, eoaB)
        files.map[NativeWalletVault.MNEM] = "not a phrase record".toByteArray()
        val locked = NativeWalletVault(wrap, files)
        NativeWallet.installVaultForTest(locked)
        val r = ack(cmd("nativeMnemonicPreread", "trustedOrigin" to true, "seq" to 99999L))
        assertTrue(r.toString(), r.optBoolean("ok"))
        assertEquals(r.toString(), "read_error", r.getJSONObject("result").getString("code"))
        assertFalse(r.toString().contains(phraseB))
    }
}
