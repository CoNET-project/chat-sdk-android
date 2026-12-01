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
 * r9 (project decision 13, 2026-12-01): when a pwaWalletSync request carries a phrase and a cipher at the same time, only the cipher is
 * processed. The plaintext is not stored, not used (no session, no account, no answer, no log) and not echoed.
 *
 * These are characterization tests: the r8 cipher branch returns before the request's `phrase` is read, so they pass before and after the
 * r9 change, and the red count for decision 13 is 0 (reason in the r9 receipt). Synthetic phrases, accounts and passcodes only.
 */
class UiOwnedMnemonicR9Test {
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
    private var reqId = 1500
    private var seq = 95000L

    private class TestContext(private val dir: File) : ContextWrapper(null) {
        override fun getApplicationContext(): Context = this
        override fun getFilesDir(): File = dir
        override fun getCacheDir(): File = dir
        override fun getNoBackupFilesDir(): File = dir
    }

    @Before
    fun setUp() {
        dir = kotlin.io.path.createTempDirectory("r9-ui-owned").toFile()
        context = TestContext(dir)
        MainPoster.runner = { it.run() }
        setAppContext(context)
        restart()
        val vault = NativeWalletVault(NativeTestWrap(), AndroidVaultFiles(File(dir, "native_vault_v1").also { it.mkdirs() }))
        NativeWallet.installVaultForTest(vault)
        vault.state()
        check(LegacyStoreReport.reportLegacyStore(context, LegacyStoreReport.ABSENT) == "ok")
        android.util.Log.clear()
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

    private fun restart() {
        NativeSessionState.reset()
        MnemonicPreread.resetForTests()
    }

    private fun ack(body: JSONObject): JSONObject {
        val out = mutableListOf<JSONObject>()
        BeamioConetChatModule.handleCommand(context, body) { out.add(it) }
        return out.mapNotNull { it.optJSONObject("event") }.lastOrNull { it.optString("type") == "ack" } ?: error("no ack: $out")
    }

    private fun cmd(type: String, vararg kv: Pair<String, Any?>) = JSONObject().put("type", type).put("reqId", reqId++).also { b -> kv.forEach { b.put(it.first, it.second) } }

    private fun sync(vararg kv: Pair<String, Any?>) = ack(cmd("pwaWalletSync", *kv, "trustedOrigin" to true, "seq" to seq++))

    private fun envelopeJson(eoa: String, pass: String, phrase: String): JSONObject {
        val e = MnemonicCipherV3.seal(eoa, pass, phrase, MnemonicCipherV3.newSalt(), MnemonicCipherV3.newIv())
        return JSONObject().put("v", e.v).put("mode", e.mode).put("eoa", e.eoa).put("kdf", e.kdf).put("salt", e.saltB64).put("iv", e.ivB64).put("alg", e.alg).put("ct", e.ctB64)
    }

    private fun sets(): File = File(dir, MnemonicSetStore.DIRECTORY)
    private fun names(): List<String> = (sets().list() ?: emptyArray()).sorted()
    private fun currentPointer(): String = File(sets(), "current.v1").readText().trim()
    private fun plainFiles(eoa: String) = names().filter { it.startsWith("set.$eoa.plain.") }

    /** Nothing the SDK wrote under the context directory contains the phrase, in any form the store could hold it. */
    private fun assertPhraseNotOnDisk(phrase: String) {
        dir.walkTopDown().filter { it.isFile }.forEach { f ->
            assertFalse("the phrase is in ${f.name}", String(f.readBytes(), Charsets.ISO_8859_1).contains(phrase))
        }
    }

    // ---- decision 13: the cipher is stored, the plaintext is not ----

    @Test
    fun aCipherWithAPlaintextStoresOnlyTheCipherOnAnEmptyStore() {
        val r = sync("cipher" to JSONObject(envelopeJson(eoaA, passcode, phraseA).toString()), "phrase" to phraseB, "passcode" to passcode, "eoa" to eoaA)
        assertTrue(r.toString(), r.optBoolean("ok"))
        assertEquals("$eoaA|v3|1", currentPointer())
        assertTrue("no plaintext set is written for the request's phrase", plainFiles(eoaA).isEmpty() && plainFiles(eoaB).isEmpty())
        assertPhraseNotOnDisk(phraseB)
        assertPhraseNotOnDisk(phraseA)
    }

    @Test
    fun aCipherWithAPlaintextAndAWrongPasscodeDoesNotUseThePlaintext() {
        // the phrase is the account's own phrase: a session must still come only from a passcode that opens the cipher
        val r = sync("cipher" to JSONObject(envelopeJson(eoaA, passcode, phraseA).toString()), "phrase" to phraseA, "passcode" to wrongPasscode, "eoa" to eoaA)
        assertTrue(r.toString(), r.optBoolean("ok"))
        assertEquals(false, r.getJSONObject("result").getBoolean("decrypted"))
        assertFalse("the plaintext does not unlock the session", NativeSessionState.isReadyFor(eoaA))
        assertTrue("no plaintext set is written", plainFiles(eoaA).isEmpty())
        assertEquals("$eoaA|v3|1", currentPointer())
    }

    @Test
    fun aCipherWithAPlaintextLeavesAnExistingPlaintextSetByteForByte() {
        assertTrue(sync("phrase" to phraseA, "eoa" to eoaA).optBoolean("ok"))
        val plainBefore = plainFiles(eoaA).associateWith { File(sets(), it).readBytes() }
        assertEquals(1, plainBefore.size)
        val r = sync("cipher" to JSONObject(envelopeJson(eoaA, passcode, phraseA).toString()), "phrase" to phraseB, "passcode" to passcode, "eoa" to eoaA)
        assertTrue(r.toString(), r.optBoolean("ok"))
        assertEquals("$eoaA|v3|1", currentPointer())
        assertEquals("the stored plaintext is not replaced or added to", plainBefore.keys.toList(), plainFiles(eoaA))
        plainBefore.forEach { (name, bytes) -> assertTrue("$name is byte-identical", File(sets(), name).readBytes().contentEquals(bytes)) }
    }

    @Test
    fun aCipherWithAPlaintextAndNoAccountStoresNeitherKind() {
        // the envelope names no account and the request names none: nothing can be stored under an account (bad_request), and the plaintext is not stored
        val noEoa = JSONObject(envelopeA.toString()).also { it.remove("eoa") }
        val r = sync("cipher" to noEoa, "phrase" to phraseB)
        assertFalse(r.toString(), r.optBoolean("ok"))
        assertEquals("bad_request", r.optString("error"))
        assertTrue("nothing is written", names().isEmpty())
    }

    @Test
    fun aNonObjectCipherWithAPlaintextStoresNothing() {
        val r = sync("cipher" to "not an object", "phrase" to phraseA, "eoa" to eoaA)
        assertFalse(r.toString(), r.optBoolean("ok"))
        assertEquals("bad_request", r.optString("error"))
        assertTrue("the plaintext is not stored when the cipher is refused", names().isEmpty())
    }

    @Test
    fun aCipherWithAPlaintextNeverEchoesThePhraseOrLogsIt() {
        val r = sync("cipher" to JSONObject(envelopeJson(eoaA, passcode, phraseA).toString()), "phrase" to phraseB, "passcode" to passcode, "eoa" to eoaA)
        assertTrue(r.toString(), r.optBoolean("ok"))
        assertFalse("the answer carries no phrase", r.toString().contains(phraseB))
        val lines = android.util.Log.captured()
        for (l in lines) assertFalse("a log line carries the phrase: ${l.take(80)}", l.contains(phraseB) || l.contains("abandon abandon"))
    }

    @Test
    fun aCipherWithAPlaintextAfterARestartIsAnsweredFromTheCipherOnly() {
        assertTrue(sync("cipher" to JSONObject(envelopeJson(eoaA, passcode, phraseA).toString()), "phrase" to phraseB, "passcode" to passcode, "eoa" to eoaA).optBoolean("ok"))
        restart()
        val store = MnemonicSetStore(sets())
        val p = NativeSyncAck.prereadStorePayload(7, JSONObject().put("type", "nativeMnemonicPreread").put("reqId", 7).put("trustedOrigin", true).put("seq", 99999L)) { store.current() }
        assertTrue(p.toString(), p.optBoolean("ok"))
        val result = p.getJSONObject("result")
        assertTrue("the pre-read answers from the cipher", result.has("cipher"))
        assertFalse("the pre-read carries no mnemonic", result.has("mnemonic"))
        assertFalse("no session from the plaintext after a restart", NativeSessionState.isReadyFor(eoaB))
    }
}
