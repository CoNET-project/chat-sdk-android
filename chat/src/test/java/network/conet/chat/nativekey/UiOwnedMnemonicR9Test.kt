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
 * A pwaWalletSync request that carries a phrase and a cipher at the same time is refused as bad_request, and both are refused alike (Peter 裁定（J429）).
 * It is refused before anything is read or written: nothing is stored, the current pointer does not move, no session is made, and the phrase is
 * not echoed or logged. Synthetic phrases, accounts and passcodes only.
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

    /** The refusal of a request that carries a cipher and a phrase: bad_request, and the answer carries no phrase. */
    private fun assertBadRequest(r: JSONObject) {
        assertFalse(r.toString(), r.optBoolean("ok"))
        assertEquals("bad_request", r.optString("error"))
        assertFalse("the answer carries no phrase", r.toString().contains(phraseB))
    }

    // ---- a cipher and a phrase in one request: bad_request, and nothing changes ----

    @Test
    fun aCipherWithAPlaintextIsRefusedAsBadRequestOnAnEmptyStore() {
        val r = sync("cipher" to JSONObject(envelopeJson(eoaA, passcode, phraseA).toString()), "phrase" to phraseB, "passcode" to passcode, "eoa" to eoaA)
        assertBadRequest(r)
        assertTrue("nothing is written", names().isEmpty())
        assertFalse("no current pointer is written", File(sets(), "current.v1").exists())
        assertFalse("no session is made", NativeSessionState.isReadyFor(eoaA) || NativeSessionState.isReadyFor(eoaB))
        assertPhraseNotOnDisk(phraseB)
        assertPhraseNotOnDisk(phraseA)
    }

    @Test
    fun aCipherWithAPlaintextIsRefusedAsBadRequestEvenWithAWrongPasscode() {
        // the shape is checked first: a wrong passcode gives no unlock_failed, and the phrase neither unlocks nor stores anything
        val r = sync("cipher" to JSONObject(envelopeJson(eoaA, passcode, phraseA).toString()), "phrase" to phraseA, "passcode" to wrongPasscode, "eoa" to eoaA)
        assertBadRequest(r)
        assertTrue("nothing is written", names().isEmpty())
        assertFalse("no session is made from the plaintext", NativeSessionState.isReadyFor(eoaA))
    }

    @Test
    fun aCipherWithAPlaintextIsRefusedAndAnExistingSetStaysByteForByte() {
        assertTrue(sync("phrase" to phraseA, "eoa" to eoaA).optBoolean("ok"))
        val namesBefore = names()
        val pointerBefore = currentPointer()
        val plainBefore = plainFiles(eoaA).associateWith { File(sets(), it).readBytes() }
        assertEquals(1, plainBefore.size)
        val r = sync("cipher" to JSONObject(envelopeJson(eoaA, passcode, phraseA).toString()), "phrase" to phraseB, "passcode" to passcode, "eoa" to eoaA)
        assertBadRequest(r)
        assertEquals("no set is added or removed", namesBefore, names())
        assertEquals("the current pointer does not move", pointerBefore, currentPointer())
        plainBefore.forEach { (name, bytes) -> assertTrue("$name is byte-identical", File(sets(), name).readBytes().contentEquals(bytes)) }
        assertTrue("the session of the existing account is unchanged", NativeSessionState.isReadyFor(eoaA))
        assertFalse(NativeSessionState.isReadyFor(eoaB))
    }

    @Test
    fun aCipherWithAPlaintextIsRefusedAndNeverEchoesThePhraseOrLogsIt() {
        val r = sync("cipher" to JSONObject(envelopeJson(eoaA, passcode, phraseA).toString()), "phrase" to phraseB, "passcode" to passcode, "eoa" to eoaA)
        assertBadRequest(r)
        val lines = android.util.Log.captured()
        for (l in lines) assertFalse("a log line carries the phrase: ${l.take(80)}", l.contains(phraseB) || l.contains("abandon abandon"))
    }

    @Test
    fun aCipherWithAPlaintextIsRefusedAndNothingIsStoredAfterARestart() {
        val r = sync("cipher" to JSONObject(envelopeJson(eoaA, passcode, phraseA).toString()), "phrase" to phraseB, "passcode" to passcode, "eoa" to eoaA)
        assertBadRequest(r)
        restart()
        assertTrue("nothing is stored after a restart", names().isEmpty())
        assertFalse("no session after a restart", NativeSessionState.isReadyFor(eoaA) || NativeSessionState.isReadyFor(eoaB))
    }

    @Test
    fun aNonObjectCipherWithAPlaintextStoresNothing() {
        val r = sync("cipher" to "not an object", "phrase" to phraseA, "eoa" to eoaA)
        assertFalse(r.toString(), r.optBoolean("ok"))
        assertEquals("bad_request", r.optString("error"))
        assertTrue("the plaintext is not stored when the cipher is refused", names().isEmpty())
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
}
