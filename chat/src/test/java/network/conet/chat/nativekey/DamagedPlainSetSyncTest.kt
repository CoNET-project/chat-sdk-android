package network.conet.chat.nativekey

import android.content.Context
import android.content.ContextWrapper
import java.io.File
import network.conet.chat.BeamioConetChatModule
import network.conet.chat.MainPoster
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

/**
 * A damaged plain set does not refuse a valid phrase: the page sync writes the phrase as the current set, the damaged bytes are kept (readable),
 * and the new set is usable. Driven through the real entries ([BeamioConetChatModule.handleCommand]) on the store files of a temporary directory.
 */
class DamagedPlainSetSyncTest {
    private val phraseA = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
    private val phraseB = "legal winner thank year wave sausage worth useful legal winner thank yellow"
    private val eoaA: String = checkNotNull(WalletAddress.fromPrivateKey(checkNotNull(MnemonicDerivation.deriveKey(phraseA)))).lowercase()
    private val eoaB: String = checkNotNull(WalletAddress.fromPrivateKey(checkNotNull(MnemonicDerivation.deriveKey(phraseB)))).lowercase()
    private lateinit var context: Context
    private lateinit var dir: File
    private var reqId = 800
    private var seq = 9800L

    private class TestContext(private val dir: File) : ContextWrapper(null) {
        override fun getApplicationContext(): Context = this
        override fun getFilesDir(): File = dir
        override fun getCacheDir(): File = dir
        override fun getNoBackupFilesDir(): File = dir
    }

    @Before
    fun setUp() {
        dir = kotlin.io.path.createTempDirectory("damaged-plain-set").toFile()
        context = TestContext(dir)
        MainPoster.runner = { it.run() }
        BeamioConetChatModule::class.java.getDeclaredField("appContext").apply { isAccessible = true }.set(BeamioConetChatModule, context)
        MnemonicPreread.resetForTests()
        NativeSessionState.reset()
        val vault = NativeWalletVault(NativeTestWrap(), AndroidVaultFiles(File(dir, "native_vault_v1").also { it.mkdirs() }))
        NativeWallet.installVaultForTest(vault)
        vault.state()
        NativeWallet.migrateLegacy(context)
        for (i in 0 until 100) {
            if (NativeWallet.isLegacyWalletAdoptionSettled() && !NativeWallet.isLegacyWalletAdoptionInFlight()) break
            Thread.sleep(50)
        }
        check(NativeWallet.isLegacyWalletAdoptionSettled())
        check(LegacyStoreReport.reportLegacyStore(context, LegacyStoreReport.ABSENT) == "ok")
    }

    @After
    fun tearDown() {
        MainPoster.runner = null
        NativeSessionState.reset()
        NativeWallet.installVaultForTest(null)
        MnemonicPreread.resetForTests()
        dir.deleteRecursively()
    }

    private fun cmd(type: String, vararg kv: Pair<String, Any?>) = JSONObject().put("type", type).put("reqId", reqId++).also { b -> kv.forEach { b.put(it.first, it.second) } }

    private fun ack(body: JSONObject): JSONObject {
        val out = mutableListOf<JSONObject>()
        BeamioConetChatModule.handleCommand(context, body) { out.add(it) }
        return out.mapNotNull { it.optJSONObject("event") }.lastOrNull { it.optString("type") == "ack" } ?: error("no ack: $out")
    }

    private fun sync(phrase: String, eoa: String): JSONObject =
        ack(cmd("pwaWalletSync", "phrase" to phrase, "eoa" to eoa, "trustedOrigin" to true, "seq" to seq++))

    /** The page's wallet address answer: walletEoaAddress is answered by the shell record path, not by the module route. */
    private fun walletEoaAddress(): JSONObject = BeamioShellRecordImport.answerFromPage(
        context, BeamioShellRecordImport.ALLOWED_ORIGIN, true, cmd("walletEoaAddress"), 64,
    )!!

    /** The plain set file of [eoa] (version 1): the damaged bytes replace its content, and are kept as they are. */
    private fun plainSetFile(eoa: String): File = File(File(dir, MnemonicSetStore.DIRECTORY), "set.$eoa.plain.1.v1")

    @Test
    fun aValidPhraseOfAnotherAccountIsWrittenOverADamagedPlainSet() {
        assertTrue(sync(phraseA, eoaA).optBoolean("ok"))
        val file = plainSetFile(eoaA)
        assertTrue("the plain set of the first sync exists", file.isFile)
        val damaged = "damaged-set-bytes \u0001 not a phrase".toByteArray(Charsets.UTF_8)
        file.writeBytes(damaged)
        val answer = sync(phraseB, eoaB)
        assertTrue("the valid phrase is written: $answer", answer.optBoolean("ok"))
        assertEquals("updated", answer.getJSONObject("result").getString("sync"))
        assertEquals("the damaged bytes are kept and readable", damaged.toList(), plainSetFile(eoaA).readBytes().toList())
        assertEquals(eoaB, walletEoaAddress().getJSONObject("result").getString("eoa"))
    }

    @Test
    fun aValidPhraseOfTheSameAccountIsWrittenOverADamagedPlainSet() {
        assertTrue(sync(phraseA, eoaA).optBoolean("ok"))
        val file = plainSetFile(eoaA)
        file.writeBytes("damaged-set-bytes of the same account".toByteArray(Charsets.UTF_8))
        val answer = sync(phraseA, eoaA)
        assertTrue("the same account's valid phrase is written: $answer", answer.optBoolean("ok"))
        assertTrue(answer.getJSONObject("result").getString("sync") in setOf("updated", "idempotent"))
        assertEquals(eoaA, walletEoaAddress().getJSONObject("result").getString("eoa"))
    }
}
