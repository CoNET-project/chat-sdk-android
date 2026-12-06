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
 * The module route for a phrase record without a canonical EOA field (MNEM with no `eoa`, MARK recomputed over the bytes). Driven through the real
 * entry [BeamioConetChatModule.handleCommand] on the vault files and the store files of a temporary directory; nothing is called on the gate
 * functions. The control [controlValidVaultAccountIsUnlocked] proves the harness reaches the unlocked answer for a valid account.
 */
class NativePhraseEoaFieldModuleTest {
    private val phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
    private val eoa: String = checkNotNull(WalletAddress.fromPrivateKey(checkNotNull(MnemonicDerivation.deriveKey(phrase)))).lowercase()
    private lateinit var context: Context
    private lateinit var dir: File
    private lateinit var wrap: NativeTestWrap
    private var reqId = 700
    private var seq = 9700L

    private class TestContext(private val dir: File) : ContextWrapper(null) {
        override fun getApplicationContext(): Context = this
        override fun getFilesDir(): File = dir
        override fun getCacheDir(): File = dir
        override fun getNoBackupFilesDir(): File = dir
    }

    @Before
    fun setUp() {
        dir = kotlin.io.path.createTempDirectory("phrase-eoa-field").toFile()
        context = TestContext(dir)
        MainPoster.runner = { it.run() }
        BeamioConetChatModule::class.java.getDeclaredField("appContext").apply { isAccessible = true }.set(BeamioConetChatModule, context)
        MnemonicPreread.resetForTests()
        NativeSessionState.reset()
        wrap = NativeTestWrap()
        val files = AndroidVaultFiles(File(dir, "native_vault_v1").also { it.mkdirs() })
        val key = checkNotNull(MnemonicDerivation.deriveKey(phrase))
        check(NativeWalletVault(wrap, files).importMnemonicKey(eoa, key, phrase) == NativeWalletVault.Import.OK)
        NativeWallet.installVaultForTest(NativeWalletVault(wrap, files))
        // The snapshot is read once before the first command, as at a normal start (an unread snapshot answers unknown, not a state).
        NativeWallet.vault(context).state()
        // As at a normal start: the legacy adoption gate is settled and the shell has reported that no legacy store exists.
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
    }

    /** Replaces the phrase record with a non-canonical one and recomputes the marker (the A3 corruption), then re-installs a fresh vault over the files. */
    private fun corruptPhraseMarkerConsistent() {
        val files = AndroidVaultFiles(File(dir, "native_vault_v1"))
        val rec = checkNotNull(files.read(NativeWalletVault.REC))
        val bad = """{"note":"corrupt"}""".toByteArray(Charsets.UTF_8)
        files.write(NativeWalletVault.MNEM, bad)
        files.write(NativeWalletVault.MARK, NativeWalletVault.markerOf(rec, bad))
        NativeWallet.installVaultForTest(NativeWalletVault(wrap, files))
        NativeWallet.vault(context).state()
    }

    private fun cmd(type: String, vararg kv: Pair<String, Any?>) = JSONObject().put("type", type).put("reqId", reqId++).also { b -> kv.forEach { b.put(it.first, it.second) } }

    private fun ack(body: JSONObject): JSONObject {
        val out = mutableListOf<JSONObject>()
        BeamioConetChatModule.handleCommand(context, body) { out.add(it) }
        return out.mapNotNull { it.optJSONObject("event") }.lastOrNull { it.optString("type") == "ack" } ?: error("no ack: $out")
    }

    private fun walletStatus(): JSONObject = ack(cmd("walletStatus")).also { assertTrue(it.toString(), it.optBoolean("ok")) }.getJSONObject("result")

    private fun assertNotUnlockedNoAccount(ws: JSONObject) {
        assertFalse("never unlocked: $ws", ws.optString("status") == "unlocked")
        assertFalse("no accountKey: $ws", ws.has("accountKey"))
    }

    // ---- the case of the report, through the module route ----

    @Test
    fun a3WalletStatusWithoutSessionIsNotUnlocked() {
        corruptPhraseMarkerConsistent()
        val ws = walletStatus()
        assertNotUnlockedNoAccount(ws)
        // The store is empty, so the vault answers: a key-only record is confirmed by the pre-read as unknown, never as no account.
        assertEquals("$ws", NoKeyGate.NOT_READY, ws.getString("status"))
        assertEquals("$ws", NoKeyGate.NOT_READY_UNREADABLE, ws.getString("notReadyReason"))
    }

    @Test
    fun a3WalletStatusWithSessionReadyIsNotUnlocked() {
        corruptPhraseMarkerConsistent()
        NativeSessionState.markReady(eoa)
        val ws = walletStatus()
        assertNotUnlockedNoAccount(ws)
        // The store is empty, so the vault answers: a key-only record is confirmed by the pre-read as unknown, never as no account.
        assertEquals("$ws", NoKeyGate.NOT_READY, ws.getString("status"))
        assertEquals("$ws", NoKeyGate.NOT_READY_UNREADABLE, ws.getString("notReadyReason"))
    }

    @Test
    fun a3PreReadAnswersReadError() {
        corruptPhraseMarkerConsistent()
        val answer = ack(cmd("nativeMnemonicPreread", "trustedOrigin" to true, "seq" to seq++))
        assertTrue(answer.toString(), answer.optBoolean("ok"))
        assertEquals(answer.toString(), "read_error", answer.getJSONObject("result").getString("code"))
    }

    /** The harness control: a valid vault account with its session ready is unlocked and carries the account key. */
    @Test
    fun controlValidVaultAccountIsUnlocked() {
        NativeSessionState.markReady(eoa)
        val ws = walletStatus()
        assertEquals(ws.toString(), "unlocked", ws.getString("status"))
        assertEquals("$eoa:default", ws.getString("accountKey"))
    }

    // ---- F2 (option i, recorded): a key-only A3 account with a valid set of the same account written into the store ----

    @Test
    fun f2KeyOnlyA3WithStoreSetOfTheSameAccountRecordedAnswers() {
        corruptPhraseMarkerConsistent()
        val written = ack(cmd("pwaWalletSync", "phrase" to phrase, "eoa" to eoa, "trustedOrigin" to true, "seq" to seq++))
        assertTrue("store write: $written", written.optBoolean("ok"))
        // walletStatus is store-primary: the plain set of this account answers from the store (the store is the account).
        val ws = walletStatus()
        assertEquals("store-primary walletStatus: $ws", "unlocked", ws.getString("status"))
        // A command that needs the key: the vault gate is G1 for a key-only account, and the store is not consulted (base != G0).
        val gossip = ack(cmd("gossipSign"))
        assertFalse("gossipSign must not be accepted: $gossip", gossip.optBoolean("ok"))
        assertEquals("gossipSign: $gossip", "not_ready", gossip.getString("error"))
        // clearIdentity refuses a key-only account before anything is removed.
        val clear = ack(cmd("clearIdentity"))
        assertFalse("clearIdentity: $clear", clear.optBoolean("ok"))
        assertEquals("clearIdentity: $clear", "unregister_refused", clear.getString("error"))
        assertEquals("clearIdentity reason: $clear", "key_only", clear.optString("reason"))
        // init is a G1 command: it reaches its payload checks, and an absent payload is refused there (nothing is written).
        val init = ack(cmd("init"))
        assertFalse("init: $init", init.optBoolean("ok"))
        assertEquals("init: $init", "missing_payload", init.getString("error"))
    }
}
