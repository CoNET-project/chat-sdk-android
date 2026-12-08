package network.conet.chat.nativekey

import android.content.Context
import android.content.ContextWrapper
import android.content.SharedPreferences
import java.io.File
import java.util.concurrent.atomic.AtomicBoolean
import network.conet.chat.BeamioConetChatModule
import network.conet.chat.BeamioOpenPgpHost
import network.conet.chat.MainPoster
import org.json.JSONArray
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

/**
 * Whether an `init` with a valid identity payload restores a key-only A3 account (MNEM without a canonical EOA field, MARK recomputed; see
 * NativePhraseEoaFieldModuleTest). Driven through the real entry [BeamioConetChatModule.handleCommand]. Two test doubles stand in for Android
 * parts that a JVM unit test does not have: the OpenPGP host's `ready` flag is set by reflection (it runs in a WebView), and the test context
 * provides in-memory preferences. Nothing in the product code changes. The control [controlValidAccountInitIsReady] uses a valid phrase account on
 * the same path.
 */
class NativeKeyOnlyInitRestoreTest {
    private val phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
    private val eoa: String = checkNotNull(WalletAddress.fromPrivateKey(checkNotNull(MnemonicDerivation.deriveKey(phrase)))).lowercase()
    private val otherEoa = "0x" + "22".repeat(20)
    private lateinit var context: Context
    private lateinit var dir: File
    private lateinit var wrap: NativeTestWrap
    private var reqId = 900

    /** In-memory preferences (the same contract as the double in ArmorOwnerProtectionTest). The JVM test has no Android preference store. */
    private class FakePrefs(val values: MutableMap<String, String> = mutableMapOf()) : SharedPreferences {
        override fun getAll(): Map<String, *> = values.toMap()
        override fun getString(key: String?, defValue: String?): String? = values[key] ?: defValue
        override fun getStringSet(key: String?, defValues: MutableSet<String>?): MutableSet<String>? = defValues
        override fun getInt(key: String?, defValue: Int): Int = defValue
        override fun getLong(key: String?, defValue: Long): Long = defValue
        override fun getFloat(key: String?, defValue: Float): Float = defValue
        override fun getBoolean(key: String?, defValue: Boolean): Boolean = defValue
        override fun contains(key: String?): Boolean = values.containsKey(key)
        override fun edit(): SharedPreferences.Editor = Editor()
        override fun registerOnSharedPreferenceChangeListener(listener: SharedPreferences.OnSharedPreferenceChangeListener?) {}
        override fun unregisterOnSharedPreferenceChangeListener(listener: SharedPreferences.OnSharedPreferenceChangeListener?) {}

        private inner class Editor : SharedPreferences.Editor {
            private val pending = LinkedHashMap<String, String?>()
            override fun putString(key: String?, value: String?): SharedPreferences.Editor { pending[key!!] = value; return this }
            override fun putStringSet(key: String?, values: MutableSet<String>?): SharedPreferences.Editor = this
            override fun putInt(key: String?, value: Int): SharedPreferences.Editor = this
            override fun putLong(key: String?, value: Long): SharedPreferences.Editor = this
            override fun putFloat(key: String?, value: Float): SharedPreferences.Editor = this
            override fun putBoolean(key: String?, value: Boolean): SharedPreferences.Editor = this
            override fun remove(key: String?): SharedPreferences.Editor { pending[key!!] = null; return this }
            override fun clear(): SharedPreferences.Editor = this
            override fun commit(): Boolean {
                for ((k, v) in pending) { if (v == null) values.remove(k) else values[k] = v }
                return true
            }
            override fun apply() { commit() }
        }
    }

    private class TestContext(private val dir: File) : ContextWrapper(null) {
        private val prefs = HashMap<String, FakePrefs>()
        override fun getApplicationContext(): Context = this
        override fun getFilesDir(): File = dir
        override fun getCacheDir(): File = dir
        override fun getNoBackupFilesDir(): File = dir
        override fun getSharedPreferences(name: String?, mode: Int): SharedPreferences = prefs.getOrPut(name.orEmpty()) { FakePrefs() }
    }

    @Before
    fun setUp() {
        dir = kotlin.io.path.createTempDirectory("key-only-init").toFile()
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
        NativeWallet.vault(context).state()
        NativeWallet.migrateLegacy(context)
        for (i in 0 until 100) {
            if (NativeWallet.isLegacyWalletAdoptionSettled() && !NativeWallet.isLegacyWalletAdoptionInFlight()) break
            Thread.sleep(50)
        }
        check(NativeWallet.isLegacyWalletAdoptionSettled())
        check(LegacyStoreReport.reportLegacyStore(context, LegacyStoreReport.ABSENT) == "ok")
        // The OpenPGP host is a WebView host: its ready flag is set so that ensureReady answers at once (a test double, reflection).
        (BeamioOpenPgpHost::class.java.getDeclaredField("ready").apply { isAccessible = true }.get(BeamioOpenPgpHost.shared(context)) as AtomicBoolean).set(true)
    }

    @After
    fun tearDown() {
        BeamioConetChatModule.handleCommand(context, JSONObject().put("type", "destroy").put("reqId", reqId++)) { }
        MainPoster.runner = null
        NativeSessionState.reset()
        NativeWallet.installVaultForTest(null)
        MnemonicPreread.resetForTests()
        (BeamioOpenPgpHost::class.java.getDeclaredField("ready").apply { isAccessible = true }.get(BeamioOpenPgpHost.shared(context)) as AtomicBoolean).set(false)
        dir.deleteRecursively()
    }

    private fun vaultFiles() = AndroidVaultFiles(File(dir, "native_vault_v1"))

    /** Corrupts the phrase record to a record without a canonical EOA field, the marker recomputed (the A3 case), and re-installs a fresh vault. */
    private fun corruptA3() {
        val files = vaultFiles()
        val rec = checkNotNull(files.read(NativeWalletVault.REC))
        val bad = """{"note":"corrupt"}""".toByteArray(Charsets.UTF_8)
        files.write(NativeWalletVault.MNEM, bad)
        files.write(NativeWalletVault.MARK, NativeWalletVault.markerOf(rec, bad))
        NativeWallet.installVaultForTest(NativeWalletVault(wrap, files))
        NativeWallet.vault(context).state()
    }

    /** The vault is still the key-only A3 record (a refused or accepted init changes no vault state). */
    private fun assertStillKeyOnlyA3() {
        val vault = NativeWalletVault(wrap, vaultFiles())
        val state = vault.state()
        assertTrue("still Ready: $state", state is NativeWalletVault.State.Ready)
        assertTrue("still keyOnly", vault.snapshotWithKeyOnly()?.keyOnly == true)
    }

    /** Every file of the vault directory, by name and content: the bytes that a refused or accepted init may change. */
    private fun vaultSnapshot(): Map<String, String> {
        val d = File(dir, "native_vault_v1")
        return d.listFiles().orEmpty().associate { it.name to it.readBytes().joinToString("") { b -> "%02x".format(b) } }
    }

    private fun cmd(type: String, vararg kv: Pair<String, Any?>) = JSONObject().put("type", type).put("reqId", reqId++).also { b -> kv.forEach { b.put(it.first, it.second) } }

    /** The events a command emits; the reply is the event with the command's reqId: `ack` (refusal or error) or `ready` (init success). */
    private fun run(body: JSONObject): List<JSONObject> {
        val out = java.util.Collections.synchronizedList(mutableListOf<JSONObject>())
        BeamioConetChatModule.handleCommand(context, body) { out.add(it) }
        val id = body.opt("reqId")
        for (i in 0 until 100) {
            if (replyOf(out, id) != null) break
            Thread.sleep(50)
        }
        return synchronized(out) { out.toList() }
    }

    private fun replyOf(out: List<JSONObject>, reqId: Any?): JSONObject? = synchronized(out) {
        out.map { it.optJSONObject("event") ?: it }.lastOrNull { (it.optString("type") == "ack" || it.optString("type") == "ready") && it.opt("reqId")?.toString() == reqId?.toString() }
    }

    private fun reply(body: JSONObject): JSONObject = replyOf(run(body), body.opt("reqId")) ?: error("no reply for ${body.optString("type")}")

    /** A valid identity-only init payload (a canonical lower-case EOA, one node row; no key material). */
    private fun validInit(account: String = eoa): JSONObject {
        val node = JSONObject().put("ip", "192.0.2.1").put("domain", "node.example.invalid").put("region", "test").put("armoredPublicKey", "")
        val payload = JSONObject().put("identity", JSONObject().put("eoa", account)).put("nodes", JSONArray().put(node))
        return cmd("init", "payload" to payload)
    }

    private fun walletStatus(): JSONObject {
        val body = cmd("walletStatus")
        val answer = reply(body)
        assertTrue(answer.toString(), answer.optBoolean("ok", true))
        return answer.optJSONObject("result") ?: answer
    }

    /** The account of the live session the module holds after an accepted init (the private `session` of the module, read by reflection). */
    private fun sessionEoaNow(): String? {
        val f = BeamioConetChatModule::class.java.getDeclaredField("session")
        f.isAccessible = true
        val session = f.get(BeamioConetChatModule) ?: return null
        val e = session.javaClass.getDeclaredField("eoa")
        e.isAccessible = true
        return e.get(session) as String
    }

    // ---- a: a key-only A3 account, valid init ----

    /** Records the init answer for a key-only A3 account with a valid payload (the premise of F2 option (i)). */
    @Test
    fun aValidInitForKeyOnlyA3IsAccepted() {
        corruptA3()
        val answer = reply(validInit())
        assertEquals(answer.toString(), "ready", answer.getString("type"))
        assertFalse(answer.toString(), answer.has("error"))
    }

    /** b: after the accepted init, walletStatus and a key command answer what the code says for a key-only record. */
    @Test
    fun bAfterAValidInitTheKeyOnlyAccountIsStillNotAnAccount() {
        corruptA3()
        val init = reply(validInit())
        assertEquals("the init is accepted first: $init", "ready", init.getString("type"))
        val ws = walletStatus()
        assertEquals("walletStatus after init: $ws", NoKeyGate.NOT_READY, ws.getString("status"))
        assertEquals("walletStatus reason after init: $ws", NoKeyGate.NOT_READY_UNREADABLE, ws.getString("notReadyReason"))
        assertFalse("no accountKey: $ws", ws.has("accountKey"))
        val gossip = reply(cmd("gossipSign"))
        assertEquals("gossipSign after init: $gossip", "not_ready", gossip.optString("error"))
        assertStillKeyOnlyA3()
    }

    // ---- c: refused payloads change nothing ----

    /** 第 9 条 (1): init does not read the request's account field, so a payload without it is not refused; the account is the phrase's. */
    @Test
    fun cPayloadWithoutTheEoaFieldIsNotReadAndNothingChanges() {
        corruptA3()
        val before = vaultSnapshot()
        val node = JSONObject().put("ip", "192.0.2.1").put("domain", "node.example.invalid").put("region", "test").put("armoredPublicKey", "")
        val payload = JSONObject().put("identity", JSONObject()).put("nodes", JSONArray().put(node))
        val answer = reply(cmd("init", "payload" to payload))
        assertEquals(answer.toString(), "ready", answer.getString("type"))
        assertFalse(answer.toString(), answer.has("error"))
        assertEquals("vault files unchanged", before, vaultSnapshot())
        assertStillKeyOnlyA3()
    }

    /** 第 9 条 (2): the session account is the one the phrase derives, whatever account the payload names. */
    @Test
    fun fPayloadForAnotherAccountKeepsThePhraseAccount() {
        val init = reply(validInit(otherEoa))
        assertEquals("the init is accepted: $init", "ready", init.getString("type"))
        assertEquals("the session account is the phrase's, not the payload's", eoa, sessionEoaNow())
    }

    /**
     * Init does not compare the payload's account with the vault: the answer is not an address_mismatch refusal. It carries no error, and the
     * vault files are left as they were.
     */
    @Test
    fun cPayloadForAnotherAccountIsNotComparedAndNothingChanges() {
        corruptA3()
        val before = vaultSnapshot()
        val answer = reply(validInit(otherEoa))
        assertEquals(answer.toString(), "ready", answer.getString("type"))
        assertFalse(answer.toString(), answer.has("error"))
        assertEquals("vault files unchanged", before, vaultSnapshot())
        assertStillKeyOnlyA3()
    }

    /** 第 9 条 (1): a non-canonical account field is not read, so it is not refused either. */
    @Test
    fun cPayloadWithANonCanonicalEoaIsNotReadAndNothingChanges() {
        corruptA3()
        val before = vaultSnapshot()
        val answer = reply(validInit(eoa.uppercase().replaceFirst("0X", "0x")))
        assertEquals(answer.toString(), "ready", answer.getString("type"))
        assertFalse(answer.toString(), answer.has("error"))
        assertEquals("vault files unchanged", before, vaultSnapshot())
        assertStillKeyOnlyA3()
    }

    // ---- d: control, a valid phrase account ----

    @Test
    fun controlValidAccountInitIsReady() {
        // The vault is the valid phrase record (no corruption): the same init path, SESSION_READY.
        val answer = reply(validInit())
        assertEquals(answer.toString(), "ready", answer.getString("type"))
        val ws = walletStatus()
        assertEquals(ws.toString(), "unlocked", ws.getString("status"))
        assertEquals("$eoa:default", ws.getString("accountKey"))
    }

    // ---- e: call keys are grouped per wallet (冷启动唯一变量 第 9 条 (3): 分组只做隔离，不删除别组; J632 第 2 项) ----

    /** The call keys of [account] as the SDK stores them (callkeys_v1/<eoa>.json), with one pinned contact. Returns the contact's address. */
    private fun writeCallKeysFor(account: String): String {
        val address = "0x" + "33".repeat(20)
        val acc = CallKeyStore.Account(account)
        acc.contacts[address] = CallKeyStore.Pin(
            fp = "openpgp:" + "%040x".format(7), encFp = "", recordKeyId = "", chainId = 224422L,
            pinnedAt = 1L, via = "first_contact", prev = null,
        )
        check(CallKeyStore(File(dir, CallKeyStore.DIRECTORY)).write(acc, System.currentTimeMillis()))
        return address
    }

    private fun callKeysFileOf(account: String) = File(dir, "${CallKeyStore.DIRECTORY}/$account.json")

    /** Switching to another account keeps the switched-away account's call keys, and its judgement still passes once it is switched back. */
    @Test
    fun eSwitchingAccountKeepsTheCallKeysAndJudgementOfTheAccountSwitchedAway() {
        val address = writeCallKeysFor(eoa)
        val now = System.currentTimeMillis()
        CallKeyJudgeFlow.shared.settleNow(eoa, "call-e", "sid-e", address, now + 600_000L, CallerKeyJudge.Verdict.PASS_SAME)
        assertTrue(CallKeyJudgeFlow.shared.passed(eoa, "call-e", "sid-e", now))
        val first = reply(validInit(eoa))
        assertEquals(first.toString(), "ready", first.getString("type"))
        val switched = reply(validInit(otherEoa))
        assertEquals("the switch to another account: $switched", "ready", switched.getString("type"))
        assertTrue("the switched-away account keeps its call keys file", callKeysFileOf(eoa).isFile)
        val back = reply(validInit(eoa))
        assertEquals(back.toString(), "ready", back.getString("type"))
        val read = CallKeyStore(File(dir, CallKeyStore.DIRECTORY)).read(eoa)
        assertTrue("the call keys read back after switching back: $read", read is CallKeyStore.Read.Ok)
        val kept = (read as CallKeyStore.Read.Ok).account.contacts[address]
        assertEquals("the pinned contact is unchanged", "openpgp:" + "%040x".format(7), kept?.fp)
        assertTrue("the judgement still passes after switching back", CallKeyJudgeFlow.shared.passed(eoa, "call-e", "sid-e", now))
    }

    /** Clearing an account removes its call keys file, and its judgement no longer passes. The identity clear branch runs these two calls. */
    @Test
    fun fClearingAnAccountRemovesItsCallKeysAndItsJudgementDoesNotPass() {
        val address = writeCallKeysFor(eoa)
        val now = System.currentTimeMillis()
        CallKeyJudgeFlow.shared.settleNow(eoa, "call-f", "sid-f", address, now + 600_000L, CallerKeyJudge.Verdict.PASS_SAME)
        assertTrue(CallKeyJudgeFlow.shared.passed(eoa, "call-f", "sid-f", now))
        assertTrue(CallKeyStore(File(dir, CallKeyStore.DIRECTORY)).clear(eoa))
        CallKeyJudgeFlow.shared.forget(eoa)
        assertFalse("the cleared account's call keys file is gone", callKeysFileOf(eoa).exists())
        assertFalse("the cleared account's judgement does not pass", CallKeyJudgeFlow.shared.passed(eoa, "call-f", "sid-f", now))
    }
}
