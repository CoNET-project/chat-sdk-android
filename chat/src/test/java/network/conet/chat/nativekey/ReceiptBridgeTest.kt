package network.conet.chat.nativekey

import android.content.Context
import network.conet.chat.BeamioConetChatModule
import network.conet.chat.MainPoster
import android.content.ContextWrapper
import java.io.File
import org.json.JSONArray
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

/**
 * Bridge level: the delivery-receipt vectors (shared vectors DR-01..18) through the real entry
 * [BeamioConetChatModule.handleCommand] (`setRoutes`, `ackInbound`) on a session of the module. This formal file keeps the cases that observe no
 * receipt send. A receipt send signs, wraps to PGP and POSTs; a formal unit test makes no network call, so the cases that observe a send are not
 * here. Their full copy is on the qa/sdk-android-hooks-20261205 branch (the receipt-send test seam was removed from main in B5, strip-qa 2026-12-06).
 * Synthetic data.
 */
class ReceiptBridgeTest {
    private val phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
    private val me: String = checkNotNull(WalletAddress.fromPrivateKey(checkNotNull(MnemonicDerivation.deriveKey(phrase)))).lowercase()
    private val peer = "0x2222222222222222222222222222222222222222"
    private val other = "0x3333333333333333333333333333333333333333"
    private val pgp = "-----BEGIN PGP PUBLIC KEY BLOCK-----\nxxxx\n-----END PGP PUBLIC KEY BLOCK-----"
    private lateinit var dir: File
    private lateinit var context: Context
    private var reqId = 100

    private class TestContext(private val dir: File) : ContextWrapper(null) {
        override fun getApplicationContext(): Context = this
        override fun getFilesDir(): File = dir
        override fun getCacheDir(): File = dir
        override fun getNoBackupFilesDir(): File = dir
    }

    private val module = BeamioConetChatModule
    private fun field(name: String) = BeamioConetChatModule::class.java.getDeclaredField(name).apply { isAccessible = true }

    @Before
    fun setUp() {
        dir = kotlin.io.path.createTempDirectory("receipt-bridge").toFile()
        context = TestContext(dir)
        MainPoster.runner = { it.run() }
        field("appContext").set(module, context)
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
        // The account is made by the product flow (the page's phrase sync); the store then answers the gate as G2, so chat commands are dispatched.
        val sync = ackOf(JSONObject().put("type", "pwaWalletSync").put("reqId", reqId++).put("phrase", phrase).put("eoa", me).put("trustedOrigin", true).put("seq", 9000L))
        check(sync.optBoolean("ok")) { sync.toString() }
    }

    @After
    fun tearDown() {
        field("session").set(module, null)
        field("appContext").set(module, null)
        MainPoster.runner = null
        NativeSessionState.reset()
        NativeWallet.installVaultForTest(null)
        MnemonicPreread.resetForTests()
        dir.deleteRecursively()
    }

    private fun install(eoa: String = me): BeamioConetChatModule.Session {
        val s = BeamioConetChatModule.Session()
        s.eoa = eoa
        s.deferAck = true
        field("session").set(module, s)
        return s
    }

    private fun routeRow(address: String, user: String = pgp, router: String = pgp) =
        JSONObject().put("eoaAddress", address).put("userPublicKeyArmored", user).put("routerArmoredPublicKey", router)

    private fun ackOf(body: JSONObject): JSONObject {
        val out = mutableListOf<JSONObject>()
        module.handleCommand(context, body) { out.add(it) }
        return out.mapNotNull { it.optJSONObject("event") }.lastOrNull { it.optString("type") == "ack" } ?: error("no ack: $out")
    }

    private fun setRoutes(routes: Any?, eoa: String? = me): JSONObject {
        val b = JSONObject().put("type", "setRoutes").put("reqId", reqId++)
        if (routes != null) b.put("routes", routes)
        if (eoa != null) b.put("eoa", eoa)
        return ackOf(b)
    }

    private fun ackInbound(vararg hashes: String) {
        module.handleCommand(context, JSONObject().put("type", "ackInbound").put("reqId", reqId++).put("armorHashes", JSONArray(hashes.toList()))) { }
    }

    private fun chatLine(sendId: String?, text: String = "hello"): String {
        val pending = JSONObject().put("from", "me").put("text", text).put("createdAt", 1L)
        if (sendId != null) pending.put("sendId", sendId)
        return JSONObject().put("timestamp", 1L).put("text", pending.toString()).put("from", peer).put("signMessage", "0xsig").toString()
    }

    private fun pend(s: BeamioConetChatModule.Session, hash: String, line: String, from: String = peer) {
        s.pendingAcks[hash] = BeamioConetChatModule.PendingAck(line, from, "d", System.currentTimeMillis())
    }

    private fun settle() = Thread.sleep(150)

    // ---- setRoutes answers (DR-10, 12, 15) ------------------------------------------------------------------------

    @Test
    fun dr15_setRoutesFailuresAreAnsweredAndChangeNothing() {
        // no session
        field("session").set(module, null)
        assertEquals("not_ready", setRoutes(JSONArray()).getString("error"))
        val s = install()
        assertEquals(0, s.receipts.routeCount())
        pend(s, "q1", chatLine("Q1")) // a receipt waiting for a route
        ackInbound("q1")
        settle()
        assertEquals(1, s.receipts.queueSize())

        for ((label, ack) in listOf(
            "not an array" to setRoutes("nope"),
            "no routes" to setRoutes(null),
            "no eoa" to setRoutes(JSONArray().put(routeRow(peer)), eoa = null),
            "other eoa" to setRoutes(JSONArray().put(routeRow(peer)), eoa = other),
        )) {
            assertFalse("$label: ${ack}", ack.getBoolean("ok"))
        }
        assertEquals("bad_request", setRoutes("nope").getString("error"))
        assertEquals("bad_request", setRoutes(JSONArray().put(routeRow(peer)), eoa = null).getString("error"))
        assertEquals("signer_mismatch", setRoutes(JSONArray().put(routeRow(peer)), eoa = other).getString("error"))
        // failures changed neither the routes nor the queue
        assertEquals(0, s.receipts.routeCount())
        assertEquals(1, s.receipts.queueSize())

        // DR-07 (the route part): a valid row is accepted, a row without a user key is dropped. The queued receipt is for peer, whose row is
        // dropped, so it stays queued.
        val ok = setRoutes(JSONArray().put(routeRow(other)).put(routeRow(peer, user = "no key")))
        assertTrue(ok.toString(), ok.getBoolean("ok"))
        assertEquals(1, ok.getJSONObject("result").getInt("accepted"))
        assertEquals(1, ok.getJSONObject("result").getInt("dropped"))
        assertEquals(1, s.receipts.queueSize())
    }

    @Test
    fun dr12_257RowsAndAnOversizeArmorRefuseTheWholeCommandAndKeepTheRoutes() {
        val s = install()
        assertTrue(setRoutes(JSONArray().put(routeRow(peer))).getBoolean("ok"))
        assertEquals(1, s.receipts.routeCount())
        val many = JSONArray()
        for (i in 0 until 257) many.put(routeRow("0x" + i.toString(16).padStart(40, '0')))
        assertEquals("bad_request", setRoutes(many).getString("error"))
        assertEquals("bad_request", setRoutes(JSONArray().put(routeRow(other, user = pgp + "x".repeat(32 * 1024)))).getString("error"))
        assertEquals("the old routes stay", 1, s.receipts.routeCount())
    }

    @Test
    fun dr10_aTableForAnotherAccountIsIgnoredAndTheOldRoutesStay() {
        val s = install()
        setRoutes(JSONArray().put(routeRow(peer)))
        val bad = setRoutes(JSONArray().put(routeRow(other)), eoa = other)
        assertEquals("signer_mismatch", bad.getString("error"))
        assertEquals(1, s.receipts.routeCount())
    }

    // ---- ackInbound, queueing only (DR-06) -------------------------------------------------------------------------

    @Test
    fun dr06_aMissingRouteQueuesTheReceipt() {
        val s = install()
        pend(s, "h6", chatLine("S6"))
        ackInbound("h6")
        settle()
        assertEquals(1, s.receipts.queueSize())
    }

    // ---- session end (DR-11) --------------------------------------------------------------------------------------

    @Test
    fun dr11_afterAnIdentityClearNothingIsSentAndRoutesAndQueueAreEmpty() {
        val s = install()
        setRoutes(JSONArray().put(routeRow(peer)))
        pend(s, "h-q", chatLine("S-q"), from = other) // queued: no route for other
        ackInbound("h-q")
        settle()
        assertEquals(1, s.receipts.queueSize())
        pend(s, "h-late", chatLine("S-late"))
        // the clear ends the page session (the module's own function)
        BeamioConetChatModule::class.java.getDeclaredMethod("endPageSession").apply { isAccessible = true }.invoke(module)
        assertEquals(0, s.receipts.routeCount())
        assertEquals(0, s.receipts.queueSize())
        assertTrue(s.pendingAcks.isEmpty())
        // the page's late ackInbound and setRoutes find no session
        ackInbound("h-late")
        assertEquals("not_ready", setRoutes(JSONArray().put(routeRow(peer))).getString("error"))
        settle()
        assertEquals(0, s.receipts.queueSize())
    }

    @Test
    fun dr11_aNewAccountsSessionHasNoRoutesOfTheOldOne() {
        val old = install(me)
        setRoutes(JSONArray().put(routeRow(peer)))
        assertEquals(1, old.receipts.routeCount())
        // what init does for another account: the old session's receipt state ends, a new session is put in place
        old.clearReceiptState()
        val fresh = install(other)
        assertEquals(0, fresh.receipts.routeCount())
        pend(fresh, "h-new", chatLine("S-new"))
        ackInbound("h-new")
        settle()
        assertEquals("no route for the new account: queued, not sent", 1, fresh.receipts.queueSize())
        // the old account's page cannot fill the new session
        assertEquals("signer_mismatch", setRoutes(JSONArray().put(routeRow(peer)), eoa = me).getString("error"))
    }
}
