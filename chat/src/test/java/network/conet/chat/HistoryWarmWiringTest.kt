package network.conet.chat

import network.conet.chat.nativekey.PendingArm
import network.conet.chat.nativekey.WalletAddress
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Before
import org.junit.Test
import java.io.File

/**
 * Protocol item 4 (no-page history prewarm), wiring side. Three kinds of test:
 * - broker tests (T20, the account-bound signature and root, run on the real singleton: a key switch between two uses is visible);
 * - a pure gate test (T23): a session that is not pending is never armed, even with a signer;
 * - source guards over the module text (comments stripped): the hook sites, the lock, the cancel before the page store, the log-only warm store
 *   and the account-bound signer and root (M2, M4, M5).
 * The module's threads are not run here: it needs an Android Context. The guards check text, not behaviour.
 */
class HistoryWarmWiringTest {
    private val keyA = ConetChatCryptoUtil.hexToBytes("78c08ce2d2b3fcc5674235d61587b11daebeb0bd4b44a263b827f0ba7743b0bd")!!
    private val keyB = ConetChatCryptoUtil.keccak256("protocol-item-4-test-key-b".toByteArray(Charsets.UTF_8))

    private fun addr(key: ByteArray): String = WalletAddress.fromPrivateKey(key.copyOf())!!.lowercase()

    @Before
    fun clearBefore() = BeamioConetChatSignBroker.clearNativeSigner()

    @After
    fun clearAfter() = BeamioConetChatSignBroker.clearNativeSigner()

    @Test
    fun theBrokerSignsOnlyForTheHeldAccount() {
        BeamioConetChatSignBroker.setNativeSigner(keyA)
        assertTrue(BeamioConetChatSignBroker.signEip191ForAccount(addr(keyA), "m").startsWith("0x"))
        try {
            BeamioConetChatSignBroker.signEip191ForAccount(addr(keyB), "m")
            fail("another account must be refused")
        } catch (e: IllegalStateException) {
            assertEquals("account_mismatch", e.message)
        }
    }

    @Test
    fun aKeySwitchStopsTheOldAccountsSignatureAndRoot() {
        // T20 (broker part): the prewarm signs for A, the held key changes to B, and A's signature and root are refused.
        BeamioConetChatSignBroker.setNativeSigner(keyA)
        val a = addr(keyA)
        assertNotNull(BeamioConetChatSignBroker.deriveLocalRootForAccount(a, "default"))
        BeamioConetChatSignBroker.setNativeSigner(keyB)
        try {
            BeamioConetChatSignBroker.signEip191ForAccount(a, "m")
            fail("A's signature must be refused after the switch")
        } catch (e: IllegalStateException) {
            assertEquals("account_mismatch", e.message)
        }
        assertNull(BeamioConetChatSignBroker.deriveLocalRootForAccount(a, "default"))
        assertNotNull(BeamioConetChatSignBroker.deriveLocalRootForAccount(addr(keyB), "default"))
    }

    @Test
    fun withoutAKeyThereIsNoSignatureAndNoRoot() {
        try {
            BeamioConetChatSignBroker.signEip191ForAccount(addr(keyA), "m")
            fail("no key, no signature")
        } catch (e: IllegalStateException) {
            assertEquals("no_key", e.message)
        }
        assertNull(BeamioConetChatSignBroker.deriveLocalRootForAccount(addr(keyA), "default"))
    }

    @Test
    fun aNonPendingSessionWithASignerIsNeverArmed() {
        // T23: signerReady on a complete session does not arm it: PendingArm answers NONE for a session that is not pending.
        assertEquals(PendingArm.Action.NONE, PendingArm.decide(isCurrent = true, pending = false, owns = true, listenActive = false, signerReady = true, canListen = true))
    }

    // ---- source guards -------------------------------------------------------------------

    private val module = stripComments(File("src/main/java/network/conet/chat/BeamioConetChatModule.kt").readText(Charsets.UTF_8))

    private fun stripComments(src: String): String =
        src.replace(Regex("/\\*[\\s\\S]*?\\*/"), "").lines().joinToString("\n") { it.replace(Regex("//.*$"), "") }

    /** The text of the module function [name] (as in PendingStartGuardTest). */
    private fun fn(name: String): String {
        val start = Regex("\\n    (?:private |internal )?fun $name\\(").find(module)?.range?.first
            ?: error("$name is not declared")
        val next = Regex("\\n    [A-Za-z@/}]").find(module, start + 1)?.range?.first ?: module.length
        return module.substring(start, next)
    }

    @Test
    fun theWarmStoreIsNeverThePageHistory() {
        // The page's history commands keep their replies only while s.history stays null before init.
        assertFalse(module.contains("s.history = warm"))
        assertFalse(fn("kickWarm").contains("s.history ="))
        assertTrue(fn("kickWarm").contains("s.warmHistory"))
    }

    @Test
    fun theWarmStoreLogsOnlyToLogcatAndHasNoEventSink() {
        // M2: no event:log and no event to the page from the prewarm, and no local-event sink.
        val build = fn("buildWarmStore")
        assertFalse(build.contains("emitEvent"))
        assertFalse(build.contains("onLocalEvent"))
        assertTrue(build.contains("Log.w(TAG, msg)") && build.contains("Log.i(TAG, msg)"))
        assertFalse(fn("kickWarm").contains("emitEvent"))
        assertFalse(fn("onWarmDone").contains("emitEvent"))
    }

    @Test
    fun theWarmDecisionAndStateChangeAreUnderTheModuleLock() {
        // M4: single flight and the state change are decided inside the module lock.
        val k = fn("kickWarm")
        val lockAt = k.indexOf("synchronized(lock)")
        assertTrue("the lock is taken", lockAt >= 0)
        assertTrue("the decision is inside the lock", k.indexOf("HistoryWarm.decide(") > lockAt)
        assertTrue("the RUNNING mark is inside the lock", k.indexOf("s.warmState = HistoryWarm.State.RUNNING") > lockAt)
        assertTrue("the gate sees the page store", k.contains("hasPageHistory = s.history != null"))
        assertTrue("the state write of a finished pass is under the lock", fn("onWarmDone").indexOf("synchronized(lock)") >= 0)
    }

    @Test
    fun thePageInitCancelsThePrewarmBeforeThePageStorePrepares() {
        // M1: the prewarm store is destroyed (synchronously) before the page store's prepare starts on the same file.
        val f = fn("finishInit")
        val cancel = f.indexOf("s.cancelWarm()")
        assertTrue("finishInit cancels the prewarm", cancel > 0)
        assertTrue("the cancel comes before the page prepare", cancel < f.indexOf("history.prepare"))
    }

    @Test
    fun aSessionEndingCancelsItsPrewarm() {
        assertTrue(
            "clearReceiptState ends the prewarm too",
            module.contains("fun clearReceiptState() {\n            receipts.clear()\n            pendingAcks.clear()\n            cancelWarm()"),
        )
    }

    @Test
    fun thePrewarmNeverStartsOrResumesAListen() {
        for (name in listOf("kickWarm", "onWarmDone", "buildWarmStore", "warmRoot")) {
            assertFalse("$name does not touch the listen", fn(name).contains("listen."))
        }
    }

    @Test
    fun theWarmRootAndSignatureAreAccountBound() {
        // M5: root and signature come from the account-bound broker calls only, each guarded by the ownership check.
        val root = fn("warmRoot")
        assertTrue(root.contains("deriveLocalRootForAccount(s.eoa"))
        assertFalse("no unchecked root", root.contains("BeamioConetChatSignBroker.deriveLocalRoot("))
        val build = fn("buildWarmStore")
        assertTrue(build.contains("signEip191ForAccount(s.eoa"))
        assertFalse("no unchecked signature", build.contains("requestEip191"))
        assertTrue(build.contains("dbRootProvider = { warmRoot(s) }"))
        assertTrue(fn("warmOwns").contains("sessionOwnsWallet(s)"))
    }

    @Test
    fun theHooksAreAtTheDesignSites() {
        assertTrue("startFromStore considers the prewarm after the start", fn("startFromStore").contains("kickWarm(context.applicationContext, it)"))
        assertTrue("the complete start kicks it", fn("startFromStoreInner").contains("kickWarm(ctx, s)"))
        assertTrue("the signer of a pending session kicks it", fn("installSignerForPending").contains("kickWarm(ctx, s)"))
        assertTrue("the foreground retries it", fn("appForeground").contains("kickWarm(ctx, it)"))
        assertTrue(
            "a WAKE session is not warm-allowed",
            fn("startFromStoreInner").contains("warmAllowed = trigger != network.conet.chat.nativekey.StartTrigger.WAKE"),
        )
    }
}
