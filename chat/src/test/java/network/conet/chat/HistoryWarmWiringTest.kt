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
    private val warmSource = stripComments(File("src/main/java/network/conet/chat/HistoryWarm.kt").readText(Charsets.UTF_8))
    private val storeSource = stripComments(File("src/main/java/network/conet/chat/BeamioConetChatHistoryStore.kt").readText(Charsets.UTF_8))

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
            module.contains("fun clearReceiptState() {\n            receipts.clear()\n            pendingAcks.clear()\n            storedAck.cancelAll()\n            cancelWarm()"),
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
        assertTrue("startFromStore considers the prewarm after the start", fn("startFromStore").contains("kickWarmGuarded(context.applicationContext, it)"))
        assertTrue("the complete start kicks it", fn("startFromStoreInner").contains("kickWarmGuarded(ctx, s)"))
        assertTrue("the signer of a pending session kicks it", fn("installSignerForPending").contains("kickWarmGuarded(ctx, s)"))
        assertTrue("the foreground retries it", fn("appForeground").contains("kickWarmGuarded(ctx, it)"))
        assertTrue(
            "a WAKE session is not warm-allowed",
            fn("startFromStoreInner").contains("warmAllowed = trigger != network.conet.chat.nativekey.StartTrigger.WAKE"),
        )
    }

    @Test
    fun theWarmStoreIsBuiltOnlyByTheFactoryWithAutoFlushOff() {
        // F-1: the module's buildWarmStore builds through HistoryWarm.newStore, and that factory passes autoFlush = false.
        assertTrue(fn("buildWarmStore").contains("HistoryWarm.newStore("))
        assertFalse("no direct construction in buildWarmStore", fn("buildWarmStore").contains("BeamioConetChatHistoryStore("))
        val factory = warmSource.substringAfter("fun newStore(").substringBefore("fun replaceStore(")
        assertTrue("the factory sets autoFlush = false", factory.contains("autoFlush = false"))
        assertTrue("R-3: the factory fixes writesEnabled to false", factory.contains("writesEnabled = false"))
        assertFalse("R-3: the factory takes no writesEnabled parameter", factory.contains("writesEnabled: Boolean"))
    }

    @Test
    fun aRetryReplacesThePreviousPrewarmStoreAndEveryKickIsGuarded() {
        // F-2 and S-2: kickWarm replaces the previous store through HistoryWarm.replaceStore. The four call sites go through kickWarmGuarded,
        // which is the only caller of kickWarm.
        assertTrue(fn("kickWarm").contains("HistoryWarm.replaceStore(\n                s.warmHistory,"))
        assertTrue("R-1: a failed build records FAILED and drops the reference", fn("kickWarm").contains("onFailed = { s.warmState = HistoryWarm.State.FAILED; s.warmHistory = null }"))
        assertFalse("the old store is not overwritten without a destroy", fn("kickWarm").contains("buildWarmStore(ctx, s).also"))
        assertTrue("R-2: the guard catches Exception only", fn("kickWarmGuarded").contains("catch (e: Exception)"))
        assertFalse("R-2: no runCatching in the guard", fn("kickWarmGuarded").contains("runCatching"))
        assertEquals("kickWarm is called only inside kickWarmGuarded", 1, Regex("(?<!fun )kickWarm\\(").findAll(module).count())
        assertEquals("four call sites and the declaration use kickWarmGuarded", 5, Regex("kickWarmGuarded\\(").findAll(module).count())
    }

    @Test
    fun thePrepareQueueDispatchIsGuardedAgainstADestroyedQueue() {
        // S-1: a dispatch refused by the shut-down queue becomes completion(false), never an exception to the caller.
        val prepareStart = storeSource.indexOf("\n    fun prepare(completion")
        assertTrue("prepare is declared", prepareStart >= 0)
        val prepare = storeSource.substring(prepareStart, storeSource.indexOf("\n    fun load(", prepareStart))
        assertTrue(prepare.contains("catch (_: java.util.concurrent.RejectedExecutionException)"))
        assertTrue(prepare.contains("completion(false)"))
    }
    @Test
    fun historyReadsAndLoadsWaitInTheCoreAndTheRemovedShapesAreGone() {
        // J71, J72, F1, F2, F5: a history request waits in the wait core, and an event ends or retries it. No timer, no not-ready answer.
        assertTrue(module.contains("private val historyCore = HistoryWaitCore<Session>("))
        assertTrue(module.contains("private val historyParking: HistoryParkRegistry<Session> get() = historyCore.registry"))
        assertTrue(module.contains("private val HISTORY_WAIT_COMMANDS: Set<String> = setOf(\"historyRead\", \"historyLoad\", \"historyLoadOlder\", \"historyOpenConversation\")"))
        assertTrue(module.contains("routeHistoryWait(context, type, body, if (snap == null) HistoryParkRegistry.Wait.SESSION else HistoryParkRegistry.Wait.LOCKED)"))
        assertTrue("G0 while the adoption is in flight waits", module.contains("routeHistoryWait(context, type, body, HistoryParkRegistry.Wait.SESSION)"))
        assertTrue(
            "G1 waits, and a v3 store is locked",
            module.contains("routeHistoryWait(context, type, body, if (storeView is StoreAccountView.View.V3) HistoryParkRegistry.Wait.LOCKED else HistoryParkRegistry.Wait.SESSION)"),
        )
        assertTrue(fn("handleHistoryLoad").contains("historyCore.start("))
        assertTrue(fn("handleHistoryRead").contains("historyCore.start("))
        assertTrue(fn("handleHistoryOpen").contains("historyCore.servePage("))
        assertTrue(fn("handleHistoryLoadOlder").contains("historyCore.servePage("))
        assertTrue(module.contains("main.post { historyParking.adoptOwner(s); drainParkedHistory() }"))
        assertTrue(module.contains("main.post { historyCore.onPrepared(s, ok) }"))
        assertTrue(module.contains("main.post { historyCore.onStartFromStoreFailed() }"))
        assertTrue(module.contains("main.post { historyCore.onOwnerReplaced(existing) }"))
        assertTrue(module.contains("historyCore.onTeardown()"))
        // D91 cont.5: finishUnlock / passcodeUnlock removed; onStorageOpenFailed remains on HistoryWait.
        assertFalse("finishUnlock removed with passcodeUnlock", module.contains("fun finishUnlock"))
        assertTrue(
            "HistoryWait still exposes onStorageOpenFailed",
            java.io.File("src/main/java/network/conet/chat/HistoryWait.kt").readText(Charsets.UTF_8).contains("fun onStorageOpenFailed"),
        )
        assertTrue(module.contains("NativeSessionState.onReadyChanged = { MainPoster.post { drainParkedHistory() } }"))
        assertTrue(module.contains("NativeWallet.onLegacyAdoptionFinished = { MainPoster.post { drainParkedHistory() } }"))
        assertTrue(module.contains("VaultSnapshotRefresh.onSnapshotReady = { MainPoster.post { drainParkedHistory() } }"))
        // J74 (D116): the one pwaWalletSync path (plaintext and cipher share it) makes a committed write an unlock event for the locked waits
        assertTrue("a committed sync drains the waits", fn("pwaWalletSyncCommand").contains("MainPoster.post { historyCore.onWalletCommitted() }"))
        assertTrue("the drain follows a committed write only", fn("pwaWalletSyncCommand").contains("if (d.committed && outcome != null) {"))
        assertTrue(fn("kickWarm").contains("warm.prepare { main.post { drainParkedHistory() } }"))
        assertTrue(fn("onWarmDone").contains("main.post { drainParkedHistory() }"))
        for (gone in listOf(
            "waitHistory", "expireHistory", "claimHistory", "class ParkedHistory", "ParkedHistory)", "ParkedHistory?", "HistoryPark.",
            "WAIT_MS", "postDelayed(t", "history_read_unavailable", "lockedPage", "startHistory(", "serveHistoryRead", "serveHistoryLoad", "parkHistory(",
        )) {
            assertFalse("$gone is removed by J71, J72 and the F-round", module.contains(gone))
        }
    }
}
