package network.conet.chat.nativekey

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * rc2.2-qa item 3 (25.52Y.88): the answer while the snapshot is unknown or the store is storage-derived
 * Locked. One test per class: A lifecycle and status, B page-open entries, C family commands, D historical reads, E other keystore
 * commands, and G0 `no_key` (unchanged).
 */
class NoKeyStorageAnswerTest {
    private val unknown: NativeWalletVault.State? = null
    private val locked: NativeWalletVault.State = NativeWalletVault.State.Locked("record_missing")
    private val noKey: NativeWalletVault.State = NativeWalletVault.State.NoKey
    private val ready: NativeWalletVault.State = NativeWalletVault.State.Ready("0x" + "a".repeat(40))

    /** A. Lifecycle commands answer before the gate, so the storage answer does not decide them. */
    @Test
    fun classA_lifecycleIsNotDecidedByTheStorageAnswer() {
        for (name in listOf("hello", "pause", "resume", "destroy")) {
            assertNull("$name with unknown snapshot", NoKeyGate.storageAnswer(name, unknown))
            assertNull("$name with storage lock", NoKeyGate.storageAnswer(name, locked))
        }
    }

    /** A. D91 cont.5: passcodeStatus is unregistered; storageAnswer no longer has a PASSCODE_UNKNOWN branch for it. */
    @Test
    fun classA_passcodeStatusIsNoLongerAStorageAnswerBranch() {
        assertFalse(network.conet.chat.BridgeCommandTable.isRegistered("passcodeStatus"))
        // Unregistered names never reach storageAnswer in the module; if called, they fall into the generic ACK_NOT_READY bucket.
        assertEquals(NoKeyGate.StorageAnswer.ACK_NOT_READY, NoKeyGate.storageAnswer("passcodeStatus", unknown))
        assertEquals(NoKeyGate.StorageAnswer.ACK_NOT_READY, NoKeyGate.storageAnswer("passcodeStatus", locked))
        // Helpers remain for StoreAccountView / internal callers.
        val r = NoKeyGate.passcodeStatusUnknown()
        assertTrue(r.getBoolean("hasKey"))
        assertEquals("not_ready", r.getString("walletState"))
    }

    /** A. walletStatus: not_ready with the unreadable reason, never g1_uninitialized. */
    @Test
    fun classA_walletStatusCarriesUnreadableReason() {
        assertEquals(NoKeyGate.StorageAnswer.WALLET_STATUS_NOT_READY, NoKeyGate.storageAnswer("walletStatus", unknown))
        assertEquals(NoKeyGate.StorageAnswer.WALLET_STATUS_NOT_READY, NoKeyGate.storageAnswer("walletStatus", locked))
        val r = NoKeyGate.walletStatusUnreadable()
        assertEquals("not_ready", r.getString("status"))
        assertEquals("unreadable", r.getString("notReadyReason"))
    }

    /** B. The three page-open entries are not_ready once with an unknown snapshot or a storage lock. The payload is not read. */
    @Test
    fun classB_pageOpenEntriesAreNotReadyWhenUnknownOrLocked() {
        for (name in NoKeyGate.PAGE_OPEN) {
            assertEquals("$name unknown", NoKeyGate.StorageAnswer.ACK_NOT_READY, NoKeyGate.storageAnswer(name, unknown))
            assertEquals("$name locked", NoKeyGate.StorageAnswer.ACK_NOT_READY, NoKeyGate.storageAnswer(name, locked))
        }
    }

    /** B. A known G0 snapshot lets the page-open entries continue (G0 create is never no_key). */
    @Test
    fun classB_pageOpenEntriesContinueWithAKnownNoKeyState() {
        for (name in NoKeyGate.PAGE_OPEN) {
            assertNull("$name with no key", NoKeyGate.storageAnswer(name, noKey))
        }
    }

    /** C. Family commands (25.22.4) and the identity reads are not_ready once while unknown or locked. */
    @Test
    fun classC_familyCommandsAreNotReadyOnceWhenUnknownOrLocked() {
        for (name in listOf("walletSignMessage", "pgpRestoreEvaluate", "pgpRestore", "pgpIdentityCreate", "provisionIdentity", "identityPublic")) {
            assertEquals("$name unknown", NoKeyGate.StorageAnswer.ACK_NOT_READY, NoKeyGate.storageAnswer(name, unknown))
            assertEquals("$name locked", NoKeyGate.StorageAnswer.ACK_NOT_READY, NoKeyGate.storageAnswer(name, locked))
        }
    }

    /**
     * D. Historical reads answer ok:true with source not_ready and no data (25.52DL.1), under unknown and under a storage lock.
     *
     * Scope: this test covers the pure gate-function layer only (NoKeyGate.storageAnswer and NoKeyGate.historySourceNotReady). At the module
     * layer, the same four commands are overridden by routeHistoryWait: they wait (SESSION or LOCKED) and never answer not_ready (J71, protocol
     * item 4 commit 6). That module-level behaviour is covered by the HistoryWaitCore tests and by gate-state-vectors.v3 (G1-NK-K13 and
     * G1-NK-K14, see HistoryV3ParkVectorTest). The assertions below are unchanged on purpose.
     */
    @Test
    fun classD_historicalReadsReturnSourceNotReadyNotAnError() {
        for (name in listOf("historyRead", "historyLoad", "historyLoadOlder", "historyOpenConversation")) {
            assertEquals("$name unknown", NoKeyGate.StorageAnswer.HISTORY_SOURCE_NOT_READY, NoKeyGate.storageAnswer(name, unknown))
            assertEquals("$name locked", NoKeyGate.StorageAnswer.HISTORY_SOURCE_NOT_READY, NoKeyGate.storageAnswer(name, locked))
        }
        val r = NoKeyGate.historySourceNotReady()
        assertEquals(setOf("source"), r.keys().asSequence().toSet())
        assertEquals("not_ready", r.getString("source"))
    }

    /** E. Other keystore commands are not_ready once; clearIdentity keeps its redo path under a storage lock. */
    @Test
    fun classE_otherKeystoreCommandsAreNotReadyOnce() {
        for (name in listOf("send", "sendGroup", "ackInbound", "mailboxCommand", "voiceFrame", "queryPresence", "queryNativeWake")) {
            assertEquals("$name unknown", NoKeyGate.StorageAnswer.ACK_NOT_READY, NoKeyGate.storageAnswer(name, unknown))
            assertEquals("$name locked", NoKeyGate.StorageAnswer.ACK_NOT_READY, NoKeyGate.storageAnswer(name, locked))
        }
        assertEquals(NoKeyGate.StorageAnswer.ACK_NOT_READY, NoKeyGate.storageAnswer("clearIdentity", unknown))
        assertNull("clearIdentity under a storage lock keeps the clear redo", NoKeyGate.storageAnswer("clearIdentity", locked))
    }

    /** G0. A known snapshot with no key: no_key, as before. The storage answer does not change it. */
    @Test
    fun classG0_knownNoKeyStillAnswersNoKey() {
        assertNull(NoKeyGate.storageAnswer("send", noKey))
        assertNull(NoKeyGate.storageAnswer("historyRead", noKey))
        assertEquals(NoKeyGate.NO_KEY, NoKeyGate.answerFor("send", NoKeyGate.Gate.G0))
        assertEquals(NoKeyGate.NO_KEY, NoKeyGate.answerFor("historyRead", NoKeyGate.Gate.G0))
    }

    /** A known, readable record is decided by the gate, not by the storage answer. */
    @Test
    fun knownReadyStateIsDecidedByTheGate() {
        assertNull(NoKeyGate.storageAnswer("send", ready))
        assertNull(NoKeyGate.storageAnswer("historyRead", ready))
        assertNull(NoKeyGate.storageAnswer("walletStatus", ready))
    }
}
