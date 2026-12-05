package network.conet.chat

import network.conet.chat.nativekey.MnemonicSetStore
import network.conet.chat.nativekey.NativeWalletVault
import network.conet.chat.nativekey.NoKeyGate
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Protocol item 4, ⑩ (parity): the facts a history request reads, built by [HistoryGateFacts.of] from a [NativeWalletVault.State] and a
 * [MnemonicSetStore.Current], and the verdict they give. Each row names the branch of handleCommandInner it mirrors: the storage check (storageAnswer),
 * the G0 store check (commandGate, read only on G0) and the gate answer (answerFor). The module's historyFacts calls this same function.
 */
class HistoryGateFactsTest {
    private val eoa = "0x00000000000000000000000000000000000000a1"
    private val storeV3 = MnemonicSetStore.Current.Found(eoa, MnemonicSetStore.Kind.V3, "{}", 0)
    private val storePlain = MnemonicSetStore.Current.Found(eoa, MnemonicSetStore.Kind.PLAIN, "phrase", 0)

    private fun facts(
        snap: NativeWalletVault.State?,
        store: MnemonicSetStore.Current = MnemonicSetStore.Current.Absent,
        keyOnly: Boolean = false,
        sessionReady: Boolean = false,
        readyEoa: String? = null,
        settled: Boolean = true,
        inFlight: Boolean = false,
        redoBlocked: Boolean = false,
    ): HistoryFacts = HistoryGateFacts.of("historyRead", redoBlocked, snap, keyOnly, sessionReady, readyEoa, settled, inFlight) { store }

    private fun verdict(f: HistoryFacts): String = when (val v = HistoryWaitJudge.judge(f)) {
        is HistoryVerdict.Park -> v.wait.name
        HistoryVerdict.Serve -> "SERVE"
        HistoryVerdict.NoKey -> "NO_KEY"
    }

    @Test
    fun anUnknownSnapshotIsNotKnownAndWaitsForTheSession() {
        // handleCommandInner: snap == null schedules the refresh and takes the SESSION hint.
        val f = facts(snap = null)
        assertFalse(f.snapshotKnown)
        assertEquals("SESSION", verdict(f))
    }

    @Test
    fun aStorageLockedSnapshotWaitsForTheUnlock() {
        // storageAnswer(historyRead, Locked) = HISTORY_SOURCE_NOT_READY; with a known snapshot the module routes LOCKED.
        val f = facts(snap = NativeWalletVault.State.Locked("keystore_unreadable"))
        assertTrue(f.storageLocked)
        assertEquals("LOCKED", verdict(f))
    }

    @Test
    fun aReadyAccountWithItsSessionIsDispatchedAndServed() {
        // gateOf(Ready, session ready) = G2; answerFor(historyRead, G2) = dispatch.
        val f = facts(snap = NativeWalletVault.State.Ready(eoa), sessionReady = true, readyEoa = eoa)
        assertEquals("dispatch", f.answer)
        assertEquals("SERVE", verdict(f))
    }

    @Test
    fun aReadyAccountWithoutItsSessionIsNotReadyAndWaitsForTheSession() {
        // gateOf(Ready, no session) = G1; answerFor = not_ready. The store is not read on this path, so storeIsV3 is false.
        val f = facts(snap = NativeWalletVault.State.Ready(eoa), sessionReady = false)
        assertEquals(NoKeyGate.NOT_READY, f.answer)
        assertFalse(f.storeIsV3)
        assertEquals("SESSION", verdict(f))
    }

    @Test
    fun aKeyOnlyRecordIsG1AndWaitsForTheSession() {
        // gateOf(Ready, keyOnly) = G1 (a key without a phrase): not_ready.
        val f = facts(snap = NativeWalletVault.State.Ready(eoa), keyOnly = true, sessionReady = true, readyEoa = eoa)
        assertEquals(NoKeyGate.NOT_READY, f.answer)
        assertEquals("SESSION", verdict(f))
    }

    @Test
    fun aNoKeyWithNoStoreIsG0AndAnswersNoKey() {
        // gateOf(NoKey) = G0; commandGate keeps G0 for an absent store; answerFor(G0) = no_key.
        val f = facts(snap = NativeWalletVault.State.NoKey)
        assertEquals(NoKeyGate.NO_KEY, f.answer)
        assertEquals("NO_KEY", verdict(f))
    }

    @Test
    fun aNoKeyWhileTheLegacyAdoptionIsOpenWaitsForTheSessionNotNoKey() {
        // handleCommandInner: a no_key answer during an open adoption is not final (N5(2)): SESSION, marked as a gate wait.
        val settling = facts(snap = NativeWalletVault.State.NoKey, settled = false)
        assertTrue(settling.adoptionOpen)
        assertEquals("SESSION", verdict(settling))
        val inFlight = facts(snap = NativeWalletVault.State.NoKey, inFlight = true)
        assertTrue(inFlight.adoptionOpen)
        assertEquals("SESSION", verdict(inFlight))
    }

    @Test
    fun aNoKeyWithAPasscodeSetThatIsNotUnlockedIsLockedNotNoKey() {
        // commandGate(G0, V3, no readyEoa) = G1 (not_ready); StoreAccountView gives a V3 view, so storeIsV3 and the request waits LOCKED.
        val f = facts(snap = NativeWalletVault.State.NoKey, store = storeV3, readyEoa = null)
        assertEquals(NoKeyGate.NOT_READY, f.answer)
        assertTrue(f.storeIsV3)
        assertEquals("LOCKED", verdict(f))
    }

    @Test
    fun aNoKeyWithAPasscodeSetUnlockedForItsAccountIsServed() {
        // commandGate(G0, V3, readyEoa == eoa, session ready) = G2: dispatch. storeIsV3 still names the set.
        val f = facts(snap = NativeWalletVault.State.NoKey, store = storeV3, sessionReady = true, readyEoa = eoa)
        assertEquals("dispatch", f.answer)
        assertTrue(f.storeIsV3)
        assertEquals("SERVE", verdict(f))
    }

    @Test
    fun aNoKeyWithAPlainSetIsAnAccountAndIsDispatched() {
        // commandGate(G0, PLAIN) = G2: dispatch, and the set is not a passcode set.
        val f = facts(snap = NativeWalletVault.State.NoKey, store = storePlain)
        assertEquals("dispatch", f.answer)
        assertFalse(f.storeIsV3)
        assertEquals("SERVE", verdict(f))
    }

    @Test
    fun aNoKeyWithAnUnreadableStoreIsNotReadyNeverNoKey() {
        // commandGate(G0, Unknown) = G1: not_ready, never no_key; the unreadable set is not a v3 set.
        val f = facts(snap = NativeWalletVault.State.NoKey, store = MnemonicSetStore.Current.Unknown("store_unreadable"))
        assertEquals(NoKeyGate.NOT_READY, f.answer)
        assertFalse(f.storeIsV3)
        assertEquals("SESSION", verdict(f))
    }

    @Test
    fun aBlockedRedoSuspendsTheRequestWhateverTheStateIs() {
        // N3: the redo check comes before any storage or gate check.
        assertEquals("CLEAR", verdict(facts(snap = NativeWalletVault.State.NoKey, redoBlocked = true)))
        assertEquals("CLEAR", verdict(facts(snap = null, redoBlocked = true)))
    }

    @Test
    fun theStoreIsReadOnlyOnTheNoKeyPath() {
        // handleCommandInner reads the store only on G0 (F9b keeps that read on the main thread, as a residual).
        var reads = 0
        HistoryGateFacts.of("historyRead", false, NativeWalletVault.State.Ready(eoa), false, true, eoa, true, false) {
            reads++
            MnemonicSetStore.Current.Absent
        }
        assertEquals(0, reads)
        HistoryGateFacts.of("historyRead", false, NativeWalletVault.State.NoKey, false, false, null, true, false) {
            reads++
            MnemonicSetStore.Current.Absent
        }
        assertEquals(1, reads)
    }
}
