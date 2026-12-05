package network.conet.chat

import network.conet.chat.nativekey.NoKeyGate
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Protocol item 4, commit 9 (N2, N3, N4): the gate verdict table of a history request, judged again on every event, and a drain whose middle item
 * throws. The pure table is what the module's serve applies; the module supplies the facts (HistoryFacts) from the snapshot and the store.
 */
class HistoryWaitJudgeTest {
    private fun facts(
        redoBlocked: Boolean = false,
        snapshotKnown: Boolean = true,
        storageLocked: Boolean = false,
        answer: String = "dispatch",
        storeIsV3: Boolean = false,
        adoptionOpen: Boolean = false,
    ) = HistoryFacts(redoBlocked, snapshotKnown, storageLocked, answer, storeIsV3, adoptionOpen)

    /** The verdict as a name: the wait it parks, SERVE, or NO_KEY. */
    private fun verdict(f: HistoryFacts): String = when (val v = HistoryWaitJudge.judge(f)) {
        is HistoryVerdict.Park -> v.wait.name
        HistoryVerdict.Serve -> "SERVE"
        HistoryVerdict.NoKey -> "NO_KEY"
    }

    @Test
    fun aBlockedRedoSuspendsTheRequestWhateverElseTheGateSays() {
        assertEquals("CLEAR", verdict(facts(redoBlocked = true, answer = NoKeyGate.NO_KEY)))
    }

    @Test
    fun anUnknownSnapshotWaitsForTheSessionAndIsNeverNoKeyWhileTheAdoptionIsOpen() {
        // N5(2): an unknown snapshot is SESSION, not no_key.
        assertEquals("SESSION", verdict(facts(snapshotKnown = false)))
        assertEquals("SESSION", verdict(facts(snapshotKnown = false, answer = NoKeyGate.NO_KEY, adoptionOpen = true)))
    }

    @Test
    fun aStorageLockedSnapshotWaitsForTheUnlock() {
        assertEquals("LOCKED", verdict(facts(storageLocked = true)))
    }

    @Test
    fun aGateNoKeyWaitsForTheSessionWhileTheAdoptionIsOpenAndAnswersNoKeyOnceItSettles() {
        // N5(2): G0 during the adoption is SESSION; once the adoption has settled, the same gate answers no_key.
        assertEquals("SESSION", verdict(facts(answer = NoKeyGate.NO_KEY, adoptionOpen = true)))
        assertEquals("NO_KEY", verdict(facts(answer = NoKeyGate.NO_KEY, adoptionOpen = false)))
    }

    @Test
    fun aNotReadyGateWaitsForTheUnlockOnAPasscodeAccountAndForTheSessionOtherwise() {
        assertEquals("LOCKED", verdict(facts(answer = NoKeyGate.NOT_READY, storeIsV3 = true)))
        assertEquals("SESSION", verdict(facts(answer = NoKeyGate.NOT_READY)))
    }

    @Test
    fun aServableGateServesTheRequest() {
        assertEquals("SERVE", verdict(facts(answer = "dispatch")))
    }

    @Test
    fun aThrowingItemIsAnsweredWithItsOwnCodeAndTheItemsAroundItStillRun() {
        // N4: a drain whose middle item throws answers only that item, with its failure code; the scrubbed hook sees the class name only.
        val failures = ArrayList<Throwable>()
        val registry = HistoryParkRegistry<String>(onItemFailed = { failures.add(it) })
        val answers = ArrayList<String>()
        fun item(name: String, kind: HistoryParkRegistry.Kind, serve: (HistoryParkRegistry.Entry<String>) -> Unit) =
            HistoryParkRegistry.Entry(
                reqId = name,
                kind = kind,
                wait = HistoryParkRegistry.Wait.SESSION,
                owner = "o",
                serve = serve,
                reply = { ok, _, error -> answers.add("$name:$ok:$error") },
            )
        registry.park(item("a", HistoryParkRegistry.Kind.READ) { e -> e.answer(true, "x", null) })
        registry.park(item("b", HistoryParkRegistry.Kind.LOAD) { throw IllegalStateException("boom") })
        registry.park(item("c", HistoryParkRegistry.Kind.READ) { e -> e.answer(true, "y", null) })
        registry.drain()
        assertEquals(listOf("a:true:null", "b:false:history_load_incomplete", "c:true:null"), answers)
        assertEquals(0, registry.size())
        assertEquals(listOf("IllegalStateException"), failures.map { it.javaClass.simpleName })
    }

    @Test
    fun aGateWaitIsMarkedSoAStartFailureDoesNotEndIt() {
        // F4: the unknown snapshot and the open-adoption no_key are gate waits; a storage lock is not.
        assertTrue((HistoryWaitJudge.judge(facts(snapshotKnown = false)) as HistoryVerdict.Park).gate)
        assertTrue((HistoryWaitJudge.judge(facts(answer = NoKeyGate.NO_KEY, adoptionOpen = true)) as HistoryVerdict.Park).gate)
        assertFalse((HistoryWaitJudge.judge(facts(storageLocked = true)) as HistoryVerdict.Park).gate)
    }
}
