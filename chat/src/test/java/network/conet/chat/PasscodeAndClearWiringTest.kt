package network.conet.chat

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/**
 * Protocol item 4, commit 9 (N3, N5, N7): source guards over the module and the wait core, with line comments removed. The module needs an Android
 * Context, so the wiring is checked as text here; the behaviour is in HistoryWaitEventsTest and HistoryWaitJudgeTest.
 */
class PasscodeAndClearWiringTest {
    private fun code(path: String): String = File(path).readLines().filterNot { it.trim().startsWith("//") }.joinToString("\n")

    private val module = code("src/main/java/network/conet/chat/BeamioConetChatModule.kt")
    private val waits = code("src/main/java/network/conet/chat/HistoryWait.kt")

    /** D91 cont.5: passcodeUnlock / finishUnlock bridge paths are removed. Storage failures still end locked waits via HistoryWait. */
    @Test
    fun thePasscodeUnlockFinishPathIsRemoved() {
        assertFalse(module.contains("private fun passcodeUnlockAnswer("))
        assertFalse(module.contains("internal fun finishUnlock("))
        assertFalse(module.contains("PasscodeCommandFlow.Unlock"))
        val storage = waits.substringAfter("    fun onStorageOpenFailed(").substringBefore("    /**")
        assertTrue(storage.contains("registry.rewaitWhere({ it.owner === owner && it.wait == HistoryParkRegistry.Wait.LOCKED }, HistoryParkRegistry.Wait.STORE)"))
        assertTrue(storage.contains("registry.failWhere({ it.owner === owner && it.wait == HistoryParkRegistry.Wait.STORE }, { it.kind.failCode })"))
    }

    @Test
    fun aRedoThatIsNoLongerBlockedDrainsTheHistoryRequestsWaitingForIt() {
        // N3: retryClearRedo drains once the redo is no longer blocked.
        val redo = module.substringAfter("private fun retryClearRedoLocked(ctx: Context) {").substringBefore("    /** The account of the active pointer")
        assertTrue(redo.contains("if (!clearRedoBlocked) main.post { drainParkedHistory() }"))
    }

    @Test
    fun aBlockedRedoSuspendsAHistoryRequestAndAParkedClearWaitDrivesItsOwnRedo() {
        // N3: a history command waits (Wait.CLEAR) while the redo is blocked; the other commands keep not_ready. The parked wait schedules its redo.
        assertTrue(module.contains("routeHistoryWait(context, type, body, HistoryParkRegistry.Wait.CLEAR)"))
        val sched = module.substringAfter("private fun scheduleClearRedo(ctx: Context) {").substringBefore("\n    }\n")
        assertTrue(sched.contains("pgpMigrateWorker.execute"))
        assertTrue(module.contains("if (verdict is HistoryVerdict.Park && verdict.wait == HistoryParkRegistry.Wait.CLEAR) scheduleClearRedo(ctx)"))
    }

    @Test
    fun theFirstServeOfAHistoryRequestIsPostedToTheMainThreadAndReadsItsOwnerThere() {
        // N7, F2: start() posts the first serve, the thread of every drain, and the owner is read inside that post, not on the caller's thread.
        val start = waits.substringAfter("    fun start(").substringBefore("    /**\n     * The store reported NotReady")
        assertTrue(start.contains("post {\n            e.owner = currentOwner()\n            registry.serveItem(e)\n        }"))
        // The entry is built with no owner; only the posted serve reads it (the posted line itself contains "owner = currentOwner()").
        assertTrue(start.contains("owner = null, serve = serve"))
        assertFalse(start.contains("wait = hint, owner = currentOwner()"))
    }

    @Test
    fun aClearRedoFromTheCommandThreadAndFromTheScheduledWorkerEntersOneLockedRedo() {
        // F9a: retryClearRedo is the single entry, and its body runs under the lock.
        assertTrue(module.contains("private fun retryClearRedo(ctx: Context) = synchronized(clearRedoLock) { retryClearRedoLocked(ctx) }"))
    }

    @Test
    fun aHistoryVerdictSchedulesTheSnapshotRefreshForAGateWait() {
        // F4: the gate wait asks for the snapshot, so the drain judges it again.
        val verdict = module.substringAfter("private fun historyVerdict(ctx: Context, type: String): HistoryVerdict {").substringBefore("\n    }\n")
        assertTrue(verdict.contains("if (verdict is HistoryVerdict.Park && verdict.gate) scheduleSnapshotRefresh(ctx)"))
    }
}
