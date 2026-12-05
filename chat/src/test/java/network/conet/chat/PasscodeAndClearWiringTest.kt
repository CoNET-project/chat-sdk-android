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

    @Test
    fun aWrongPasscodeIsRefusedAndDoesNotEndTheLockedWaits() {
        // N5(1), J58: a lock is not an error. The Fail branch of the passcode unlock refuses; only the failed finish of a verified unlock ends them.
        val answer = module.substringAfter("private fun passcodeUnlockAnswer(").substringBefore("internal fun finishUnlock(")
        val fail = answer.substringAfter("is network.conet.chat.passcode.PasscodeCommandFlow.Unlock.Fail ->").substringBefore("\n")
        assertTrue(fail.contains("refuse(u.code)"))
        assertFalse(answer.contains("onUnlockFailed"))
        assertEquals("the locked waits end only on the failed finish of a verified unlock", 1, Regex("historyCore\\.onUnlockFailed").findAll(module).count())
    }

    @Test
    fun aVerifiedUnlockThatIsNotReadyEndsTheLockedWaitsWithTheirKindCode() {
        val finish = module.substringAfter("internal fun finishUnlock(").substringBefore("main.post { drainParkedHistory() }")
        assertTrue(finish.contains("main.post { historyCore.onUnlockFailed() }"))
    }

    @Test
    fun aRedoThatIsNoLongerBlockedDrainsTheHistoryRequestsWaitingForIt() {
        // N3: retryClearRedo drains once the redo is no longer blocked.
        val redo = module.substringAfter("private fun retryClearRedo(ctx: Context) {").substringBefore("    /** The account of the active pointer")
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
    fun theFirstServeOfAHistoryRequestIsPostedToTheMainThread() {
        // N7: start() posts the first serve, the thread of every drain.
        val start = waits.substringAfter("    fun start(").substringBefore("    /**\n     * The store reported NotReady")
        assertTrue(start.contains("post { serve(e) }"))
    }
}
