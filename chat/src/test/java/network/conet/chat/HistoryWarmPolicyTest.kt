package network.conet.chat

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Protocol item 4 (no-page history prewarm): the pure start and retry gate. These tests run the production function [HistoryWarm.decide]
 * directly; they say nothing about the module's threads (the module calls the gate inside its lock; see ListenConcurrencyGateTest for that
 * wiring guard).
 */
class HistoryWarmPolicyTest {
    private fun decide(
        warmAllowed: Boolean = true,
        hasPageHistory: Boolean = false,
        destroyed: Boolean = false,
        signerReady: Boolean = true,
        state: HistoryWarm.State = HistoryWarm.State.IDLE,
        attempts: Int = 0,
        lastAttemptMs: Long = 0L,
        nowMs: Long = 0L,
    ) = HistoryWarm.decide(warmAllowed, hasPageHistory, destroyed, signerReady, state, attempts, lastAttemptMs, nowMs)

    @Test
    fun theParametersArePinned() {
        assertEquals(30_000L, HistoryWarm.BUDGET_MS)
        assertEquals(3, HistoryWarm.MAX_ATTEMPTS)
        assertEquals(30_000L, HistoryWarm.gapAfter(1))
        assertEquals(120_000L, HistoryWarm.gapAfter(2))
        assertEquals(300_000L, HistoryWarm.gapAfter(3))
    }

    @Test
    fun aFirstStartRunsWhenEverythingIsReady() {
        assertEquals(HistoryWarm.Decision.START, decide())
    }

    @Test
    fun aWakeSessionNeverStarts() {
        // T3: a session created by a WAKE trigger is not warm-allowed.
        assertEquals(HistoryWarm.Decision.NONE, decide(warmAllowed = false))
    }

    @Test
    fun aSessionWithAPageHistoryStoreNeverStarts() {
        // M4: once the page's store exists, the prewarm must not open a second store on the same file.
        assertEquals(HistoryWarm.Decision.NONE, decide(hasPageHistory = true))
        assertEquals(HistoryWarm.Decision.NONE, decide(hasPageHistory = true, state = HistoryWarm.State.FAILED, attempts = 1, nowMs = 999_999L))
    }

    @Test
    fun aDestroyedSessionNeverStarts() {
        assertEquals(HistoryWarm.Decision.NONE, decide(destroyed = true))
    }

    @Test
    fun withoutASignerNothingStarts() {
        assertEquals(HistoryWarm.Decision.NONE, decide(signerReady = false))
    }

    @Test
    fun aRunningPassIsSingleFlight() {
        assertEquals(HistoryWarm.Decision.NONE, decide(state = HistoryWarm.State.RUNNING))
    }

    @Test
    fun terminalStatesNeverRestart() {
        assertEquals(HistoryWarm.Decision.NONE, decide(state = HistoryWarm.State.OK, attempts = 1))
        assertEquals(HistoryWarm.Decision.NONE, decide(state = HistoryWarm.State.EMPTY_CONFIRMED, attempts = 1))
        assertEquals(HistoryWarm.Decision.NONE, decide(state = HistoryWarm.State.CLOSED, attempts = 1))
    }

    @Test
    fun aFailedOrIncompletePassWaitsForItsGapThenRetries() {
        // T7: the gap after attempt 1 is 30 s.
        assertEquals(HistoryWarm.Decision.WAIT, decide(state = HistoryWarm.State.FAILED, attempts = 1, lastAttemptMs = 0, nowMs = 29_999))
        assertEquals(HistoryWarm.Decision.START, decide(state = HistoryWarm.State.FAILED, attempts = 1, lastAttemptMs = 0, nowMs = 30_000))
        // The gap after attempt 2 is 2 min.
        assertEquals(HistoryWarm.Decision.WAIT, decide(state = HistoryWarm.State.INCOMPLETE, attempts = 2, lastAttemptMs = 0, nowMs = 119_999))
        assertEquals(HistoryWarm.Decision.START, decide(state = HistoryWarm.State.INCOMPLETE, attempts = 2, lastAttemptMs = 0, nowMs = 120_000))
    }

    @Test
    fun aRetryIsCappedAtThreeAttempts() {
        // T7: after the third attempt no further retry, however long the wait.
        assertEquals(HistoryWarm.Decision.NONE, decide(state = HistoryWarm.State.FAILED, attempts = 3, lastAttemptMs = 0, nowMs = 10_000_000))
        assertEquals(HistoryWarm.Decision.START, decide(state = HistoryWarm.State.FAILED, attempts = 2, lastAttemptMs = 0, nowMs = 300_000))
    }

    @Test
    fun withoutAnAttemptRecordedAFailedStateStartsAtOnce() {
        assertEquals(HistoryWarm.Decision.START, decide(state = HistoryWarm.State.FAILED, attempts = 0))
    }

    @Test
    fun theResultMapsToTheSessionState() {
        assertEquals(HistoryWarm.State.OK, HistoryWarm.afterResult(BeamioConetChatHistoryStore.WarmResult.OK))
        assertEquals(HistoryWarm.State.EMPTY_CONFIRMED, HistoryWarm.afterResult(BeamioConetChatHistoryStore.WarmResult.EMPTY_CONFIRMED))
        assertEquals(HistoryWarm.State.INCOMPLETE, HistoryWarm.afterResult(BeamioConetChatHistoryStore.WarmResult.INCOMPLETE))
        assertEquals(HistoryWarm.State.FAILED, HistoryWarm.afterResult(BeamioConetChatHistoryStore.WarmResult.FAILED))
        assertEquals(HistoryWarm.State.CLOSED, HistoryWarm.afterResult(BeamioConetChatHistoryStore.WarmResult.CANCELLED))
    }
    @Test
    fun aFailedBuildReportsToTheCallerAndNoStoreIsReturned() {
        var failed = 0
        val thrown = runCatching {
            HistoryWarm.replaceStore(null, onFailed = { failed++ }) { error("build failed") }
        }.exceptionOrNull()
        assertTrue(thrown is IllegalStateException)
        assertEquals(1, failed)
    }
}
