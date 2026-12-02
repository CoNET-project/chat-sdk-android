package network.conet.chat.nativekey

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

/**
 * The status bounds of 0.2.34. A silent wait (a passcode not provided, not ready, busy) sends nothing for four minutes, then one
 * identity_pending (reason awaiting_unlock), and nothing more until the registration completes. A counting failure sends retry_later for the first
 * two windows, then identity_pending, and no retry_later after that (debounce). The first identity has no quiet period of its own (no decision).
 */
class FirstIdentitySilenceBoundTest {
    @Before
    fun reset() = FirstIdentityCoordinator.resetAttemptsForTests()

    @Test
    fun aSilentWaitSendsNothingUntilFourMinutesThenIdentityPendingOnce() {
        val w = FiWorld()
        w.lock = { LockState.LOCKED }
        w.keyRead = RegisteredKeyRead.Absent
        w.failOnGenerate = true
        val t0 = w.now
        repeat(2) { assertEquals("retry_later:passcode_not_provided", w.coordinator().run().code) }
        assertTrue("no event in the silent window", w.statuses.isEmpty())
        w.now = t0 + 239_999L
        w.coordinator().run()
        assertTrue("still silent just before four minutes", w.statuses.isEmpty())
        w.now = t0 + 240_000L
        w.coordinator().run()
        assertEquals("one identity_pending at four minutes", listOf("identity_pending"), w.statuses.map { it.state })
        assertEquals("awaiting_unlock", w.statuses.single().reason)
        w.now = t0 + 600_000L
        w.coordinator().run()
        assertEquals("no second identity_pending", 1, w.statuses.size)
    }

    @Test
    fun aRegistrationAfterTheSilentWaitEmitsRegisteredWithItsRegisteringFirst() {
        val w = FiWorld()
        w.lock = { LockState.LOCKED }
        w.keyRead = RegisteredKeyRead.Absent
        val t0 = w.now
        w.coordinator().run()
        w.now = t0 + 240_000L
        w.coordinator().run()
        w.lock = { LockState.UNLOCKED }
        w.identity = { if (w.posts.isEmpty()) ChainIdentityRead.Absent else w.registeredOn(w.pendingIdentity()) }
        assertEquals("registered", w.coordinator().run().code)
        assertEquals(listOf("identity_pending", "registering", "registered"), w.statuses.map { it.state })
    }

    @Test
    fun aCountingFailureIsRetryLaterTwiceThenIdentityPendingAndNoRetryLaterAfterIt() {
        val w = FiWorld()
        w.keyRead = RegisteredKeyRead.Unknown
        repeat(4) { w.coordinator().run() }
        assertEquals(listOf("retry_later", "retry_later", "identity_pending"), w.statuses.map { it.state })
        val first = w.statuses[0]
        assertEquals("read_unavailable", first.reason)
        assertEquals(1, first.attempt)
        assertNotNull("a retry carries its delay", first.retryAfterMs)
        assertEquals(2, w.statuses[1].attempt)
        assertEquals(3, w.statuses[2].attempt)
        assertNull("identity_pending carries no delay", w.statuses[2].retryAfterMs)
    }

    @Test
    fun aSilentWaitInsideACountingRunStartsItsClockAgain() {
        val w = FiWorld()
        w.keyRead = RegisteredKeyRead.Unknown
        w.coordinator().run()
        w.keyRead = RegisteredKeyRead.Absent
        w.lock = { LockState.LOCKED }
        val t0 = w.now
        w.coordinator().run()
        w.now = t0 + 239_000L
        w.coordinator().run()
        assertTrue("the silent clock started at the silent result, not at the counting one", w.statuses.none { it.state == "identity_pending" && it.reason == "awaiting_unlock" })
    }
}
