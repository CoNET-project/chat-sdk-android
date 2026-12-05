package network.conet.chat.nativekey

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.concurrent.atomic.AtomicInteger

/**
 * The pure gates of the pending no-page session (r2 M2 to M5): the arming decision, the route-and-roster condition, and the stale-session verdict.
 * Model plus wiring guard. The interleaving tests run the same pure gate against a stand-in for the main-thread lock; they show the gate's logic
 * under interleavings, not the module's threading. That the module calls the gate inside its lock is checked by PendingStartGuardTest (source
 * guards), not by these tests.
 */
class PendingArmTest {

    private fun gate(
        isCurrent: Boolean = true,
        pending: Boolean = true,
        owns: Boolean = true,
        listenActive: Boolean = false,
        signerReady: Boolean = true,
        canListen: Boolean = true,
    ) = PendingArm.decide(isCurrent, pending, owns, listenActive, signerReady, canListen)

    @Test
    fun aSessionThatIsNoLongerCurrentIsLeftAlone() {
        assertEquals(PendingArm.Action.NONE, gate(isCurrent = false))
    }

    @Test
    fun aCompleteSessionWithoutItsMarkIsLeftAlone() {
        assertEquals(PendingArm.Action.NONE, gate(pending = false))
    }

    @Test
    fun aSessionThatDoesNotOwnTheWalletWaits() {
        assertEquals(PendingArm.Action.NONE, gate(owns = false))
    }

    @Test
    fun anAlreadyActiveListenOnlyClearsTheMark() {
        assertEquals(PendingArm.Action.CLEAR_PENDING, gate(listenActive = true, signerReady = false, canListen = false))
    }

    @Test
    fun aMissingSignerOrRouteOrRosterWaits() {
        assertEquals(PendingArm.Action.WAIT, gate(signerReady = false))
        assertEquals(PendingArm.Action.WAIT, gate(canListen = false))
        assertEquals(PendingArm.Action.WAIT, gate(signerReady = false, canListen = false))
    }

    @Test
    fun aPendingSessionWithSignerRouteAndRosterStarts() {
        assertEquals(PendingArm.Action.START, gate())
    }

    @Test
    fun theListenNeedsRouteAndAtLeastOneNodeOnly() {
        assertFalse(PendingArm.canListen("", 3))
        assertFalse(PendingArm.canListen("-----BEGIN PGP PUBLIC KEY BLOCK-----", 0))
        assertTrue(PendingArm.canListen("-----BEGIN PGP PUBLIC KEY BLOCK-----", 1))
    }

    @Test
    fun aStaleSessionIsClearedOnlyWhenItIsStillCurrentAndNotOwned() {
        assertEquals(StaleSession.Verdict.CLEAR, StaleSession.verdict(stillCurrent = true, owns = false))
        assertEquals(StaleSession.Verdict.KEEP, StaleSession.verdict(stillCurrent = true, owns = true))
        assertEquals(StaleSession.Verdict.CHANGED, StaleSession.verdict(stillCurrent = false, owns = false))
        assertEquals(StaleSession.Verdict.CHANGED, StaleSession.verdict(stillCurrent = false, owns = true))
    }

    /** Model of the module's main thread (not the module itself): the gate and the start run inside one lock, the inputs are written from other threads. */
    private class ArmHarness {
        private val main = Any()
        @Volatile var signerReady = false
        @Volatile var routeAndRoster = false
        @Volatile private var mark = true
        @Volatile private var listenActive = false
        val starts = AtomicInteger(0)
        val pendingMark: Boolean get() = synchronized(main) { mark }

        fun attempt() {
            synchronized(main) {
                when (PendingArm.decide(
                    isCurrent = true, pending = mark, owns = true, listenActive = listenActive,
                    signerReady = signerReady, canListen = routeAndRoster,
                )) {
                    PendingArm.Action.START -> {
                        mark = false
                        listenActive = true
                        starts.incrementAndGet()
                    }
                    PendingArm.Action.CLEAR_PENDING -> mark = false
                    PendingArm.Action.NONE, PendingArm.Action.WAIT -> Unit
                }
            }
        }
    }

    @Test
    fun theListenStartsExactlyOnceWhateverTheInterleaving() {
        repeat(60) {
            val h = ArmHarness()
            val threads = mutableListOf<Thread>()
            threads += Thread { h.signerReady = true }
            threads += Thread { h.routeAndRoster = true }
            repeat(6) { threads += Thread { repeat(300) { h.attempt() } } }
            threads.forEach { it.start() }
            threads.forEach { it.join() }
            h.attempt()
            assertEquals(1, h.starts.get())
            assertFalse(h.pendingMark)
        }
    }

    @Test
    fun theListenNeverStartsWhileTheSignerIsMissing() {
        repeat(20) {
            val h = ArmHarness()
            h.routeAndRoster = true
            val threads = (1..6).map { Thread { repeat(200) { h.attempt() } } }
            threads.forEach { it.start() }
            threads.forEach { it.join() }
            assertEquals(0, h.starts.get())
            assertTrue(h.pendingMark)
        }
    }

    @Test
    fun aSessionInstalledDuringTheCheckIsNeverClearedAfterwards() {
        repeat(40) {
            val lock = Any()
            val old = Any()
            var current: Any = old
            val verdicts = mutableListOf<Pair<StaleSession.Verdict, Boolean>>()
            val replaced = java.util.concurrent.atomic.AtomicBoolean(false)
            val replacer = Thread {
                synchronized(lock) { current = Any() }
                replaced.set(true)
            }
            val checkers = (1..4).map {
                Thread {
                    repeat(200) {
                        synchronized(lock) {
                            val v = StaleSession.verdict(stillCurrent = current === old, owns = false)
                            verdicts += v to replaced.get()
                        }
                    }
                }
            }
            checkers.forEach { it.start() }
            replacer.start()
            replacer.join()
            checkers.forEach { it.join() }
            // Every verdict taken after the replacement is CHANGED; none of them may be CLEAR, which would tear down the new session.
            val afterReplacement = verdicts.filter { it.second }.map { it.first }
            assertFalse(afterReplacement.contains(StaleSession.Verdict.CLEAR))
        }
    }
}
