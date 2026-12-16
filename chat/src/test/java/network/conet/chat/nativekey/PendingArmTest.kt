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

    private val fp = "a".repeat(40)
    private val sub = "b".repeat(16)
    private val route = "c".repeat(16)
    private val otherRoute = "d".repeat(16)
    private val addr = "e".repeat(8)
    private val mixed = "AbCd0123".repeat(2)

    private fun present(routeId: String? = route, fingerprint: String = fp, subkey: String = sub) =
        ChainIdentityRead.Present(ChainIdentityView(fingerprint, subkey, routeId))

    private fun cand(domain: String, armor: String, ip: String = addr) =
        PendingArm.RouteCandidate(domain, armor, ip)

    private fun match(
        read: ChainIdentityRead,
        roster: List<PendingArm.RouteCandidate>,
        fingerprint: String = fp,
        keyId: String = sub,
    ) = PendingArm.matchIdentity(read, fingerprint, keyId, roster) { it }

    @Test
    fun verifiedMatchAllowsListen() {
        val roster = listOf(cand(route, route), cand(otherRoute, otherRoute))
        val outcome = match(present(), roster)
        assertTrue(outcome is PendingArm.IdentityOutcome.Verified)
        assertEquals(0, (outcome as PendingArm.IdentityOutcome.Verified).nodeIndex)
        assertTrue(PendingArm.canListen(route, roster.size))
    }

    @Test
    fun verifiedMatchIgnoresCaseInIdsAndKeys() {
        val roster = listOf(cand(mixed.lowercase(), mixed.uppercase()), cand(otherRoute, otherRoute))
        assertTrue(match(present(mixed), roster) is PendingArm.IdentityOutcome.Verified)
        assertTrue(match(present(mixed.uppercase()), roster, fingerprint = fp.uppercase(), keyId = sub.uppercase()) is PendingArm.IdentityOutcome.Verified)
    }

    @Test
    fun unknownIsDistinctFromAbsent() {
        val roster = listOf(cand(route, route))
        assertTrue(match(ChainIdentityRead.Unknown, roster) is PendingArm.IdentityOutcome.Unknown)
        assertTrue(match(ChainIdentityRead.Absent, roster) is PendingArm.IdentityOutcome.Absent)
        assertTrue(match(present(null), roster) is PendingArm.IdentityOutcome.Absent)
        assertFalse(match(ChainIdentityRead.Unknown, roster) is PendingArm.IdentityOutcome.Absent)
    }

    @Test
    fun routeMismatchIsConflict() {
        val roster = listOf(cand(route, otherRoute))
        assertTrue(match(present(), roster) is PendingArm.IdentityOutcome.Conflict)
    }

    @Test
    fun missingRosterMatchIsRejectedNotAbsent() {
        val roster = listOf(cand(otherRoute, otherRoute))
        assertTrue(match(present(), roster) is PendingArm.IdentityOutcome.Rejected)
    }

    @Test
    fun localFingerprintOrKeyMismatchIsRejected() {
        val roster = listOf(cand(route, route))
        assertTrue(match(present(), roster, fingerprint = "f".repeat(40)) is PendingArm.IdentityOutcome.Rejected)
        assertTrue(match(present(), roster, keyId = "f".repeat(16)) is PendingArm.IdentityOutcome.Rejected)
        assertTrue(match(present(), roster, fingerprint = "a".repeat(39)) is PendingArm.IdentityOutcome.Rejected)
        assertTrue(match(present(), roster, keyId = "") is PendingArm.IdentityOutcome.Rejected)
    }

    @Test
    fun emptyOrAmbiguousRosterIsRejected() {
        assertTrue(match(present(), emptyList()) is PendingArm.IdentityOutcome.Rejected)
        val dupDomain = listOf(cand(route, route), cand(route.uppercase(), otherRoute))
        assertTrue(match(present(), dupDomain) is PendingArm.IdentityOutcome.Rejected)
    }

    @Test
    fun unrelatedMalformedNodesAreIgnored() {
        val roster = listOf(cand(route, route), cand(otherRoute, ""), cand(mixed, "z".repeat(16)))
        assertTrue(match(present(), roster) is PendingArm.IdentityOutcome.Verified)
    }

    @Test
    fun malformedIdentityOrIdIsRejected() {
        val roster = listOf(cand(route, route))
        assertTrue(match(present("z".repeat(16)), roster) is PendingArm.IdentityOutcome.Rejected)
        assertTrue(match(present(), listOf(cand(route, "c".repeat(15)))) is PendingArm.IdentityOutcome.Rejected)
        assertTrue(match(present(), listOf(cand(route, ""))) is PendingArm.IdentityOutcome.Rejected)
        assertTrue(match(present(), listOf(cand(route, route, " "))) is PendingArm.IdentityOutcome.Rejected)
        assertTrue(match(present(), listOf(cand(route, route, ""))) is PendingArm.IdentityOutcome.Rejected)
        val badFp = ChainIdentityRead.Present(ChainIdentityView("a".repeat(39), sub, route))
        assertTrue(match(badFp, roster) is PendingArm.IdentityOutcome.Rejected)
        val unparsable = PendingArm.matchIdentity(present(), fp, sub, roster) { null }
        assertTrue(unparsable is PendingArm.IdentityOutcome.Rejected)
    }

    @Test
    fun canListenStillRequiresRouteAndNodes() {
        assertFalse(PendingArm.canListen("", 1))
        assertFalse(PendingArm.canListen(route, 0))
    }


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
