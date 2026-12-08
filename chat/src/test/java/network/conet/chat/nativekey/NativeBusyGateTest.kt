package network.conet.chat.nativekey

import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

/**
 * The busy provider (contract G1) and the single first step for an admitted offer. Each test uses its own callId: the silenced-offer memory is
 * process-wide, so a shared callId would leak one test's silence into the next.
 */
class NativeBusyGateTest {
    private val local = "0x" + "11".repeat(20)
    private val other = "0x" + "22".repeat(20)

    @Before fun setUp() {
        NativeBusyGate.unregister()
    }

    @After fun tearDown() {
        NativeBusyGate.unregister()
    }

    @Test fun withNoProviderRegisteredTheAnswerIsNotBusy() {
        assertFalse(NativeBusyGate.isBusy("call-g1-none", "sess-g1-none"))
    }

    @Test fun theProviderAnswersAndReceivesTheCallsOwnIds() {
        var seenCall = ""
        var seenSession = ""
        NativeBusyGate.register { c, s ->
            seenCall = c
            seenSession = s
            true
        }
        assertTrue(NativeBusyGate.isBusy("call-g1-ids", "sess-g1-ids"))
        assertEquals("call-g1-ids", seenCall)
        assertEquals("sess-g1-ids", seenSession)
    }

    @Test fun aProviderThatThrowsIsNotBusy() {
        NativeBusyGate.register { _, _ -> throw IllegalStateException("shell gone") }
        assertFalse(NativeBusyGate.isBusy("call-g1-throw", "sess-g1-throw"))
    }

    @Test fun aLaterRegistrationReplacesTheEarlierOne() {
        NativeBusyGate.register { _, _ -> true }
        NativeBusyGate.register { _, _ -> false }
        assertFalse(NativeBusyGate.isBusy("call-g1-replace", "sess-g1-replace"))
    }

    @Test fun withNoProviderAnOfferIsJudgedAndNotSilenced() {
        var judged = 0
        var silent = 0
        val silenced = NativeBusyGate.routeOffer(local, "call-g1-unreg", "sess-g1-unreg", silent = { silent++ }, judge = { judged++ })
        assertFalse(silenced)
        assertEquals(1, judged)
        assertEquals(0, silent)
    }

    @Test fun anOfferWhileNoCallIsBusyIsJudgedAndNotSilenced() {
        NativeBusyGate.register { _, _ -> false }
        var judged = 0
        var silent = 0
        val silenced = NativeBusyGate.routeOffer(local, "call-g1-free", "sess-g1-free", silent = { silent++ }, judge = { judged++ })
        assertFalse(silenced)
        assertEquals(1, judged)
        assertEquals(0, silent)
    }

    @Test fun aBusyOfferIsSilencedAndNeverJudged() {
        NativeBusyGate.register { _, _ -> true }
        var judged = 0
        var silent = 0
        val silenced = NativeBusyGate.routeOffer(local, "call-g1-busy", "sess-g1-busy", silent = { silent++ }, judge = { judged++ })
        assertTrue(silenced)
        assertEquals(0, judged)
        assertEquals(1, silent)
    }

    @Test fun aRedeliveredSilentOfferStaysSilentAfterTheFirstCallEnds() {
        NativeBusyGate.register { _, _ -> true }
        var judged = 0
        var silent = 0
        NativeBusyGate.routeOffer(local, "call-g1-redeliver", "sess-g1-redeliver", silent = { silent++ }, judge = { judged++ })
        // The first call has ended: the device is free again, and the same offer arrives once more.
        NativeBusyGate.register { _, _ -> false }
        val again = NativeBusyGate.routeOffer(local, "call-g1-redeliver", "sess-g1-redeliver", silent = { silent++ }, judge = { judged++ })
        assertTrue(again)
        assertEquals(2, silent)
        assertEquals(0, judged)
    }

    @Test fun theSilentMemoryIsPerAccount() {
        NativeBusyGate.register { _, _ -> true }
        NativeBusyGate.routeOffer(local, "call-g1-account", "sess-g1-account", silent = {}, judge = {})
        NativeBusyGate.register { _, _ -> false }
        var judged = 0
        val silenced = NativeBusyGate.routeOffer(other, "call-g1-account", "sess-g1-account", silent = {}, judge = { judged++ })
        assertFalse(silenced)
        assertEquals(1, judged)
    }

    @Test fun theSilentMemoryIsBoundedAndForgetsTheOldest() {
        NativeBusyGate.register { _, _ -> true }
        for (i in 0..256) {
            NativeBusyGate.routeOffer(local, "call-g1-bound-$i", "sess-g1-bound", silent = {}, judge = {})
        }
        NativeBusyGate.register { _, _ -> false }
        var judgedOldest = 0
        var silentNewest = 0
        NativeBusyGate.routeOffer(local, "call-g1-bound-0", "sess-g1-bound", silent = {}, judge = { judgedOldest++ })
        NativeBusyGate.routeOffer(local, "call-g1-bound-256", "sess-g1-bound", silent = { silentNewest++ }, judge = {})
        assertEquals("the oldest silenced offer is forgotten past the bound", 1, judgedOldest)
        assertEquals("the newest is still remembered", 1, silentNewest)
    }
}
