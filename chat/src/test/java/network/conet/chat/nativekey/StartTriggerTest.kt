package network.conet.chat.nativekey

import org.junit.Assert.assertEquals
import org.junit.Test

/** The reason-to-trigger whitelist (r2 R2-11): only the two shell reasons may open a pending session; every other string is the fail-closed wake. */
class StartTriggerTest {

    @Test
    fun theTwoShellReasonsMapToTheirTriggers() {
        assertEquals("pwaWalletSync", StartTrigger.REASON_PWA_WALLET_SYNC)
        assertEquals("coldStart", StartTrigger.REASON_COLD_START)
        assertEquals(StartTrigger.PWA_SYNC, StartTrigger.of("pwaWalletSync"))
        assertEquals(StartTrigger.COLD_START, StartTrigger.of("coldStart"))
    }

    @Test
    fun everyOtherReasonIsTheFailClosedWake() {
        val others = listOf("", "incomingCall", "callEndPush", "lateCallPush", "foreground", "PWAWALLETSYNC", "pwaWalletSync ", "coldstart", "null")
        for (reason in others) {
            assertEquals("reason=[$reason]", StartTrigger.WAKE, StartTrigger.of(reason))
        }
    }
}
