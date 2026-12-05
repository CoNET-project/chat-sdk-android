package network.conet.chat

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class SessionRouteRefreshTest {
    private val verifiedRoute = "-----BEGIN PGP PUBLIC KEY BLOCK-----\nsynthetic-route"

    @Test
    fun lateVerifiedRouteMovesSameAccountSessionFromMissingToReady() {
        assertEquals(
            verifiedRoute,
            SessionRouteRefresh.verifiedRouteForSession(
                sessionEoa = "0xAbC",
                activeSessionEoa = "0xabc",
                registeredEoa = "0xABC",
                routeArmor = verifiedRoute,
            ),
        )
    }

    @Test
    fun lateRouteFromPriorAccountIsRejectedAfterSessionSwitch() {
        assertNull(
            SessionRouteRefresh.verifiedRouteForSession(
                sessionEoa = "0xabc",
                activeSessionEoa = "0xdef",
                registeredEoa = "0xabc",
                routeArmor = verifiedRoute,
            ),
        )
    }

    @Test
    fun routeForAnotherAccountAndMalformedArmorAreRejected() {
        assertNull(SessionRouteRefresh.verifiedRouteForSession("0xabc", "0xabc", "0xdef", verifiedRoute))
        assertNull(SessionRouteRefresh.verifiedRouteForSession("0xabc", "0xabc", "0xabc", "synthetic-invalid"))
    }

    @Test
    fun listenerFailureDiagnosticsUseSafeStageNames() {
        assertEquals(
            SessionRouteRefresh.FailureStage.MISSING_OWN_ROUTE,
            SessionRouteRefresh.failureStage(IllegalStateException("missing_own_route")),
        )
        assertEquals(
            SessionRouteRefresh.FailureStage.NO_ENTRY_KEY,
            SessionRouteRefresh.failureStage(IllegalStateException("no_entry_key")),
        )
        assertEquals(
            SessionRouteRefresh.FailureStage.SSE_OPEN,
            SessionRouteRefresh.failureStage(
                SessionRouteRefresh.StageFailure(
                    SessionRouteRefresh.FailureStage.SSE_OPEN,
                    IllegalStateException("synthetic transport detail"),
                ),
            ),
        )
        assertEquals(
            SessionRouteRefresh.FailureStage.OTHER,
            SessionRouteRefresh.failureStage(IllegalStateException("synthetic sensitive detail")),
        )
    }
}
