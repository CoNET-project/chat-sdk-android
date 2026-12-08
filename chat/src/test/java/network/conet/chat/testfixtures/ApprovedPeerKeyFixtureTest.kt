package network.conet.chat.testfixtures

import network.conet.chat.nativekey.CallKeyJudgeFlow
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * The approved-peer fixture resolves from the test source set and makes the accept gate pass for its own call only, until its expiry.
 */
class ApprovedPeerKeyFixtureTest {
    private val local = "0x" + "ab".repeat(20)
    private val from = "0x" + "cd".repeat(20)
    private val now = 1_700_000_000_000L

    @Test
    fun anApprovedPeerPassesTheAcceptGateForItsCallOnly() {
        ApprovedPeerKeyFixture.approve(local, "call-fixture-1", "session-fixture-1", from, now + 60_000)
        assertTrue(CallKeyJudgeFlow.shared.passed(local, "call-fixture-1", "session-fixture-1", now))
        assertFalse("another call is not approved", CallKeyJudgeFlow.shared.passed(local, "call-fixture-2", "session-fixture-1", now))
    }

    @Test
    fun anApprovalExpires() {
        ApprovedPeerKeyFixture.approve(local, "call-fixture-3", "session-fixture-3", from, now + 1_000)
        assertFalse(CallKeyJudgeFlow.shared.passed(local, "call-fixture-3", "session-fixture-3", now + 2_000))
    }
}
