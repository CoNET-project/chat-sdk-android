package network.conet.chat.testfixtures

import network.conet.chat.nativekey.CallKeyJudgeFlow
import network.conet.chat.nativekey.CallerKeyJudge

/**
 * An approved peer key for one call, for consumer tests (the shell's accept tests). The fixture records the verdict an approved peer gets
 * ([CallerKeyJudge.Verdict.PASS_SAME]) through the flow's own settle path, so the accept gate ([CallKeyJudgeFlow.passed]) passes for this call.
 *
 * It is a test artifact only: it adds no production API, and the release variant does not contain it.
 */
object ApprovedPeerKeyFixture {
    /** Approves [from] as the caller of the call [callId] / [sessionId] received by [localEoa], until [expiresAtMs]. */
    fun approve(localEoa: String, callId: String, sessionId: String, from: String, expiresAtMs: Long) {
        CallKeyJudgeFlow.shared.settleNow(localEoa, callId, sessionId, from, expiresAtMs, CallerKeyJudge.Verdict.PASS_SAME)
    }
}
