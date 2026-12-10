package network.conet.chat

import network.conet.chat.nativekey.CallKeyJudgeFlow
import network.conet.chat.nativekey.CallerKeyJudge
import network.conet.chat.nativekey.Eip191Signer
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Test

/** The accept front gate: a call is accepted only after its caller key judgement passed (pass_*); any other state is refused with not_approved. */
class VoiceV4AcceptKeyGateTest {
    @get:org.junit.Rule
    val relayFixtures = VoiceV4RelayTestFixtures.rule()
    private val vector by lazy { JSONObject(javaClass.classLoader!!.getResource("voice-v4/vectors/lifecycle/native-bridge-r4.json")!!.readText()) }
    private val now = 1796256001000L
    private val calleeKey = ByteArray(32) { 0x22 }
    private val sample by lazy { vector.getJSONObject("acceptReady").getJSONObject("payload").getJSONObject("accept") }
    private val baseOffer by lazy { vector.getJSONObject("incoming").getJSONObject("payload").getJSONObject("offer") }
    private val callee by lazy { baseOffer.getString("to") }

    private fun sign(text: String): String? = Eip191Signer.sign(calleeKey, text.toByteArray(Charsets.UTF_8))
    private fun prepared(role: String) = JSONObject(sample.getJSONObject(role).toString()).also { it.remove("auth"); it.remove("relay"); it.remove("relayArmor") }

    /** A copy of the offer with its own call ids, so each case has a verdict key of its own. */
    private fun offerWith(n: Int): JSONObject =
        JSONObject(baseOffer.toString()).put("callId", "%032x".format(n)).put("sessionId", "%032x".format(n + 1000))

    private fun settle(o: JSONObject, v: CallerKeyJudge.Verdict, expiresAt: Long = now + 60_000L) =
        CallKeyJudgeFlow.shared.settleNow(callee, o.getString("callId"), o.getString("sessionId"), o.getString("from"), expiresAt, v)

    private fun create(o: JSONObject): JSONObject = VoiceV4AcceptFactory.create(
        o, prepared("ev"), prepared("eV"),
        sample.getJSONObject("ev").getString("relayArmor"),
        sample.getJSONObject("eV").getString("relayArmor"),
        callee, now, o.getLong("expiresAt") / 1000, 1000, 60, ::sign)

    @Test fun withoutAVerdictAcceptIsRefused() {
        assertEquals("not_approved", create(offerWith(101)).getString("error"))
    }

    @Test fun aDeniedCallIsRefused() {
        val o = offerWith(102)
        settle(o, CallerKeyJudge.Verdict.DENY_MISMATCH)
        assertEquals("not_approved", create(o).getString("error"))
    }

    @Test fun anUnconfirmedCallIsRefused() {
        val o = offerWith(103)
        settle(o, CallerKeyJudge.Verdict.UNCONFIRMED)
        assertEquals("not_approved", create(o).getString("error"))
    }

    @Test fun anExpiredPassIsRefused() {
        val o = offerWith(104)
        settle(o, CallerKeyJudge.Verdict.PASS_FIRST_CONTACT, expiresAt = now - 1)
        assertEquals("not_approved", create(o).getString("error"))
    }

    /** A deny settled before any observer is registered is still kept by the flow, and the accept gate refuses the call. */
    @Test fun aDenyBeforeRegistrationStillRefusesAccept() {
        val o = offerWith(105)
        settle(o, CallerKeyJudge.Verdict.DENY_MISMATCH)
        assertEquals(CallerKeyJudge.Verdict.DENY_MISMATCH, CallKeyJudgeFlow.shared.verdict(callee, o.getString("callId"), o.getString("sessionId"), now))
        assertEquals("not_approved", create(o).getString("error"))
    }
}
