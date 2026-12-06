package network.conet.chat

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Before
import org.junit.Test

/**
 * Shared three-SDK non-offer admission vectors — product functions only (D91).
 * Source: voice-v4/vectors/wire/non-offer-admission-shared.json
 */
class VoiceV4NonOfferAdmissionVectorTest {
    private val shared: JSONObject by lazy {
        JSONObject(
            javaClass.classLoader!!
                .getResource("voice-v4/vectors/wire/non-offer-admission-shared.json")!!
                .readText(),
        )
    }

    @Before
    fun clearCallStage() {
        VoiceV4CallStage.clear()
    }

    @Test
    fun sharedNonOfferAdmissionVectorsMatchExpectedAcceptOrNamedReject() {
        val cases: JSONArray = shared.getJSONArray("cases")
        val localEoa = shared.getString("localEoa")
        val nowMs = shared.getLong("nowMs")
        assertEquals(14, cases.length())
        for (i in 0 until cases.length()) {
            val case = cases.getJSONObject(i)
            val id = case.getString("id")
            val inner = when {
                case.has("accept") -> JSONObject(case.getJSONObject("accept").toString())
                case.has("signal") -> JSONObject(case.getJSONObject("signal").toString())
                else -> fail("case $id missing accept/signal") as Nothing
            }
            val offer = if (case.has("offer")) {
                JSONObject(case.getJSONObject("offer").toString())
            } else {
                null
            }
            val outerFrom = if (case.has("outerFrom") && !case.isNull("outerFrom")) {
                case.getString("outerFrom")
            } else {
                null
            }
            val err = VoiceV4NonOfferAdmission.evaluate(
                inner,
                VoiceV4NonOfferAdmission.Context(
                    nowMs = nowMs,
                    localEoa = localEoa,
                    outerFrom = outerFrom,
                    retainedOffer = offer,
                    callStageActive = case.optBoolean("callStageActive", false),
                ),
            )
            when (case.getString("expect")) {
                "accept" -> assertNull("$id expected accept but got $err", err)
                "reject" -> {
                    assertEquals(id, case.getString("failureCode"), err)
                }
                else -> fail("unknown expect in $id")
            }
        }
    }

    @Test
    fun unknownVoiceTypeDiscardAlignsWithIosMailboxGuardNameRules() {
        assertTrue(
            BeamioVoiceInboundGuard.shouldDiscardUnknownVoiceType(
                """{"type":"voice_call_cancel_v1","callId":"x"}""",
            ),
        )
        assertTrue(
            BeamioVoiceInboundGuard.shouldDiscardUnknownVoiceType(
                """{"type":"Voice_call_offer_v1"}""",
            ),
        )
        assertFalse(
            BeamioVoiceInboundGuard.shouldDiscardUnknownVoiceType(
                """{"type":"voice_call_offer_v1"}""",
            ),
        )
        assertFalse(
            BeamioVoiceInboundGuard.shouldDiscardUnknownVoiceType(
                """{"type":"voice_message_v1","durationMs":1000}""",
            ),
        )
        assertFalse(
            BeamioVoiceInboundGuard.shouldDiscardUnknownVoiceType(
                """{"type":"text","text":"hello"}""",
            ),
        )
    }
}
