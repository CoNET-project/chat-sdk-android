package network.conet.chat

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

/**
 * Confirms the frozen WRONG_SIG in non-offer-admission-shared.json still maps to
 * product [VoiceV4Wire.verifyAccept] failureCode `signature` (D91).
 */
class VoiceV4NonOfferAdmissionVectorGenTest {
    @Test
    fun frozenWrongAcceptSigStillFailsWithSignatureCode() {
        val shared = JSONObject(
            javaClass.classLoader!!
                .getResource("voice-v4/vectors/wire/non-offer-admission-shared.json")!!
                .readText(),
        )
        val cases = shared.getJSONArray("cases")
        var found = false
        for (i in 0 until cases.length()) {
            val case = cases.getJSONObject(i)
            if (case.getString("id") != "reject_accept_signer_not_callee") continue
            found = true
            val offer = case.getJSONObject("offer")
            val accept = case.getJSONObject("accept")
            assertEquals(
                "signature",
                VoiceV4Wire.verifyAccept(
                    offer,
                    accept,
                    shared.getString("localEoa"),
                    shared.getLong("nowMs"),
                ),
            )
            assertEquals(
                "signature",
                VoiceV4NonOfferAdmission.evaluate(
                    accept,
                    VoiceV4NonOfferAdmission.Context(
                        nowMs = shared.getLong("nowMs"),
                        localEoa = shared.getString("localEoa"),
                        outerFrom = case.getString("outerFrom"),
                        retainedOffer = offer,
                    ),
                ),
            )
        }
        assertEquals(true, found)
        assertNull(
            VoiceV4Wire.verifyAccept(
                JSONObject(
                    javaClass.classLoader!!
                        .getResource("voice-v4/vectors/wire/offer-accept.json")!!
                        .readText(),
                ).getJSONObject("offer"),
                JSONObject(
                    javaClass.classLoader!!
                        .getResource("voice-v4/vectors/wire/offer-accept.json")!!
                        .readText(),
                ).getJSONObject("accept"),
                "0x19e7e376e7c213b7e7e7e46cc70a5dd086daff2a",
                1796256001000L,
            ),
        )
    }
}
