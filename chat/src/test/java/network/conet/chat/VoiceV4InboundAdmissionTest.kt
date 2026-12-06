package network.conet.chat

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

/** Product [VoiceV4InboundAdmission] + retain registry (protocol 5A / D91 cont.3). */
class VoiceV4InboundAdmissionTest {
    private val fixture by lazy {
        JSONObject(javaClass.classLoader!!.getResource("voice-v4/vectors/wire/offer-accept.json")!!.readText())
    }

    @Before
    fun reset() {
        VoiceV4CallStage.clear()
    }

    @Test
    fun inboundOfferRetainsCallForLaterControl() {
        val offer = fixture.getJSONObject("offer")
        val callee = offer.getString("to")
        val now = offer.getLong("createdAt") + 1000
        assertNull(VoiceV4InboundAdmission.admit(offer, offer.getString("from"), callee, now))
        assertTrue(VoiceV4CallStage.hasRetained(offer.getString("callId"), offer.getString("sessionId"), now))
        assertTrue(
            VoiceV4CallStage.isRetainedPreconnect(
                offer.getString("callId"),
                offer.getString("sessionId"),
                now,
            ),
        )
    }

    @Test
    fun controlWithoutRetainIsSessionReject() {
        val offer = fixture.getJSONObject("offer")
        val dialer = offer.getString("from")
        val callee = offer.getString("to")
        val now = 1796256001000L
        val reject = JSONObject()
            .put("type", "voice_call_reject_v1")
            .put("proto", 4)
            .put("callId", offer.getString("callId"))
            .put("sessionId", offer.getString("sessionId"))
            .put("from", callee)
            .put("to", dialer)
            .put("createdAt", now)
            .put("expiresAt", now + 60_000)
            .put("timestamp", now)
        assertEquals("session", VoiceV4InboundAdmission.admit(reject, callee, dialer, now))
    }

    @Test
    fun chatEndAfterActiveIsNotPreconnect() {
        val offer = fixture.getJSONObject("offer")
        val dialer = offer.getString("from")
        val callee = offer.getString("to")
        val now = 1796256001000L
        VoiceV4CallStage.retain(offer.getString("callId"), offer.getString("sessionId"), offer.getLong("expiresAt"))
        VoiceV4CallStage.markActive(offer.getString("callId"), offer.getString("sessionId"))
        val end = JSONObject()
            .put("type", "voice_end_v1")
            .put("proto", 4)
            .put("callId", offer.getString("callId"))
            .put("sessionId", offer.getString("sessionId"))
            .put("from", callee)
            .put("to", dialer)
            .put("createdAt", now)
            .put("expiresAt", now + 60_000)
            .put("timestamp", now)
        assertEquals("not_preconnect", VoiceV4InboundAdmission.admit(end, callee, dialer, now))
    }

    @Test
    fun retainCapEvictsOldest() {
        val now = 1_000_000L
        for (i in 0 until 1001) {
            val callId = "%032x".format(i)
            val sessionId = "%032x".format(i + 1)
            VoiceV4CallStage.retain(callId, sessionId, now + 60_000)
        }
        assertEquals(1000, VoiceV4CallStage.retainedCountForTest())
        assertFalse(VoiceV4CallStage.hasRetained("%032x".format(0), "%032x".format(1), now))
        assertTrue(VoiceV4CallStage.hasRetained("%032x".format(1000), "%032x".format(1001), now))
    }

    @Test
    fun retainExpiresWithOfferExpiresAt() {
        val callId = "a".repeat(32)
        val sessionId = "b".repeat(32)
        VoiceV4CallStage.retain(callId, sessionId, 1000L)
        assertTrue(VoiceV4CallStage.hasRetained(callId, sessionId, 999L))
        assertFalse(VoiceV4CallStage.hasRetained(callId, sessionId, 1001L))
    }

    @Test
    fun acceptShapeOnlyDoesNotRequireRetain() {
        val accept = fixture.getJSONObject("accept")
        val dialer = accept.getString("to")
        val now = accept.getLong("createdAt")
        assertNull(VoiceV4InboundAdmission.admit(accept, accept.getString("from"), dialer, now))
    }
}
