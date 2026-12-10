package network.conet.chat

import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test

class VoiceV4OutgoingGuardTest {
    @get:org.junit.Rule
    val relayFixtures = VoiceV4RelayTestFixtures.rule()
    private val fixture = JSONObject(javaClass.classLoader!!.getResource("voice-v4/vectors/wire/offer-accept.json")!!.readText())
    @Test fun onlyTheAuthenticatedV4OfferCanUseThePlainSendPath() {
        val offer = fixture.getJSONObject("offer")
        val from = offer.getString("from"); val to = offer.getString("to")
        val now = offer.getLong("createdAt") + 1000
        VoiceV4CallStage.clear()
        assertNull(VoiceV4OutgoingGuard.check(offer.toString(), from, to, now))
        assertTrue(VoiceV4CallStage.hasRetained(offer.getString("callId"), offer.getString("sessionId"), now))
        assertEquals("bad_voice_signal", VoiceV4OutgoingGuard.check(JSONObject(offer.toString()).put("proto", 3).toString(), from, to, now))
        assertEquals("bad_voice_signal", VoiceV4OutgoingGuard.check(offer.toString(), to, to, now))
        assertEquals("bad_voice_signal", VoiceV4OutgoingGuard.check(fixture.getJSONObject("accept").toString(), to, from, now))
        assertEquals("bad_voice_signal", VoiceV4OutgoingGuard.check("{\"type\":\"voice_call_offer_v1\"}", from, to, now))
        assertNull(VoiceV4OutgoingGuard.check("ordinary chat", from, to, now))
        VoiceV4CallStage.clear()
    }

    @Test fun connectedCallCannotSendAChatEnd() {
        val callId = "a".repeat(32); val sessionId = "b".repeat(32)
        val from = "0x" + "1".repeat(40); val to = "0x" + "2".repeat(40)
        val now = 1796256001000L
        val end = JSONObject().put("type", "voice_end_v1").put("proto", 4)
            .put("callId", callId).put("sessionId", sessionId).put("from", from).put("to", to)
            .put("createdAt", now - 1).put("expiresAt", now + 1000).put("timestamp", now)
        VoiceV4CallStage.clear()
        assertEquals("bad_voice_signal", VoiceV4OutgoingGuard.check(end.toString(), from, to, now))
        VoiceV4CallStage.retain(callId, sessionId, now + 1000, "0x2222222222222222222222222222222222222222")
        assertNull(VoiceV4OutgoingGuard.check(end.toString(), from, to, now))
        VoiceV4CallStage.markActive(callId, sessionId)
        // After answer, hangup still uses the same retained row (F7 after active).
        assertNull(VoiceV4OutgoingGuard.check(end.toString(), from, to, now))
        VoiceV4CallStage.clear()
    }
}
