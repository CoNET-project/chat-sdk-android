package network.conet.chat

import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test

class VoiceV4EndFrameTest {
    private val canonical = JSONObject(javaClass.classLoader!!.getResource("voice-v4/vectors/crypto/canonical.json")!!.readText())
    private val callId = "a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1"
    private val sessionId = "b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2"
    private val caller = "0x19e7e376e7c213b7e7e7e46cc70a5dd086daff2a"
    private fun frame(): JSONObject = JSONObject()
        .put("type", "voice_end_v1").put("callId", callId).put("sessionId", sessionId)
        .put("from", caller).put("at", 1796256002000L).put("seq", 1L)
        .put("sig", canonical.getJSONObject("endFrame").getString("sig"))

    @Test fun authenticatedEndIsImmediateAndIdempotent() {
        val gate = VoiceV4EndFrameGate(callId, sessionId, caller, 0)
        assertEquals(canonical.getJSONObject("endFrame").getString("canonical"), VoiceV4EndFrameGate.canonical(frame()))
        assertTrue(gate.admit(frame(), 0, 1796256002000L))
        assertFalse(gate.admit(frame(), 0, 1796256002000L))
    }

    @Test fun badHighSeqCannotPoisonNextValidFrame() {
        val gate = VoiceV4EndFrameGate(callId, sessionId, caller, 0)
        val bad = frame().put("seq", 999999)
        assertFalse(gate.admit(bad, 0, 1796256002000L))
        assertTrue(gate.admit(frame(), 0, 1796256002000L))
    }

    @Test fun wrongPeerDirectionSessionAndTimeAreRefused() {
        val fresh = 1796256002000L
        assertFalse(VoiceV4EndFrameGate(callId, sessionId, caller, 0).admit(frame(), 1, fresh))
        assertFalse(VoiceV4EndFrameGate(callId, "c".repeat(32), caller, 0).admit(frame(), 0, fresh))
        assertFalse(VoiceV4EndFrameGate(callId, sessionId, "0x" + "0".repeat(40), 0).admit(frame(), 0, fresh))
        assertFalse(VoiceV4EndFrameGate(callId, sessionId, caller, 0).admit(frame(), 0, fresh + VoiceV4EndFrameGate.MAX_PAST_MS + 1))
    }

    @Test fun r2WindowRunsAllSignedBoundaryMutations() {
        val cases = JSONObject(javaClass.classLoader!!.getResource("voice-v4/vectors/crypto/at-window.json")!!.readText()).getJSONArray("cases")
        for (i in 0 until cases.length()) {
            val item = cases.getJSONObject(i)
            val gate = VoiceV4EndFrameGate(callId, sessionId, caller, 0)
            val signed = frame()
            val now = item.getLong("now")
            when (item.getString("id")) {
                "duplicate" -> { assertTrue(gate.admit(signed, 0, now)); assertFalse(gate.admit(signed, 0, now)) }
                "invalid-high-seq" -> { assertFalse(gate.admit(JSONObject(signed.toString()).put("seq", 999999), 0, now)); assertTrue(gate.admit(signed, 0, now)) }
                else -> assertEquals(item.getString("id"), item.getString("expect") == "accept", gate.admit(signed, 0, now))
            }
        }
    }
}
