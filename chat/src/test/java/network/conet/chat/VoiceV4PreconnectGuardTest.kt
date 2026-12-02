package network.conet.chat

import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test

class VoiceV4PreconnectGuardTest {
    private val from = "0x" + "1".repeat(40)
    private val to = "0x" + "2".repeat(40)
    private val now = 1796256001000L
    private fun control(): JSONObject = JSONObject().put("type", "voice_call_reject_v1").put("proto", 4)
        .put("callId", "a".repeat(32)).put("sessionId", "b".repeat(32))
        .put("from", from).put("to", to).put("createdAt", now - 1000)
        .put("expiresAt", now + 1000).put("timestamp", now).put("reason", "busy")

    @Test fun exactV4ControlIsAllowedAndMutationsAreSilent() {
        assertTrue(VoiceV4PreconnectGuard.valid(control(), from, to, now))
        assertFalse(VoiceV4PreconnectGuard.valid(control().put("proto", 3), from, to, now))
        assertFalse(VoiceV4PreconnectGuard.valid(control().put("proto", "4"), from, to, now))
        assertFalse(VoiceV4PreconnectGuard.valid(control().put("payer", from), from, to, now))
        assertFalse(VoiceV4PreconnectGuard.valid(control().put("reason", "other"), from, to, now))
        assertFalse(VoiceV4PreconnectGuard.valid(control().put("expiresAt", now - 1), from, to, now))
        assertFalse(VoiceV4PreconnectGuard.valid(control(), to, to, now))
    }
}
