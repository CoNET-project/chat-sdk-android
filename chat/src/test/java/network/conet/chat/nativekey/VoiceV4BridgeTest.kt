package network.conet.chat.nativekey

import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test

class VoiceV4BridgeTest {
    private val owner = "0x" + "1".repeat(40)
    private val sid = "c".repeat(32)
    private fun prepare() = JSONObject().put("type", "voiceEphemeralPrepare").put("reqId", 0)
        .put("role", "caller").put("sid", sid).put("needPgp", false)
    private fun forget() = JSONObject().put("type", "voiceEphemeralForget").put("reqId", 1).put("sid", sid)

    @Test fun strictPrepareAndIdempotentForgetUseTheSameAccountStore() {
        VoiceEphemeral.clearAll()
        assertEquals("not_ready", VoiceEphemeralBridge.execute(prepare(), null, true).getString("error"))
        assertEquals("bad_request", VoiceEphemeralBridge.execute(prepare().put("tk", "x"), owner, true).getString("error"))
        val first = VoiceEphemeralBridge.execute(prepare(), owner, true)
        assertTrue(first.getBoolean("ok"))
        assertEquals("", first.getJSONObject("channel").getString("tempPgpFpr"))
        assertEquals("bad_request", VoiceEphemeralBridge.execute(prepare(), owner, true).getString("error"))
        assertTrue(VoiceEphemeralBridge.execute(forget(), owner, false).getBoolean("ok"))
        assertTrue(VoiceEphemeralBridge.execute(forget(), owner, false).getBoolean("ok"))
        assertNull(VoiceChannelKeys.lookup(sid))
    }

    @Test fun successfulBridgeAckResultsHaveNoNestedOk() {
        VoiceEphemeral.clearAll()
        val prepared = VoiceEphemeralBridge.execute(prepare(), owner, true)
        assertTrue(prepared.getBoolean("ok"))
        val preparedAck = VoiceEphemeralBridge.ackResult(prepared, true)
        assertEquals(setOf("channel"), preparedAck.keys().asSequence().toSet())
        val forgottenAck = VoiceEphemeralBridge.ackResult(VoiceEphemeralBridge.execute(forget(), owner, false), false)
        assertEquals(0, forgottenAck.length())
    }
}
