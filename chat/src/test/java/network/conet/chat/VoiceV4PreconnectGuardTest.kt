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

    // Recovered signer in EIP-55 checksum form (ethers 6.16.0 getAddress; eth_utils cross-checked).
    private val fromLower = "0x" + "ab".repeat(20)
    private val fromChecksum = "0xABaBaBaBABabABabAbAbABAbABabababaBaBABaB"
    private val otherAddress = "0x" + "1".repeat(40)

    private fun frame(type: String, inner: String, to: String): JSONObject {
        val f = JSONObject().put("type", type).put("proto", 4)
            .put("callId", "a".repeat(32)).put("sessionId", "b".repeat(32))
            .put("from", inner).put("to", to).put("createdAt", now - 1000)
            .put("expiresAt", now + 1000).put("timestamp", now)
        return when (type) {
            "voice_call_reject_v1" -> f.put("reason", "declined")
            "voice_call_timeout_v1" -> f.put("reason", "timeout")
            else -> f
        }
    }

    @Test fun checksumRecoveredSignerAcceptsEveryControlFrameWithLowerCaseInner() {
        for (type in listOf("voice_call_ringing_v1", "voice_call_reject_v1", "voice_call_timeout_v1", "voice_end_v1")) {
            assertTrue(type, VoiceV4PreconnectGuard.valid(frame(type, fromLower, to), fromChecksum, to, now))
        }
    }

    @Test fun checksumRecoveredSignerDoesNotLoosenInnerFormatOrAddress() {
        // Inner `from` in checksum form: the lower-case EOA rule still refuses it.
        assertFalse(VoiceV4PreconnectGuard.valid(frame("voice_call_reject_v1", fromChecksum, to), fromChecksum, to, now))
        // Different address behind a checksum-form outer signer: refused.
        assertFalse(VoiceV4PreconnectGuard.valid(frame("voice_call_reject_v1", fromLower, to), otherAddress, to, now))
    }
}
