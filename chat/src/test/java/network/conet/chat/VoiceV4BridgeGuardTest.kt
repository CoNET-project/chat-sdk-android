package network.conet.chat

import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test

class VoiceV4BridgeGuardTest {
    @Test fun prepareAndForgetAreRegisteredButHostPrimitivesRemainNativeOnly() {
        assertTrue(BridgeCommandTable.isRegistered("voiceEphemeralPrepare"))
        assertTrue(BridgeCommandTable.isRegistered("voiceEphemeralForget"))
        assertFalse(BridgeCommandTable.isRegistered("voiceEphemeralTempSig"))
        assertFalse(BridgeCommandTable.isRegistered("voiceEphemeralDecryptInner"))
    }

    @Test fun mailboxVoiceCommandsNeverReachTheTransport() {
        for (name in listOf("voice_offer_store", "voice_uplink", "voiceForward", "voice_listen", "voice_frame_v2")) {
            assertFalse(name, VoiceV4MailboxGuard.isAllowed(JSONObject().put("command", name)))
        }
        assertTrue(VoiceV4MailboxGuard.isAllowed(JSONObject().put("command", "gossip_delivery_ack")))
        assertFalse(VoiceV4MailboxGuard.isAllowed(JSONObject().put("command", "VOICE_UPLINK")))
    }
}
