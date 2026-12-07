package network.conet.chat

import org.junit.Assert.*
import org.junit.Test

class VoiceV4CallStageTest {
    @Test fun chatEndIsPreconnectionOnlyAndCannotReviveAfterEnd() {
        val call = "a".repeat(32); val session = "b".repeat(32)
        VoiceV4CallStage.clear()
        assertTrue(VoiceV4CallStage.isPreconnect(call, session))
        VoiceV4CallStage.markActive(call, session)
        assertFalse(VoiceV4CallStage.isPreconnect(call, session))
        VoiceV4CallStage.markEnded(call, session)
        VoiceV4CallStage.markActive(call, session)
        assertFalse(VoiceV4CallStage.isPreconnect(call, session))
        VoiceV4CallStage.clear()
    }

    @Test fun retainedPreconnectRequiresRetainAndNotActive() {
        val call = "c".repeat(32); val session = "d".repeat(32)
        val now = 1000L
        VoiceV4CallStage.clear()
        assertFalse(VoiceV4CallStage.isRetainedPreconnect(call, session, now))
        VoiceV4CallStage.retain(call, session, now + 5000, "0x2222222222222222222222222222222222222222")
        assertTrue(VoiceV4CallStage.isRetainedPreconnect(call, session, now))
        VoiceV4CallStage.markActive(call, session)
        assertFalse(VoiceV4CallStage.isRetainedPreconnect(call, session, now))
        VoiceV4CallStage.clear()
    }
}
