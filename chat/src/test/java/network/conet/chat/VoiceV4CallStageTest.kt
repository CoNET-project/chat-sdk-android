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
}
