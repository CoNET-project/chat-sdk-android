package network.conet.chat

import org.junit.Assert.*
import org.junit.Test

class VoiceV4HelloTest {
    @Test fun releaseHelloKeepsExistingSeventeenThenDeclaresVoiceV4() {
        val names = BeamioConetChatProtocol.CAPABILITIES
        assertEquals(BeamioConetChatProtocol.VOICE_CALL_V4_CAPABILITY, names[17])
        assertEquals(18, names.takeWhile { it != BeamioConetChatProtocol.WALLET_CREDENTIAL_CAPABILITY }.size)
        assertFalse(names.contains("voiceEphemeral"))
        val host = BeamioConetChatProtocol.nativeAppOf("android", "1.0.165", "184")!!
        val hello = BeamioConetChatProtocol.helloResult(host)
        assertEquals("android", hello.getJSONObject("nativeApp").getString("platform"))
        assertEquals("184", hello.getJSONObject("nativeApp").getString("build"))
        assertEquals("voiceCallV4", hello.getJSONArray("capabilities").getString(17))
    }
}
