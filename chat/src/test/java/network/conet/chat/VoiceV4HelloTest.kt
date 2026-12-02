package network.conet.chat

import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test

class VoiceV4HelloTest {
    @Test fun releaseHelloKeepsExistingSeventeenThenDeclaresVoiceV4() {
        val vector = JSONObject(javaClass.classLoader!!.getResource("voice-v4/vectors/hello/capability.json")!!.readText())
        val expected = vector.getJSONObject("platforms").getJSONObject("android").getJSONArray("release")
        val names = BeamioConetChatProtocol.CAPABILITIES
        assertEquals(expected.length(), names.takeWhile { it != BeamioConetChatProtocol.WALLET_CREDENTIAL_CAPABILITY }.size)
        for (i in 0 until expected.length()) assertEquals(expected.getString(i), names[i])
        assertEquals(names.size, names.toSet().size)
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
