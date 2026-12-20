package network.conet.chat

import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test

class VoiceV4HelloTest {
    @Test fun releaseHelloKeepsExistingSeventeenThenDeclaresVoiceV4() {
        val vector = JSONObject(javaClass.classLoader!!.getResource("voice-v4/vectors/hello/capability.json")!!.readText())
        val expected = vector.getJSONObject("platforms").getJSONObject("android").getJSONArray("release")
        val names = BeamioConetChatProtocol.CAPABILITIES
        // shell.chat.local-first.v1 was removed (D78 J229); hello must not declare it.
        assertFalse(names.contains("shell.chat.local-first.v1"))
        assertEquals(expected.length(), names.size)
        for (i in 0 until expected.length()) assertEquals(expected.getString(i), names[i])
        assertEquals(names.size, names.toSet().size)
        // chat.fileUpload.v1 sits at index 12 of the android release list and chat.voiceUpload.v1 at 13, so the two tail names move two places.
        assertEquals(BeamioConetChatProtocol.VOICE_CALL_V4_CAPABILITY, names[21])
        assertEquals(BeamioConetChatProtocol.WALLET_CREDENTIAL_CAPABILITY, names[22])
        assertEquals(23, expected.length())
        assertEquals(23, names.size)
        assertFalse(names.contains("voiceEphemeral"))
        val host = BeamioConetChatProtocol.nativeAppOf("android", "1.0.165", "184")!!
        val hello = BeamioConetChatProtocol.helloResult(host)
        assertEquals("android", hello.getJSONObject("nativeApp").getString("platform"))
        assertEquals("184", hello.getJSONObject("nativeApp").getString("build"))
        assertEquals("voiceCallV4", hello.getJSONArray("capabilities").getString(21))
        assertEquals("wallet.credential.v1", hello.getJSONArray("capabilities").getString(22))
    }
}
