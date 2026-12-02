package network.conet.chat

import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test

class VoiceV4Cvc2VectorTest {
    @Test fun mediaSequenceUsesExistingHeaderOffsetAndDropsOnlyDuplicates() {
        val cases = JSONObject(javaClass.classLoader!!.getResource("voice-v4/vectors/lifecycle/cvc2-header.json")!!.readText()).getJSONArray("cases")
        val seen = VoiceV4Cvc2Header.SeenSequences()
        val expected = listOf(true, true, false, true, true)
        for (i in 0 until cases.length()) {
            val item = cases.getJSONObject(i)
            val bytes = ConetChatCryptoUtil.hexToBytes(item.getString("headerHex"))!!
            val header = VoiceV4Cvc2Header.parse(bytes)!!
            assertEquals(item.getLong("seq"), header.seq)
            assertEquals(expected[i], seen.admit(header.seq))
        }
        assertNull(VoiceV4Cvc2Header.parse(byteArrayOf(2)))
    }
}
