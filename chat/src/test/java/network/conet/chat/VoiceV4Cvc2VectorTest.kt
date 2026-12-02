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
            val header = VoiceV4Cvc2Header.parse(bytes)
            if (item.getLong("seq") == VoiceV4Cvc2Header.MAX_SEQ) {
                assertNull(header)
                continue
            }
            assertNotNull(header)
            assertEquals(item.getLong("seq"), header!!.seq)
            assertEquals(expected[i], seen.admit(header.seq))
        }
        assertNull(VoiceV4Cvc2Header.parse(byteArrayOf(2)))
    }

    @Test fun r2LiteralVectorsAuthenticateAndKeepPayloadTrailingZero() {
        val vectors = JSONObject(javaClass.classLoader!!.getResource("voice-v4/vectors/lifecycle/cvc2-bytes.json")!!.readText())
        val wire = JSONObject(javaClass.classLoader!!.getResource("voice-v4/vectors/wire/offer-accept.json")!!.readText())
        fun channel(role: String): JSONObject = (if (role.startsWith("c")) wire.getJSONObject("offer") else wire.getJSONObject("accept")).getJSONObject(role)
        val cases = vectors.getJSONArray("cases")
        for (i in 0 until cases.length()) {
            val item = cases.getJSONObject(i)
            val c = channel(item.getString("channel"))
            val literal = ConetChatCryptoUtil.hexToBytes(item.getString("literalHex"))!!
            val decoded = VoiceV4Cvc2Codec.decode(literal, c.getString("sid"), c.getString("key"), c.getString("wk"),
                if (item.getString("direction") == "caller-to-callee") 0 else 1)
            assertNotNull(item.getString("id"), decoded)
            assertEquals(item.getLong("seq"), decoded!!.header.seq)
            assertArrayEquals(ConetChatCryptoUtil.hexToBytes(item.getString("payloadHex")), decoded.payload)
            assertEquals(item.getInt("blobBytes"), decoded.blob.size)
        }
        val ev = channel("ev")
        val bad = vectors.getJSONArray("malformed")
        for (i in 0 until bad.length()) {
            val item = bad.getJSONObject(i)
            assertNull(item.getString("id"), VoiceV4Cvc2Codec.decode(
                ConetChatCryptoUtil.hexToBytes(item.getString("literalHex"))!!,
                ev.getString("sid"), ev.getString("key"), ev.getString("wk"), 0))
        }
    }

    @Test fun relaySseCarriesOnlyBAndUsesBoundChannelForDecryption() {
        val vectors = JSONObject(javaClass.classLoader!!.getResource("voice-v4/vectors/lifecycle/cvc2-bytes.json")!!.readText())
        val wire = JSONObject(javaClass.classLoader!!.getResource("voice-v4/vectors/wire/offer-accept.json")!!.readText())
        val ev = wire.getJSONObject("accept").getJSONObject("ev")
        val blob = ConetChatCryptoUtil.hexToBytes(vectors.getJSONObject("sse").getString("decodedBlobHex"))!!
        val decoded = VoiceV4Cvc2Codec.decodeSseBlob(blob, ev.getString("sid"), ev.getString("key"), 0)
        assertNotNull(decoded)
        assertArrayEquals(byteArrayOf(0, 1, 0), decoded!!.payload)
        assertNull(VoiceV4Cvc2Codec.decodeSseBlob(blob, "0".repeat(32), ev.getString("key"), 0))
    }
}
