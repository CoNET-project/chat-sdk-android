package network.conet.chat

import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test

class VoiceV4RelaySessionTest {
    @get:org.junit.Rule
    val relayFixtures = VoiceV4RelayTestFixtures.rule()
    @Test fun fourBoundReceiveChannelsAndTheirNegatives() {
        val wire = JSONObject(javaClass.classLoader!!.getResource("voice-v4/vectors/wire/offer-accept.json")!!.readText())
        val offer = wire.getJSONObject("offer")
        val accept = wire.getJSONObject("accept")
        val caller = VoiceV4RelaySession.open(offer, accept, offer.getString("from"), offer.getLong("createdAt") + 2_000)!!
        val callee = VoiceV4RelaySession.open(offer, accept, offer.getString("to"), offer.getLong("createdAt") + 2_000)!!
        val vectors = JSONObject(javaClass.classLoader!!.getResource("voice-v4/vectors/lifecycle/cvc2-bytes.json")!!.readText())
        val cases = vectors.getJSONArray("cases")
        for (i in 0..3) {
            val item = cases.getJSONObject(i)
            val role = item.getString("channel")
            val sid = (if (role.startsWith("c")) offer else accept).getJSONObject(role).getString("sid")
            val blob = ConetChatCryptoUtil.hexToBytes(item.getString("literalHex"))!!.copyOfRange(36,
                ConetChatCryptoUtil.hexToBytes(item.getString("literalHex"))!!.size)
            val own = if (role.startsWith("c")) caller else callee
            val other = if (role.startsWith("c")) callee else caller
            val decoded = own.decodeRelayBlob(sid, blob)
            assertNotNull(role, decoded)
            assertEquals(item.getLong("seq"), decoded!!.header.seq)
            assertArrayEquals(ConetChatCryptoUtil.hexToBytes(item.getString("payloadHex")), decoded.payload)
            assertNull(role, other.decodeRelayBlob(sid, blob))
            assertNull(role, own.decodeRelayBlob("0".repeat(32), blob))
            assertNull(role, own.decodeRelayBlob(sid, blob.clone().also { it[it.lastIndex] = (it.last().toInt() xor 1).toByte() }))
        }
        assertEquals(2, caller.receivingSids().size)
        assertEquals(2, callee.receivingSids().size)
        val changed = JSONObject(accept.toString()).put("sig", "0x" + "00".repeat(65))
        assertNull(VoiceV4RelaySession.open(offer, changed, offer.getString("from"), offer.getLong("createdAt") + 2_000))
    }
}
