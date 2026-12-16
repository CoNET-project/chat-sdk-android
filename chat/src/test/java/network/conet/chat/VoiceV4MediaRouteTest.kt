package network.conet.chat

import network.conet.chat.media.MediaFrameKind
import network.conet.chat.media.MediaKind
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Test

class VoiceV4MediaRouteTest {
    @Test fun routeAuthenticatesFirstThenClassifiesTheInnerKind() {
        val wire = JSONObject(javaClass.classLoader!!.getResource("voice-v4/vectors/wire/offer-accept.json")!!.readText())
        val offer = wire.getJSONObject("offer")
        val accept = wire.getJSONObject("accept")
        val callee = VoiceV4RelayTestFixtures.openRelaySession(offer, accept, offer.getString("to"), offer.getLong("createdAt") + 2_000)!!
        val vectors = JSONObject(javaClass.classLoader!!.getResource("voice-v4/vectors/lifecycle/cvc2-bytes.json")!!.readText())
        val blob = ConetChatCryptoUtil.hexToBytes(vectors.getJSONObject("sse").getString("decodedBlobHex"))!!
        val ev = accept.getJSONObject("ev").getString("sid")
        val decoded = callee.decodeRelayBlob(ev, blob)
        assertNotNull(decoded)
        // The fixture payload is 00 01 00: a valid CVC2 frame whose inner kind is not a media magic, so it is dropped.
        assertEquals(MediaKind.UNKNOWN, MediaFrameKind.classify(decoded!!.payload))
        assertNull(callee.decodeRelayBlob("0".repeat(32), blob))
    }
}
