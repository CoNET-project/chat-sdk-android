package network.conet.chat

import network.conet.chat.nativekey.Eip191Signer
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test

class VoiceV4WireVectorTest {
    private val fixture: JSONObject by lazy {
        JSONObject(javaClass.classLoader!!.getResource("voice-v4/vectors/wire/offer-accept.json")!!.readText())
    }
    private val canonical: JSONObject by lazy {
        JSONObject(javaClass.classLoader!!.getResource("voice-v4/vectors/crypto/canonical.json")!!.readText())
    }
    private val now = 1796256001000L

    @Test fun offerAndAcceptCanonicalAndSignaturesMatchFrozenVectors() {
        val offer = fixture.getJSONObject("offer")
        val accept = fixture.getJSONObject("accept")
        assertNull(VoiceV4Wire.verifyOffer(offer, offer.getString("to"), now))
        assertTrue(VoiceV4Wire.acceptShape(accept, offer.getString("from"), now))
        assertNull(VoiceV4Wire.verifyAccept(offer, accept, offer.getString("from"), now))
        assertEquals(canonical.getJSONObject("offer").getString("canonical"), VoiceV4Wire.offerCanonical(offer))
        assertEquals(canonical.getJSONObject("accept").getString("canonical"), VoiceV4Wire.acceptCanonical(offer, accept))
        assertEquals(canonical.getJSONObject("offer").getString("chansDigest"), VoiceV4Wire.channelsDigest(listOf("cv" to offer.getJSONObject("cv"), "cV" to offer.getJSONObject("cV"))))
    }

    @Test fun frozenWireMutationsFailClosed() {
        val offer = fixture.getJSONObject("offer")
        val accept = fixture.getJSONObject("accept")
        fun badOffer(change: (JSONObject) -> Unit) {
            val copy = JSONObject(offer.toString()); change(copy)
            assertNotNull(VoiceV4Wire.verifyOffer(copy, offer.getString("to"), now))
        }
        badOffer { it.put("proto", 3) }
        badOffer { it.put("timestamp", "1796256000000") }
        badOffer { it.put("privateKey", "x") }
        badOffer { it.put("callId", "ABC") }
        badOffer { it.getJSONObject("cv").put("sid", it.getJSONObject("cV").getString("sid")) }
        badOffer { it.getJSONObject("cv").put("key", it.getJSONObject("cV").getString("key")) }
        badOffer { it.getJSONObject("cv").put("tempPgpArmor", it.getJSONObject("cV").getString("tempPgpArmor")) }
        badOffer { it.getJSONObject("cv").getJSONObject("auth").put("from", offer.getString("to")) }
        val tampered = JSONObject(accept.toString())
        tampered.getJSONObject("cv_pay").put("maxBytes", 1)
        assertNotNull(VoiceV4Wire.verifyAccept(offer, tampered, offer.getString("from"), now))
        val malformed = JSONObject(accept.toString()).put("payer", offer.getString("to"))
        assertFalse(VoiceV4Wire.acceptShape(malformed, offer.getString("from"), now))
    }

    @Test fun signedCallIdAndChannelSidCollisionsFailBeforeAdmission() {
        val offer = fixture.getJSONObject("offer")
        val accept = fixture.getJSONObject("accept")
        val badOffer = JSONObject(offer.toString())
        badOffer.getJSONObject("cv").put("sid", badOffer.getString("callId"))
        badOffer.put("sig", Eip191Signer.sign(ByteArray(32) { 0x11 },
            VoiceV4Wire.offerCanonical(badOffer).toByteArray(Charsets.UTF_8)))
        assertEquals(badOffer.getString("from"), VoiceV4Wire.recover(VoiceV4Wire.offerCanonical(badOffer), badOffer.getString("sig")))
        assertNotNull(VoiceV4Wire.verifyOffer(badOffer, offer.getString("to"), now))

        val badAccept = JSONObject(accept.toString())
        badAccept.getJSONObject("ev").put("sid", offer.getString("callId"))
        badAccept.put("sig", Eip191Signer.sign(ByteArray(32) { 0x22 },
            VoiceV4Wire.acceptCanonical(offer, badAccept).toByteArray(Charsets.UTF_8)))
        assertEquals(badAccept.getString("from"), VoiceV4Wire.recover(VoiceV4Wire.acceptCanonical(offer, badAccept), badAccept.getString("sig")))
        assertNotNull(VoiceV4Wire.verifyAccept(offer, badAccept, offer.getString("from"), now))
    }
}
