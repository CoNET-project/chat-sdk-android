package network.conet.chat

import network.conet.chat.nativekey.Eip191Signer
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Test

/**
 * One-shot helper used while freezing offer-admission-shared.json (D78).
 * Prints the TEST ONLY other-key offer.sig for reject_sig_not_from; safe to keep
 * as a regression that the recovered address is the other TEST ONLY account.
 */
class VoiceV4SharedOfferVectorGenTest {
    @get:org.junit.Rule
    val relayFixtures = VoiceV4RelayTestFixtures.rule()
    @Test
    fun otherKeySigForSharedRejectSigNotFrom() {
        val fixture = JSONObject(
            javaClass.classLoader!!.getResource("voice-v4/vectors/wire/offer-accept.json")!!.readText(),
        )
        val offer = JSONObject(fixture.getJSONObject("offer").toString())
        val otherKey = ByteArray(32) { 0x22 }
        val sig = Eip191Signer.sign(otherKey, VoiceV4Wire.offerCanonical(offer).toByteArray(Charsets.UTF_8))
        assertNotNull(sig)
        val recovered = VoiceV4Wire.recover(VoiceV4Wire.offerCanonical(offer), sig!!)
        assertEquals("0x1563915e194d8cfba1943570603f7606a3115508", recovered)
        assertNotEquals(offer.getString("from"), recovered)
        // Visible in gradle test stdout when regenerating the shared vector.
        println("D78_SHARED_REJECT_SIG_NOT_FROM=$sig")
        offer.put("sig", sig)
        assertEquals(
            "signature",
            VoiceV4Wire.verifyOffer(offer, offer.getString("to"), 1796256001000L),
        )
        assertNull(VoiceV4Wire.verifyOffer(fixture.getJSONObject("offer"), offer.getString("to"), 1796256001000L))
    }
}
