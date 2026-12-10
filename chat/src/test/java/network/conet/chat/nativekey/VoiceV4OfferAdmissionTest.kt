package network.conet.chat.nativekey

import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test

class VoiceV4OfferAdmissionTest {
    private val offer = JSONObject(javaClass.classLoader!!.getResource("voice-v4/vectors/wire/offer-accept.json")!!.readText()).getJSONObject("offer")
    private val now = 1796256001000L

    @Test fun lockedScreenOfferNeedsBothOuterAndInnerSignatures() {
        val text = offer.toString()
        val sig = Eip191Signer.sign(ByteArray(32) { 0x11 }, text.toByteArray(Charsets.UTF_8))!!
        val result = VoiceOfferDecrypt.Result.Ok(
            payload = text, callId = offer.getString("callId"), sessionId = offer.getString("sessionId"),
            signalJson = text, envelopeFrom = offer.getString("from"),
            envelopeSignMessage = sig, envelopeText = text,
        )
        assertTrue(network.conet.chat.VoiceV4RelayTestFixtures.verifyOfferDecrypt(result, offer.getString("to"), now) is VoiceOfferDecrypt.V4Result.Verified)
        val forged = VoiceOfferDecrypt.Result.Ok(
            payload = text, callId = offer.getString("callId"), sessionId = offer.getString("sessionId"),
            signalJson = text, envelopeFrom = offer.getString("to"),
            envelopeSignMessage = sig, envelopeText = text,
        )
        assertTrue(network.conet.chat.VoiceV4RelayTestFixtures.verifyOfferDecrypt(forged, offer.getString("to"), now) is VoiceOfferDecrypt.V4Result.Fail)
        assertTrue(network.conet.chat.VoiceV4RelayTestFixtures.verifyOfferDecrypt(result, offer.getString("to"), offer.getLong("expiresAt") + 1) is VoiceOfferDecrypt.V4Result.Fail)
    }
}
