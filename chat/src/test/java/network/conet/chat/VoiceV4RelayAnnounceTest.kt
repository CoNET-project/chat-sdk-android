package network.conet.chat

import network.conet.chat.nativekey.CallKeyJudgeFlow
import network.conet.chat.nativekey.CallerKeyJudge
import network.conet.chat.nativekey.Eip191Signer
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Before
import org.junit.Test

/** Relay announcement on the Android SDK: accept ev/eV carry a signed `relay`; offer cv/cV must not. */
class VoiceV4RelayAnnounceTest {
    private val bridgeVector by lazy { JSONObject(javaClass.classLoader!!.getResource("voice-v4/vectors/lifecycle/native-bridge-r4.json")!!.readText()) }
    private val relayVector by lazy { JSONObject(javaClass.classLoader!!.getResource("voice-v4/vectors/wire/relay-announce.json")!!.readText()) }
    private val canonical by lazy { JSONObject(javaClass.classLoader!!.getResource("voice-v4/vectors/crypto/canonical.json")!!.readText()) }
    private val offerAccept by lazy { JSONObject(javaClass.classLoader!!.getResource("voice-v4/vectors/wire/offer-accept.json")!!.readText()) }
    private val now = 1796256001000L
    private val calleeKey = ByteArray(32) { 0x22 }
    private fun sign(text: String): String? = Eip191Signer.sign(calleeKey, text.toByteArray(Charsets.UTF_8))
    private fun prepared(sample: JSONObject, role: String) =
        JSONObject(sample.getJSONObject(role).toString()).also { it.remove("auth"); it.remove("relay") }

    private val offer by lazy { bridgeVector.getJSONObject("incoming").getJSONObject("payload").getJSONObject("offer") }
    private val sample by lazy { bridgeVector.getJSONObject("acceptReady").getJSONObject("payload").getJSONObject("accept") }

    @Before fun seedPassVerdict() {
        CallKeyJudgeFlow.shared.settleNow(offer.getString("to"), offer.getString("callId"), offer.getString("sessionId"),
            offer.getString("from"), now + 60_000L, CallerKeyJudge.Verdict.PASS_FIRST_CONTACT)
    }

    private fun createAccept(evRelay: String = "TESTRELAY3", eVRelay: String = "TESTRELAY4"): JSONObject {
        val result = VoiceV4AcceptFactory.create(offer, prepared(sample, "ev"), prepared(sample, "eV"), evRelay, eVRelay,
            offer.getString("to"), now, sample.getJSONObject("cv_pay").getLong("notAfter"),
            sample.getJSONObject("cv_pay").getLong("maxBytes"), sample.getJSONObject("cv_pay").getLong("maxSeconds"), ::sign)
        assertTrue(result.toString(), result.optBoolean("ok"))
        return result.getJSONObject("accept")
    }

    /** Announce: the accept is signed over the relay of each channel, so a changed relay breaks the accept signature. */
    @Test fun b6_announce_signed() {
        val accept = createAccept()
        assertNull(VoiceV4Wire.verifyAccept(offer, accept, offer.getString("from"), now))
        assertTrue(VoiceV4Wire.acceptShape(accept, offer.getString("from"), now))
        assertEquals("TESTRELAY3", accept.getJSONObject("ev").getString("relay"))
        assertEquals("TESTRELAY4", accept.getJSONObject("eV").getString("relay"))

        for (role in listOf("ev", "eV")) {
            val tampered = JSONObject(accept.toString())
            tampered.getJSONObject(role).put("relay", "TESTRELAY9")
            assertNotNull("tampered $role.relay must fail", VoiceV4Wire.verifyAccept(offer, tampered, offer.getString("from"), now))
        }
        // The factory signs only well-formed node identifiers.
        val bad = VoiceV4AcceptFactory.create(offer, prepared(sample, "ev"), prepared(sample, "eV"), "testrelay3", "TESTRELAY4",
            offer.getString("to"), now, sample.getJSONObject("cv_pay").getLong("notAfter"), 1000, 60, ::sign)
        assertEquals("relay", bad.getString("error"))
    }

    /** Offer: cv/cV never carry relay; an offer that does is rejected by the closed set. */
    @Test fun b6_offer_relay_rejected() {
        assertNull(VoiceV4Wire.verifyOffer(offer, offer.getString("to"), now))
        for (role in listOf("cv", "cV")) {
            val withRelay = JSONObject(offer.toString())
            withRelay.getJSONObject(role).put("relay", "TESTRELAY1")
            assertNotNull("offer $role.relay must be rejected", VoiceV4Wire.verifyOffer(withRelay, offer.getString("to"), now))
        }
        // An accept whose ev lacks relay is refused at shape and at verification.
        val accept = createAccept()
        for (role in listOf("ev", "eV")) {
            val missing = JSONObject(accept.toString())
            missing.getJSONObject(role).remove("relay")
            assertFalse(VoiceV4Wire.acceptShape(missing, offer.getString("from"), now))
            assertNotNull(VoiceV4Wire.verifyAccept(offer, missing, offer.getString("from"), now))
        }
    }

    /** Vectors: the shared relay vectors and the accept digest match this implementation byte for byte. */
    @Test fun b6_vectors() {
        val regex: JSONArray = relayVector.getJSONArray("relayRegex")
        for (i in 0 until regex.length()) {
            val case = regex.getJSONObject(i)
            assertEquals(case.getString("value"), case.getString("expect") == "accept", VoiceV4Wire.relayIdOk(case.getString("value")))
        }
        val accept = offerAccept.getJSONObject("accept")
        val offerFixture = offerAccept.getJSONObject("offer")
        val channels = listOf("ev" to accept.getJSONObject("ev"), "eV" to accept.getJSONObject("eV"))
        assertEquals(canonical.getJSONObject("accept").getString("chansDigest"), VoiceV4Wire.channelsDigest(channels))
        assertEquals(canonical.getJSONObject("accept").getString("canonical"), VoiceV4Wire.acceptCanonical(offerFixture, accept))
        assertNull(VoiceV4Wire.verifyAccept(offerFixture, accept, offerFixture.getString("from"), now))
    }
}
