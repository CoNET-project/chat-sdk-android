package network.conet.chat

import network.conet.chat.InboundPipelineFixtures.CALL_A
import network.conet.chat.InboundPipelineFixtures.LOCAL
import network.conet.chat.InboundPipelineFixtures.NOW
import network.conet.chat.InboundPipelineFixtures.SENDER
import network.conet.chat.InboundPipelineFixtures.SESSION_A
import network.conet.chat.InboundPipelineFixtures.envelope
import network.conet.chat.InboundPipelineFixtures.signal
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

/**
 * The mailbox confirmation of an expired call signal ([InboundCallControl.confirmsExpired]): owed to an authentic, well-formed signal whose signed
 * expiry has passed, whatever is known of its call. The refusal code stays what the admission says, and the judgement changes no state.
 */
class ExpiredSignalAckTest {
    private val route = "-----BEGIN PGP PUBLIC KEY BLOCK-----"
    private val stranger = "0x" + "4".repeat(40)

    /** [signal] is created at NOW - 1000 and expires at NOW + 60000. */
    private val lastValid = NOW + 60_000
    private val expired = lastValid + 1
    private val controls = listOf("voice_call_ringing_v1", "voice_call_reject_v1", "voice_call_timeout_v1", "voice_end_v1")

    private val wire = JSONObject(javaClass.classLoader!!.getResource("voice-v4/vectors/wire/offer-accept.json")!!.readText())
    private val offer: JSONObject = wire.getJSONObject("offer")
    private val accept: JSONObject = wire.getJSONObject("accept")
    private val caller = offer.getString("from")
    private val callee = offer.getString("to")
    private val offerExpired = offer.getLong("expiresAt") + 1
    private val acceptExpired = accept.getLong("expiresAt") + 1

    @Before
    fun clearCallStage() {
        VoiceV4CallStage.clear()
    }

    private fun retain(expiresAt: Long = NOW + 900_000, owner: String = LOCAL, peer: String = SENDER) =
        VoiceV4CallStage.retain(CALL_A, SESSION_A, expiresAt, owner, peer)

    private fun changed(of: JSONObject, change: (JSONObject) -> Unit): JSONObject = JSONObject(of.toString()).also(change)

    private fun confirms(
        plaintext: String,
        now: Long,
        signer: String = SENDER,
        local: String = LOCAL,
        armor: String = "armor-1",
        replay: Boolean = false,
        ownRoute: String = route,
    ): Boolean = InboundCallControl.confirmsExpired(plaintext, signer, armor, replay, ownRoute, local, now)

    /** The frame is refused with [code], and it is confirmed or not. The refusal leaves the replay guard alone. */
    private fun assertRefused(
        label: String,
        text: JSONObject,
        code: String,
        confirmed: Boolean,
        now: Long = expired,
        signer: String = SENDER,
        local: String = LOCAL,
        mutate: (JSONObject) -> Unit = {},
    ) {
        val plaintext = envelope(text.toString(), signer).also(mutate).toString()
        val replays = CallControlGate.ReplayGuard()
        val o = InboundCallControl.decide(plaintext, signer, "armor-1", replays, local, now)
        assertTrue("$label: expected refused($code), got $o", o is InboundCallControl.Outcome.Refused)
        assertEquals("$label: code", code, (o as InboundCallControl.Outcome.Refused).code)
        assertEquals("$label: confirmed", confirmed, confirms(plaintext, now, signer, local))
        assertTrue("$label: the replay guard is not used", replays.admit("armor-1"))
    }

    private fun assertOffer(label: String, text: JSONObject, code: String, confirmed: Boolean, signer: String = caller, now: Long = offerExpired, mutate: (JSONObject) -> Unit = {}) =
        assertRefused(label, text, code, confirmed, now, signer, callee, mutate)

    private fun assertAccept(label: String, text: JSONObject, code: String, confirmed: Boolean, signer: String = callee, mutate: (JSONObject) -> Unit = {}) =
        assertRefused(label, text, code, confirmed, acceptExpired, signer, caller, mutate)

    // ---- confirmed: expired, whatever is known of the call ----

    /** A cold start: no call is retained. */
    @Test
    fun everyExpiredSignalIsConfirmedWithNoCallRetained() {
        assertOffer("offer", offer, "time", confirmed = true)
        assertAccept("accept", accept, "time", confirmed = true)
        for (type in controls) assertRefused(type, signal(type), "session", confirmed = true)
        assertFalse(
            "an expired offer retains no call",
            VoiceV4CallStage.hasRetained(offer.getString("callId"), offer.getString("sessionId"), offer.getLong("createdAt")),
        )
    }

    @Test
    fun anExpiredControlIsConfirmedWhateverTheCallStageSays() {
        for (type in controls) {
            VoiceV4CallStage.clear()
            retain()
            assertRefused("$type, retained", signal(type), "time", confirmed = true)
            retain(peer = stranger)
            assertRefused("$type, another peer recorded", signal(type), "time", confirmed = true)
            retain(owner = stranger)
            assertRefused("$type, call of another account", signal(type), "session", confirmed = true)
            retain()
            VoiceV4CallStage.markActive(CALL_A, SESSION_A)
            assertRefused("$type, answered", signal(type), if (type == "voice_end_v1") "time" else "not_preconnect", confirmed = true)
            VoiceV4CallStage.markEnded(CALL_A, SESSION_A)
            assertRefused("$type, ended", signal(type), "session", confirmed = true)
        }
    }

    /** The confirmation itself does not touch the retained call, not even a row whose offer has expired too. */
    @Test
    fun theConfirmationLeavesTheRetainedCallAlone() {
        retain(expiresAt = lastValid)
        assertTrue(confirms(envelope(signal("voice_end_v1").toString()).toString(), expired))
        assertTrue("the row is still there", VoiceV4CallStage.isRetainedPreconnect(CALL_A, SESSION_A, lastValid))
        assertEquals(SENDER, VoiceV4CallStage.peerFor(LOCAL, CALL_A, SESSION_A, lastValid))
    }

    // ---- not confirmed: still valid ----

    @Test
    fun aSignalThatIsStillValidIsNotConfirmed() {
        for (type in controls) {
            assertRefused("$type, early", signal(type), "session", confirmed = false, now = NOW)
            assertRefused("$type, at its expiry", signal(type), "session", confirmed = false, now = lastValid)
        }
        val offerFrame = envelope(offer.toString(), caller).toString()
        val acceptFrame = envelope(accept.toString(), callee).toString()
        assertFalse("offer at its expiry", confirms(offerFrame, offerExpired - 1, caller, callee))
        assertFalse("accept at its expiry", confirms(acceptFrame, acceptExpired - 1, callee, caller))
        assertOffer("offer created in the future", offer, "time", confirmed = false, now = offer.getLong("createdAt") - 300_001)
    }

    // ---- not confirmed: expired, and something else is wrong ----

    @Test
    fun anExpiredControlWithAnotherFaultIsNotConfirmed() {
        for (type in controls) {
            assertRefused("$type, created after its expiry", signal(type).put("createdAt", expired), "session", confirmed = false, now = expired + 1)
            assertRefused("$type, created in the future", signal(type).put("createdAt", expired + 1), "session", confirmed = false)
            assertRefused("$type, future timestamp", signal(type).put("timestamp", expired + 1), "session", confirmed = false)
            for (key in listOf("timestamp", "createdAt", "expiresAt", "proto", "to")) {
                assertRefused("$type, no $key", signal(type).apply { remove(key) }, "session", confirmed = false)
            }
            assertRefused("$type, expiry is a string", signal(type).put("expiresAt", lastValid.toString()), "session", confirmed = false)
            assertRefused("$type, unknown key", signal(type).put("extra", 1), "session", confirmed = false)
            assertRefused("$type, protocol 3", signal(type).put("proto", 3), "session", confirmed = false)
            assertRefused("$type, call id format", signal(type).put("callId", "NOT-HEX"), "session", confirmed = false)
            assertRefused("$type, another recipient", signal(type).put("to", stranger), "session", confirmed = false)
            assertRefused("$type, another inner sender", signal(type).put("from", stranger), "inner_from_mismatch", confirmed = false)
            assertRefused("$type, envelope from", signal(type), "session", confirmed = false) { it.put("from", stranger) }
            assertRefused("$type, blank signMessage", signal(type), "session", confirmed = false) { it.put("signMessage", "") }
            assertRefused("$type, unsigned sibling", signal(type), "session", confirmed = false) { it.put("extra", signal("voice_end_v1")) }
            assertRefused("$type, wrapped in another object", JSONObject().put("text", signal(type).toString()), "session", confirmed = false)
        }
        assertRefused("reject reason", signal("voice_call_reject_v1").put("reason", "other"), "session", confirmed = false)
        assertRefused("reject without reason", signal("voice_call_reject_v1").apply { remove("reason") }, "session", confirmed = false)
        assertRefused("timeout reason", signal("voice_call_timeout_v1").put("reason", "other"), "session", confirmed = false)
    }

    /** The admission checks the time before the channels and the signature, so these are refused as "time" too. */
    @Test
    fun anExpiredOfferWithAnotherFaultIsNotConfirmed() {
        assertOffer("signed field changed", changed(offer) { it.put("codec", "other") }, "time", confirmed = false)
        assertOffer("signature of another text", changed(offer) { it.put("sig", it.getJSONObject("cv").getJSONObject("auth").getString("sig")) }, "time", confirmed = false)
        assertOffer("channel grant changed", changed(offer) { it.getJSONObject("cv").put("temp", stranger) }, "time", confirmed = false)
        assertOffer("timestamp is not createdAt", changed(offer) { it.put("timestamp", it.getLong("timestamp") + 1) }, "time", confirmed = false)
        assertOffer("expiry is a string", changed(offer) { it.put("expiresAt", it.getLong("expiresAt").toString()) }, "time", confirmed = false)
        assertOffer("created after its expiry", changed(offer) { it.put("expiresAt", it.getLong("createdAt") - 1) }, "time", confirmed = false)
        assertOffer("protocol 3", changed(offer) { it.put("proto", 3) }, "shape", confirmed = false)
        assertOffer("another recipient", changed(offer) { it.put("to", stranger) }, "recipient", confirmed = false)
        assertOffer("another signer", offer, "inner_from_mismatch", confirmed = false, signer = stranger)
        assertOffer("envelope from", offer, "time", confirmed = false) { it.put("from", stranger) }
        assertOffer("blank signMessage", offer, "time", confirmed = false) { it.put("signMessage", "") }
        assertOffer("unsigned sibling", offer, "time", confirmed = false) { it.put("extra", signal("voice_end_v1")) }
        assertOffer("wrapped in another object", JSONObject().put("text", offer.toString()), "time", confirmed = false)
    }

    @Test
    fun anExpiredAcceptWithAnotherFaultIsNotConfirmed() {
        assertAccept("unknown key", changed(accept) { it.put("extra", 1) }, "time", confirmed = false)
        assertAccept("protocol 3", changed(accept) { it.put("proto", 3) }, "time", confirmed = false)
        assertAccept("no channel", changed(accept) { it.remove("ev") }, "time", confirmed = false)
        assertAccept("signature format", changed(accept) { it.put("sig", "0x00") }, "time", confirmed = false)
        assertAccept("created after its expiry", changed(accept) { it.put("createdAt", acceptExpired) }, "time", confirmed = false)
        assertAccept("expiry is a string", changed(accept) { it.put("expiresAt", it.getLong("expiresAt").toString()) }, "shape", confirmed = false)
        assertAccept("another recipient", changed(accept) { it.put("to", stranger) }, "recipient", confirmed = false)
        assertAccept("another signer", accept, "inner_from_mismatch", confirmed = false, signer = stranger)
        assertAccept("envelope from", accept, "time", confirmed = false) { it.put("from", stranger) }
        assertAccept("unsigned sibling", accept, "time", confirmed = false) { it.put("extra", signal("voice_end_v1")) }
        assertAccept("wrapped in another object", JSONObject().put("text", accept.toString()), "time", confirmed = false)
    }

    /** Only the signed text is judged: an expired signal in an unsigned field confirms nothing. */
    @Test
    fun anUnsignedSiblingIsNeverTheSignal() {
        val now = expired
        val valid = signal("voice_end_v1").put("expiresAt", now + 60_000)
        assertRefused("valid end beside an expired sibling", valid, "session", confirmed = false) { it.put("extra", signal("voice_end_v1")) }
        assertFalse(confirms(envelope("hello").put("extra", signal("voice_end_v1")).toString(), now))
    }

    // ---- not confirmed: the copy itself ----

    @Test
    fun theConfirmationNeedsALiveCopyItsHashAndTheOwnRoute() {
        val frame = envelope(signal("voice_end_v1").toString()).toString()
        assertTrue(confirms(frame, expired))
        assertFalse("a replay of the stored inbox", confirms(frame, expired, replay = true))
        assertFalse("no hash", confirms(frame, expired, armor = ""))
        assertFalse("no own route", confirms(frame, expired, ownRoute = ""))
        assertFalse("no signer", confirms(frame, expired, signer = ""))
        assertFalse("not an envelope", confirms(signal("voice_end_v1").toString(), expired))
    }
}
