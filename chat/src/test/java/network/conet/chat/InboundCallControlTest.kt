package network.conet.chat

import network.conet.chat.InboundPipelineFixtures.CALL_A
import network.conet.chat.InboundPipelineFixtures.CALL_B
import network.conet.chat.InboundPipelineFixtures.LOCAL
import network.conet.chat.InboundPipelineFixtures.NOW
import network.conet.chat.InboundPipelineFixtures.SENDER
import network.conet.chat.InboundPipelineFixtures.SESSION_A
import network.conet.chat.InboundPipelineFixtures.SESSION_B
import network.conet.chat.InboundPipelineFixtures.b64
import network.conet.chat.InboundPipelineFixtures.envelope
import network.conet.chat.InboundPipelineFixtures.keyChain
import network.conet.chat.InboundPipelineFixtures.nested
import network.conet.chat.InboundPipelineFixtures.signal
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

/**
 * The inbound control decision of one frame ([InboundCallControl.decide]): the signal that is admitted, gated and delivered is the one classified from
 * the signed text. Negative controls first (each is red on the earlier rule that read the whole frame), then the positive controls.
 */
class InboundCallControlTest {
    @Before
    fun clearCallStage() {
        VoiceV4CallStage.clear()
    }

    private fun retain(callId: String = CALL_A, sessionId: String = SESSION_A) =
        VoiceV4CallStage.retain(callId, sessionId, NOW + 60000, LOCAL)

    private fun decide(
        plaintext: String,
        replays: CallControlGate.ReplayGuard = CallControlGate.ReplayGuard(),
        armor: String = "armor-${System.nanoTime()}",
        classify: (String) -> BeamioConetChatCallSignal.Signal? = BeamioConetChatCallSignal::classify,
    ): InboundCallControl.Outcome = InboundCallControl.decide(plaintext, SENDER, armor, replays, LOCAL, NOW, classify)

    private fun assertRefused(o: InboundCallControl.Outcome, code: String) {
        assertTrue("expected refused($code), got $o", o is InboundCallControl.Outcome.Refused)
        assertEquals(code, (o as InboundCallControl.Outcome.Refused).code)
    }

    private fun assertOrdinary(o: InboundCallControl.Outcome, reason: String) {
        assertTrue("expected ordinary($reason), got $o", o is InboundCallControl.Outcome.Ordinary)
        assertEquals(reason, (o as InboundCallControl.Outcome.Ordinary).reason)
    }

    private fun assertDeliver(o: InboundCallControl.Outcome, type: String, callId: String, sessionId: String) {
        assertTrue("expected deliver($type), got $o", o is InboundCallControl.Outcome.Deliver)
        o as InboundCallControl.Outcome.Deliver
        assertEquals(type, o.type)
        assertEquals(callId, o.callId)
        assertEquals(sessionId, o.sessionId)
        assertEquals(SENDER, o.from)
    }

    /** The premise of a layered control: the signed text holds one signal, the plaintext's own walk finds another (or none). */
    private fun assertSignedAndPlaintextDisagree(plaintext: String, signedSignalCallId: String, plaintextCallId: String?) {
        val text = JSONObject(plaintext).getString("text")
        assertEquals("signed text", signedSignalCallId, BeamioConetChatCallSignal.classify(text)?.callId)
        assertEquals("whole frame", plaintextCallId, BeamioConetChatCallSignal.classify(plaintext)?.callId)
    }

    // ---- negative controls ----

    /** COMP: a deep signed end, and an unsigned sibling control that is preconnect and valid. The deep end is not admitted, so it is refused. */
    @Test
    fun n1SignedDeepEndIsNotDeliveredUnderAnUnsignedLiveSibling() {
        retain(CALL_B, SESSION_B)
        val deepEnd = signal("voice_end_v1", CALL_A, SESSION_A).toString()
        val plaintext = envelope(nested(3, deepEnd)).put("extra", signal("voice_end_v1", CALL_B, SESSION_B)).toString()
        assertSignedAndPlaintextDisagree(plaintext, CALL_A, CALL_B)
        assertRefused(decide(plaintext), "session")
    }

    /** j=3 with no sibling: the signed deep end is admitted by its own object, so the unretained call is refused as a whole frame. */
    @Test
    fun n2SignedDeepEndWithNoSiblingIsRefusedAsAWholeFrame() {
        val plaintext = envelope(nested(3, signal("voice_end_v1", CALL_A, SESSION_A).toString())).toString()
        assertSignedAndPlaintextDisagree(plaintext, CALL_A, null)
        assertRefused(decide(plaintext), "session")
    }

    /** `text` is an object and `message` is the signed string: the signature covers `message`, so the object is never the signal. */
    @Test
    fun n3AnObjectTextIsNeverDelivered() {
        retain()
        val plaintext = JSONObject().put("timestamp", NOW).put("text", JSONObject(signal("voice_end_v1").toString()))
            .put("message", "a message the signature covers").put("signMessage", "0xsig").put("from", SENDER).toString()
        assertFalse(decide(plaintext) is InboundCallControl.Outcome.Deliver)
    }

    /** A signed end whose call is not retained is refused as a whole frame (the admission of the signed object). */
    @Test
    fun n4ASignedEndWhoseCallIsNotRetainedIsRefusedAsAWholeFrame() {
        assertRefused(decide(envelope(signal("voice_end_v1").toString()).toString()), "session")
    }

    /** A signed array carrier: the signed text is the array, its first hit is a reject for a call that is not retained, so no end is delivered. */
    @Test
    fun n5ASignedArrayCarrierDeliversNoEnd() {
        retain()
        val array = JSONArray().put(signal("voice_call_reject_v1", CALL_B, SESSION_B)).put(signal("voice_end_v1"))
        assertFalse(decide(envelope(array.toString()).toString()) is InboundCallControl.Outcome.Deliver)
    }

    /** A base64 control with a character outside the alphabet is not decoded, so it is not a signal. */
    @Test
    fun n6ABase64ControlWithAnOutsideCharacterIsNotDelivered() {
        retain()
        val enc = b64(signal("voice_end_v1").toString())
        val broken = enc.substring(0, 10) + "-" + enc.substring(10)
        assertOrdinary(decide(envelope(broken).toString()), "not_control")
    }

    // ---- positive controls ----

    @Test
    fun p1ANormalEndIsDeliveredWithItsFields() {
        retain()
        assertDeliver(decide(envelope(signal("voice_end_v1").toString()).toString()), "voice_end_v1", CALL_A, SESSION_A)
    }

    @Test
    fun p2ATimeoutIsDelivered() {
        retain()
        assertDeliver(decide(envelope(signal("voice_call_timeout_v1").toString()).toString()), "voice_call_timeout_v1", CALL_A, SESSION_A)
    }

    @Test
    fun p3ABusyRejectIsDelivered() {
        retain()
        assertDeliver(decide(envelope(signal("voice_call_reject_v1").toString()).toString()), "voice_call_reject_v1", CALL_A, SESSION_A)
    }

    @Test
    fun p4ARingingIsDelivered() {
        retain()
        assertDeliver(decide(envelope(signal("voice_call_ringing_v1").toString()).toString()), "voice_call_ringing_v1", CALL_A, SESSION_A)
    }

    @Test
    fun p5ABase64SignedEndIsDelivered() {
        retain()
        assertDeliver(decide(envelope(b64(signal("voice_end_v1").toString())).toString()), "voice_end_v1", CALL_A, SESSION_A)
    }

    @Test
    fun p6ADeepSignedEndIsDeliveredWhenItsCallIsRetained() {
        retain()
        val plaintext = envelope(nested(3, signal("voice_end_v1").toString())).toString()
        assertDeliver(decide(plaintext), "voice_end_v1", CALL_A, SESSION_A)
    }

    @Test
    fun p7AnUnsignedSiblingAloneIsNotAdmittedOrDelivered() {
        retain(CALL_B, SESSION_B)
        val plaintext = envelope("hello, not a control signal").put("extra", signal("voice_end_v1", CALL_B, SESSION_B)).toString()
        assertOrdinary(decide(plaintext), "not_control")
    }

    @Test
    fun p8ASecondCopyOfTheSameFrameIsAReplay() {
        retain()
        val replays = CallControlGate.ReplayGuard()
        val plaintext = envelope(signal("voice_end_v1").toString()).toString()
        assertDeliver(decide(plaintext, replays, armor = "same-copy"), "voice_end_v1", CALL_A, SESSION_A)
        assertOrdinary(decide(plaintext, replays, armor = "same-copy"), "replay")
    }

    @Test
    fun p9TheSignedEndIsDeliveredNotTheUnsignedSibling() {
        retain(CALL_A, SESSION_A)
        retain(CALL_B, SESSION_B)
        val plaintext = envelope(signal("voice_end_v1", CALL_A, SESSION_A).toString())
            .put("extra", signal("voice_end_v1", CALL_B, SESSION_B)).toString()
        assertDeliver(decide(plaintext), "voice_end_v1", CALL_A, SESSION_A)
    }

    @Test
    fun p10AnArrayFirstHitEndIsDelivered() {
        retain()
        val array = JSONArray().put(signal("voice_end_v1")).put(signal("voice_call_reject_v1", CALL_B, SESSION_B))
        assertDeliver(decide(envelope(array.toString()).toString()), "voice_end_v1", CALL_A, SESSION_A)
    }

    /** The walk-depth boundary of the shared vectors: a signal object at walk depth 7 from the signed text is found, at depth 8 it is not. */
    @Test
    fun aSignalAtWalkDepthSevenIsFoundAndAtWalkDepthEightIsNot() {
        val leaf = signal("voice_end_v1")
        assertNotNull(BeamioConetChatCallSignal.classify(keyChain(7, leaf)))
        assertNull(BeamioConetChatCallSignal.classify(keyChain(8, leaf)))
    }

    /**
     * r10: a valid offer inside the signed text is delivered by the already-signed offer branch (the candidate behaviour) and its call is retained.
     */
    @Test
    fun aValidOfferInsideTheSignedTextIsRetainedAndDelivered() {
        val offer = offerFixture()
        val caller = offer.getString("from")
        val text = offer.toString()
        val o = offerFrame(text, offerSig(text), caller, offer.getString("to"), armor = "armor-valid-offer")
        assertTrue("the offer is delivered, got $o", o is InboundCallControl.Outcome.Deliver)
        o as InboundCallControl.Outcome.Deliver
        assertEquals("voice_call_offer_v1", o.type)
        assertEquals(offer.getString("callId"), o.callId)
        assertEquals(offer.getString("sessionId"), o.sessionId)
        assertEquals(caller.lowercase(), o.from)
        assertTrue("the offer retains its call", VoiceV4CallStage.hasRetained(offer.getString("callId"), offer.getString("sessionId"), offerNowMs))
    }

    // ---- already-signed offer branch (r10): each validation failure is refused with its own code ----

    // The offer branch runs after VoiceV4InboundAdmission, which refuses these mutated frames first. The admission code is what each frame
    // gets; the branch's own code for the same field (offer_id_format, offer_id_mismatch, offer_to_mismatch, offer_from_mismatch,
    // offer_proto_mismatch, offer_inner_type_mismatch, offer_text_not_signal) is not reachable through decide for these inputs.
    private val offerNowMs = 1796256001000L
    private val otherAddress = "0x" + "c".repeat(40)
    private val otherHex32 = "f".repeat(32)

    private fun offerFixture(): JSONObject =
        JSONObject(javaClass.classLoader!!.getResource("voice-v4/vectors/wire/offer-accept.json")!!.readText()).getJSONObject("offer")

    private fun offerSig(
        json: String,
        kind: String = "offer",
        type: String = "voice_call_offer_v1",
        callId: String = JSONObject(json).optString("callId"),
        sessionId: String = JSONObject(json).optString("sessionId"),
    ) = BeamioConetChatCallSignal.Signal(kind, type, callId, sessionId, signalJson = json)

    /**
     * An offer frame: [signedText] is the text inside the envelope and [sig] what the classifier returns for it; any other text classifies as nothing.
     */
    private fun offerFrame(
        signedText: String,
        sig: BeamioConetChatCallSignal.Signal,
        signer: String,
        recipient: String,
        armor: String = "armor-offer-${System.nanoTime()}",
        replays: CallControlGate.ReplayGuard = CallControlGate.ReplayGuard(),
        envMutate: (JSONObject) -> Unit = {},
    ): InboundCallControl.Outcome {
        val env = envelope(signedText, signer)
        envMutate(env)
        val classify: (String) -> BeamioConetChatCallSignal.Signal? = { t ->
            when {
                t == signedText -> sig
                else -> null
            }
        }
        return InboundCallControl.decide(env.toString(), signer, armor, replays, recipient, offerNowMs, classify)
    }

    @Test
    fun offerRefusedWhenItsKindAndTypeDisagree() {
        val offer = offerFixture()
        val text = offer.toString()
        assertRefused(offerFrame(text, offerSig(text, kind = "accept"), offer.getString("from"), offer.getString("to")), "offer_kind_type_mismatch")
    }

    @Test
    fun offerRefusedWhenItsInnerTypeIsNotTheOfferType() {
        val offer = offerFixture()
        val text = JSONObject(offer.toString()).put("type", "voice_end_v1").toString()
        assertRefused(offerFrame(text, offerSig(text), offer.getString("from"), offer.getString("to")), "session")
    }

    @Test
    fun offerRefusedWhenItsProtocolIsNotFour() {
        val offer = offerFixture()
        val text = JSONObject(offer.toString()).put("proto", 3).toString()
        assertRefused(offerFrame(text, offerSig(text), offer.getString("from"), offer.getString("to")), "shape")
    }

    @Test
    fun offerRefusedWhenItsCallIdIsNotHex32() {
        val offer = offerFixture()
        val text = JSONObject(offer.toString()).put("callId", "NOT-HEX").toString()
        assertRefused(offerFrame(text, offerSig(text), offer.getString("from"), offer.getString("to")), "identity")
    }

    @Test
    fun offerRefusedWhenItsCallIdDiffersFromTheClassifiedOne() {
        val offer = offerFixture()
        val text = JSONObject(offer.toString()).put("callId", otherHex32).toString()
        val sig = offerSig(text, callId = offer.getString("callId"))
        assertRefused(offerFrame(text, sig, offer.getString("from"), offer.getString("to")), "channel")
    }

    @Test
    fun offerRefusedWhenItsFromIsNotTheSigner() {
        val offer = offerFixture()
        val text = JSONObject(offer.toString()).put("from", otherAddress).toString()
        assertRefused(offerFrame(text, offerSig(text), offer.getString("from"), offer.getString("to")), "inner_from_mismatch")
    }

    @Test
    fun offerRefusedWhenItsRecipientIsNotThisAccount() {
        val offer = offerFixture()
        val text = JSONObject(offer.toString()).put("to", otherAddress).toString()
        assertRefused(offerFrame(text, offerSig(text), offer.getString("from"), offer.getString("to")), "recipient")
    }

    @Test
    fun offerRefusedWhenItsEnvelopeSignMessageIsBlank() {
        val offer = offerFixture()
        val text = offer.toString()
        val o = offerFrame(text, offerSig(text), offer.getString("from"), offer.getString("to")) { env -> env.put("signMessage", "") }
        assertRefused(o, "offer_sign_message_invalid")
    }

    @Test
    fun offerRefusedWhenItsEnvelopeFromIsNotTheSigner() {
        val offer = offerFixture()
        val text = offer.toString()
        val o = offerFrame(text, offerSig(text), offer.getString("from"), offer.getString("to")) { env -> env.put("from", otherAddress) }
        assertRefused(o, "offer_envelope_from_mismatch")
    }

    @Test
    fun offerRefusedWhenAnUnsignedSiblingIsAControlSignal() {
        val offer = offerFixture()
        val text = offer.toString()
        val o = offerFrame(text, offerSig(text), offer.getString("from"), offer.getString("to")) { env -> env.put("extra", signal("voice_end_v1", CALL_A, SESSION_A)) }
        assertRefused(o, "offer_unsigned_sibling_signal")
    }

    @Test
    fun offerRefusedWhenTheSignedTextIsNotTheParsedSignal() {
        val offer = offerFixture()
        val text = offer.toString()
        val parsed = JSONObject(text).put("extra", 1).toString()
        assertRefused(offerFrame(text, offerSig(parsed), offer.getString("from"), offer.getString("to")), "shape")
    }

    @Test
    fun offerRefusedWhenItsArmorHashIsBlank() {
        val offer = offerFixture()
        val text = offer.toString()
        assertRefused(offerFrame(text, offerSig(text), offer.getString("from"), offer.getString("to"), armor = ""), "offer_armor_hash_invalid")
    }

    @Test
    fun aSecondCopyOfTheSameOfferIsRefusedAsAReplay() {
        val offer = offerFixture()
        val text = offer.toString()
        val replays = CallControlGate.ReplayGuard()
        val first = offerFrame(text, offerSig(text), offer.getString("from"), offer.getString("to"), armor = "same-offer-copy", replays = replays)
        assertTrue("the first copy is delivered, got $first", first is InboundCallControl.Outcome.Deliver)
        val second = offerFrame(text, offerSig(text), offer.getString("from"), offer.getString("to"), armor = "same-offer-copy", replays = replays)
        assertRefused(second, "offer_replay")
    }

    // offer_envelope_unparseable and offer_text_invalid are not reachable: signedSignal has already parsed the same envelope and needs a string text.

    // ---- one classification per frame ----

    @Test
    fun aFrameIsClassifiedOnceFromTheSignedText() {
        retain(CALL_A, SESSION_A)
        retain(CALL_B, SESSION_B)
        var calls = 0
        val plaintext = envelope(signal("voice_end_v1", CALL_A, SESSION_A).toString())
            .put("extra", signal("voice_end_v1", CALL_B, SESSION_B)).toString()
        val o = decide(plaintext, classify = { calls++; BeamioConetChatCallSignal.classify(it) })
        assertDeliver(o, "voice_end_v1", CALL_A, SESSION_A)
        assertEquals("classify calls for one frame", 1, calls)
    }

    @Test
    fun aFrameWithNoControlIsClassifiedOnceAndDeliversNothing() {
        var calls = 0
        val plaintext = envelope("hello").toString()
        assertOrdinary(decide(plaintext, classify = { calls++; BeamioConetChatCallSignal.classify(it) }), "not_control")
        assertEquals(1, calls)
        assertNull(BeamioConetChatCallSignal.classify("hello"))
        assertNotNull(BeamioConetChatCallSignal.classify(signal("voice_end_v1").toString()))
    }
}
