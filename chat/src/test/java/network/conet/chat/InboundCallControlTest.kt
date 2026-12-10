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
    @get:org.junit.Rule
    val relayFixtures = VoiceV4RelayTestFixtures.rule()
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
     * A valid offer inside the signed text is admitted and retains its call, and it is not delivered as call control: the gate takes only the
     * control kinds, and an offer belongs to the offer path. The offer is the frozen test-only offer of the wire vectors, signed with the test-only key.
     */
    @Test
    fun aValidOfferInsideTheSignedTextIsRetainedAndNotDelivered() {
        val offer = JSONObject(javaClass.classLoader!!.getResource("voice-v4/vectors/wire/offer-accept.json")!!.readText()).getJSONObject("offer")
        val caller = offer.getString("from")
        val recipient = offer.getString("to")
        val nowMs = 1796256001000L
        val plaintext = envelope(offer.toString(), caller).toString()
        val o = InboundCallControl.decide(plaintext, caller, "armor-valid-offer", CallControlGate.ReplayGuard(), recipient, nowMs)
        assertOrdinary(o, "not_control_kind")
        assertTrue("the offer retains its call", VoiceV4CallStage.hasRetained(offer.getString("callId"), offer.getString("sessionId"), nowMs))
    }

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
