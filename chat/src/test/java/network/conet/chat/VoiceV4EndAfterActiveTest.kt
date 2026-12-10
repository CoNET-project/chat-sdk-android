package network.conet.chat

import network.conet.chat.InboundPipelineFixtures.CALL_A
import network.conet.chat.InboundPipelineFixtures.LOCAL
import network.conet.chat.InboundPipelineFixtures.NOW
import network.conet.chat.InboundPipelineFixtures.SENDER
import network.conet.chat.InboundPipelineFixtures.SESSION_A
import network.conet.chat.InboundPipelineFixtures.envelope
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

/**
 * Protocol 5A F7 on the Android SDK. After the answer is marked (voiceV4MarkActive), one frame is admitted: a plain voice_end_v1 from the peer
 * of this call that meets all four conditions at once (the outer signer is the peer; callId and sessionId are this call; `to` is this account;
 * the time window holds). Ringing, reject and timeout stay refused after the answer. Each refusal names the rule it pins.
 */
class VoiceV4EndAfterActiveTest {
    @get:org.junit.Rule
    val relayFixtures = VoiceV4RelayTestFixtures.rule()
    private val peer = SENDER
    private val stranger = "0x" + "4".repeat(40)
    private val offerExpiresAt = NOW + 900_000

    private val fixture by lazy {
        JSONObject(javaClass.classLoader!!.getResource("voice-v4/vectors/wire/offer-accept.json")!!.readText())
    }

    @Before
    fun clearStage() {
        VoiceV4CallStage.clear()
    }

    /** A retained call whose peer is recorded, then answered. */
    private fun answeredCall(expiresAt: Long = offerExpiresAt) {
        VoiceV4CallStage.retain(CALL_A, SESSION_A, expiresAt, LOCAL, peer)
        VoiceV4CallStage.markActive(CALL_A, SESSION_A)
    }

    /** A control frame as the wire carries it. The defaults are a valid nine-key voice_end_v1 from the peer to this account. */
    private fun frame(
        type: String = "voice_end_v1",
        from: String = peer,
        to: String = LOCAL,
        callId: String = CALL_A,
        sessionId: String = SESSION_A,
        now: Long = NOW,
        expiresAt: Long = now + 60_000,
        reason: String? = null,
    ): JSONObject = JSONObject()
        .put("type", type).put("proto", 4).put("callId", callId).put("sessionId", sessionId)
        .put("from", from).put("to", to).put("createdAt", now - 1000).put("expiresAt", expiresAt).put("timestamp", now)
        .also { if (reason != null) it.put("reason", reason) }

    private fun admit(f: JSONObject, outer: String = peer, local: String = LOCAL, now: Long = NOW): String? =
        VoiceV4InboundAdmission.admit(f, outer, local, now)

    // ---- positive controls ----

    /** The four conditions all hold: the frame is admitted. */
    @Test
    fun f7EndFromThePeerIsAdmittedAfterTheAnswer() {
        answeredCall()
        assertNull(admit(frame()))
    }

    /** Before the answer the same frame is the pre-connection cancel, admitted as before. */
    @Test
    fun preconnectEndFromThePeerIsStillAdmitted() {
        VoiceV4CallStage.retain(CALL_A, SESSION_A, offerExpiresAt, LOCAL, peer)
        assertNull(admit(frame()))
    }

    /** An answered call keeps its row past the offer's expiresAt until MarkEnded (R9). */
    @Test
    fun f7EndIsAdmittedLongAfterTheOfferExpiresWhileTheCallIsAnswered() {
        answeredCall(expiresAt = NOW + 1000)
        val later = NOW + 20 * 60_000L
        assertNull(admit(frame(now = later), now = later))
    }

    /** Without the answer the row still expires with the offer. */
    @Test
    fun aRingingRowStillExpiresWithTheOffer() {
        VoiceV4CallStage.retain(CALL_A, SESSION_A, NOW + 1000, LOCAL, peer)
        val later = NOW + 20 * 60_000L
        assertEquals("session", admit(frame(now = later), now = later))
    }

    // ---- negative controls after the answer ----

    /** Ringing, reject and timeout stay refused after the answer, even from the peer. */
    @Test
    fun ringingRejectAndTimeoutStayRefusedAfterTheAnswer() {
        answeredCall()
        assertEquals("not_preconnect", admit(frame(type = "voice_call_ringing_v1")))
        assertEquals("not_preconnect", admit(frame(type = "voice_call_reject_v1", reason = "declined")))
        assertEquals("not_preconnect", admit(frame(type = "voice_call_timeout_v1", reason = "timeout")))
    }

    /** The outer signer must be the peer of this call. */
    @Test
    fun endFromAThirdPartyIsRefusedAfterTheAnswer() {
        answeredCall()
        assertEquals("not_preconnect", admit(frame(from = stranger), outer = stranger))
        assertNotNull(admit(frame(), outer = stranger))
    }

    /** callId and sessionId must be this call. */
    @Test
    fun endForAnotherCallIsRefusedAfterTheAnswer() {
        answeredCall()
        assertEquals("session", admit(frame(callId = "%032x".format(7))))
        assertEquals("session", admit(frame(sessionId = "%032x".format(8))))
    }

    /** `to` must be this account. */
    @Test
    fun endNotAddressedToThisAccountIsRefusedAfterTheAnswer() {
        answeredCall()
        assertEquals("recipient", admit(frame(to = stranger)))
    }

    /** The time window: the frame's expiresAt has passed, or createdAt is more than 300 s ahead. */
    @Test
    fun endOutsideTheTimeWindowIsRefusedAfterTheAnswer() {
        answeredCall()
        assertEquals("time", admit(frame(expiresAt = NOW - 1)))
        assertEquals("time", admit(frame().put("createdAt", NOW + 300_001L).put("expiresAt", NOW + 400_000L)))
    }

    /** D539 R11: a frame without proto, with an extra key, or without expiresAt is refused after the answer. */
    @Test
    fun malformedEndIsRefusedAfterTheAnswer() {
        answeredCall()
        assertEquals("shape", admit(frame().also { it.remove("proto") }))
        assertEquals("shape", admit(frame(reason = "ended")))
        assertEquals("shape", admit(frame().also { it.remove("expiresAt") }))
    }

    /** After MarkEnded the row is released, so a replayed end is refused. */
    @Test
    fun endAfterMarkEndedIsRefused() {
        answeredCall()
        VoiceV4CallStage.markEnded(CALL_A, SESSION_A)
        assertEquals("session", admit(frame()))
    }

    /** A row retained through the four-argument retain has no recorded peer, so F7 never matches it. */
    @Test
    fun aRowWithoutARecordedPeerNeverMatchesF7() {
        VoiceV4CallStage.retain(CALL_A, SESSION_A, offerExpiresAt, LOCAL)
        VoiceV4CallStage.markActive(CALL_A, SESSION_A)
        assertEquals("not_preconnect", admit(frame()))
    }

    // ---- the production paths record the peer ----

    /** An admitted inbound offer records its caller as the peer. */
    @Test
    fun anInboundOfferRecordsItsCallerAsThePeer() {
        val offer = fixture.getJSONObject("offer")
        val caller = offer.getString("from")
        val callee = offer.getString("to")
        val callId = offer.getString("callId")
        val sessionId = offer.getString("sessionId")
        val now = offer.getLong("createdAt") + 1000
        assertNull(VoiceV4InboundAdmission.admit(offer, caller, callee, now))
        VoiceV4CallStage.markActive(callId, sessionId)
        assertNull(admit(frame(from = caller, to = callee, callId = callId, sessionId = sessionId, now = now), outer = caller, local = callee, now = now))
        assertEquals("not_preconnect", admit(frame(from = stranger, to = callee, callId = callId, sessionId = sessionId, now = now), outer = stranger, local = callee, now = now))
    }

    /** An outgoing offer records its target as the peer. */
    @Test
    fun anOutgoingOfferRecordsItsTargetAsThePeer() {
        val offer = fixture.getJSONObject("offer")
        val me = offer.getString("from")
        val target = offer.getString("to")
        val callId = offer.getString("callId")
        val sessionId = offer.getString("sessionId")
        val now = offer.getLong("createdAt") + 1000
        assertNull(VoiceV4OutgoingGuard.check(offer.toString(), me, target, now))
        VoiceV4CallStage.markActive(callId, sessionId)
        assertNull(admit(frame(from = target, to = me, callId = callId, sessionId = sessionId, now = now), outer = target, local = me, now = now))
        assertEquals("not_preconnect", admit(frame(from = stranger, to = me, callId = callId, sessionId = sessionId, now = now), outer = stranger, local = me, now = now))
    }

    // ---- the shell's delivery ----

    /** An admitted end after the answer is delivered to the shell as the call's end. */
    @Test
    fun anAdmittedEndAfterTheAnswerIsDeliveredToTheShell() {
        answeredCall()
        val plaintext = envelope(frame().toString(), from = peer).toString()
        val o = InboundCallControl.decide(plaintext, peer, "armor-f7-end", CallControlGate.ReplayGuard(), LOCAL, NOW)
        assertTrue("delivered, got $o", o is InboundCallControl.Outcome.Deliver)
        o as InboundCallControl.Outcome.Deliver
        assertEquals("voice_end_v1", o.type)
        assertEquals(CALL_A, o.callId)
        assertEquals(SESSION_A, o.sessionId)
        assertEquals(peer, o.from)
    }

    /** A ringing frame after the answer is refused as a whole by the decision, not delivered. */
    @Test
    fun aRingingFrameAfterTheAnswerIsRefusedByTheDecision() {
        answeredCall()
        val plaintext = envelope(frame(type = "voice_call_ringing_v1").toString(), from = peer).toString()
        val o = InboundCallControl.decide(plaintext, peer, "armor-f7-ring", CallControlGate.ReplayGuard(), LOCAL, NOW)
        assertTrue("refused, got $o", o is InboundCallControl.Outcome.Refused)
        assertEquals("not_preconnect", (o as InboundCallControl.Outcome.Refused).code)
    }
}
