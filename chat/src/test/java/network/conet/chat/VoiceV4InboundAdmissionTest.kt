package network.conet.chat

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

/** Product [VoiceV4InboundAdmission] + retain registry (protocol 5A / D91 cont.3). */
class VoiceV4InboundAdmissionTest {
    @get:org.junit.Rule
    val relayFixtures = VoiceV4RelayTestFixtures.rule()
    private val fixture by lazy {
        JSONObject(javaClass.classLoader!!.getResource("voice-v4/vectors/wire/offer-accept.json")!!.readText())
    }

    @Before
    fun reset() {
        VoiceV4CallStage.clear()
    }

    @Test
    fun inboundOfferRetainsCallForLaterControl() {
        val offer = fixture.getJSONObject("offer")
        val callee = offer.getString("to")
        val now = offer.getLong("createdAt") + 1000
        assertNull(VoiceV4InboundAdmission.admit(offer, offer.getString("from"), callee, now))
        assertTrue(VoiceV4CallStage.hasRetained(offer.getString("callId"), offer.getString("sessionId"), now))
        assertTrue(
            VoiceV4CallStage.isRetainedPreconnect(
                offer.getString("callId"),
                offer.getString("sessionId"),
                now,
            ),
        )
    }

    /** Wire-only admit: a relay miss does not block retain; the host seals declined after the key gate. */
    @Test
    fun inboundOfferAdmitsOnWireEvenWhenRelayMisses() {
        val offer = fixture.getJSONObject("offer")
        val callee = offer.getString("to")
        val now = offer.getLong("createdAt") + 1000
        val prevLoader = VoiceV4Wire.relayNodeLoader
        val prevRefresh = VoiceV4Wire.relayRefreshOnce
        try {
            VoiceV4Wire.relayNodeLoader = { emptyList() }
            VoiceV4Wire.relayRefreshOnce = {}
            assertEquals(VoiceV4Wire.RELAY_KEY_CHECK_FAILED, VoiceV4Wire.verifyOffer(offer, callee, now))
            assertNull(VoiceV4InboundAdmission.admit(offer, offer.getString("from"), callee, now))
            assertTrue(VoiceV4CallStage.hasRetained(offer.getString("callId"), offer.getString("sessionId"), now))
        } finally {
            VoiceV4Wire.relayNodeLoader = prevLoader
            VoiceV4Wire.relayRefreshOnce = prevRefresh
        }
    }

    @Test
    fun controlWithoutRetainIsSessionReject() {
        val offer = fixture.getJSONObject("offer")
        val dialer = offer.getString("from")
        val callee = offer.getString("to")
        val now = 1796256001000L
        val reject = JSONObject()
            .put("type", "voice_call_reject_v1")
            .put("proto", 4)
            .put("callId", offer.getString("callId"))
            .put("sessionId", offer.getString("sessionId"))
            .put("from", callee)
            .put("to", dialer)
            .put("createdAt", now)
            .put("expiresAt", now + 60_000)
            .put("timestamp", now)
        assertEquals("session", VoiceV4InboundAdmission.admit(reject, callee, dialer, now))
    }

    /** Protocol 5A F7: after the answer, a voice_end_v1 is admitted from the recorded peer only; the stranger's end is refused. */
    @Test
    fun chatEndAfterActiveIsAdmittedOnlyFromThePeer() {
        val offer = fixture.getJSONObject("offer")
        val dialer = offer.getString("from")
        val callee = offer.getString("to")
        val now = 1796256001000L
        VoiceV4CallStage.retain(offer.getString("callId"), offer.getString("sessionId"), offer.getLong("expiresAt"), dialer, callee)
        VoiceV4CallStage.markActive(offer.getString("callId"), offer.getString("sessionId"))
        val end = JSONObject()
            .put("type", "voice_end_v1")
            .put("proto", 4)
            .put("callId", offer.getString("callId"))
            .put("sessionId", offer.getString("sessionId"))
            .put("from", callee)
            .put("to", dialer)
            .put("createdAt", now)
            .put("expiresAt", now + 60_000)
            .put("timestamp", now)
        assertNull(VoiceV4InboundAdmission.admit(end, callee, dialer, now))
        val stranger = "0x" + "5".repeat(40)
        assertEquals("not_preconnect", VoiceV4InboundAdmission.admit(JSONObject(end.toString()).put("from", stranger), stranger, dialer, now))
    }

    @Test
    fun retainCapEvictsOldest() {
        val now = 1_000_000L
        for (i in 0 until 1001) {
            val callId = "%032x".format(i)
            val sessionId = "%032x".format(i + 1)
            VoiceV4CallStage.retain(callId, sessionId, now + 60_000, "0x2222222222222222222222222222222222222222")
        }
        // Cap is 1000: oldest retained row is gone; newest remains (product APIs only).
        assertFalse(VoiceV4CallStage.hasRetained("%032x".format(0), "%032x".format(1), now))
        assertFalse(VoiceV4CallStage.isRetainedPreconnect("%032x".format(0), "%032x".format(1), now))
        assertTrue(VoiceV4CallStage.hasRetained("%032x".format(1000), "%032x".format(1001), now))
        assertTrue(VoiceV4CallStage.isRetainedPreconnect("%032x".format(1000), "%032x".format(1001), now))
        val rejectOldest = JSONObject()
            .put("type", "voice_call_reject_v1")
            .put("proto", 4)
            .put("callId", "%032x".format(0))
            .put("sessionId", "%032x".format(1))
            .put("from", "0x1111111111111111111111111111111111111111")
            .put("to", "0x2222222222222222222222222222222222222222")
            .put("reason", "declined")
            .put("createdAt", now)
            .put("expiresAt", now + 60_000)
            .put("timestamp", now)
        assertEquals(
            "session",
            VoiceV4InboundAdmission.admit(
                rejectOldest,
                "0x1111111111111111111111111111111111111111",
                "0x2222222222222222222222222222222222222222",
                now,
            ),
        )
        val rejectNewest = JSONObject()
            .put("type", "voice_call_reject_v1")
            .put("proto", 4)
            .put("callId", "%032x".format(1000))
            .put("sessionId", "%032x".format(1001))
            .put("from", "0x1111111111111111111111111111111111111111")
            .put("to", "0x2222222222222222222222222222222222222222")
            .put("reason", "declined")
            .put("createdAt", now)
            .put("expiresAt", now + 60_000)
            .put("timestamp", now)
        assertNull(
            VoiceV4InboundAdmission.admit(
                rejectNewest,
                "0x1111111111111111111111111111111111111111",
                "0x2222222222222222222222222222222222222222",
                now,
            ),
        )
    }

    @Test
    fun retainExpiresWithOfferExpiresAt() {
        val callId = "a".repeat(32)
        val sessionId = "b".repeat(32)
        VoiceV4CallStage.retain(callId, sessionId, 1000L, "0x2222222222222222222222222222222222222222")
        assertTrue(VoiceV4CallStage.hasRetained(callId, sessionId, 999L))
        assertFalse(VoiceV4CallStage.hasRetained(callId, sessionId, 1001L))
    }

    @Test
    fun acceptShapeOnlyDoesNotRequireRetain() {
        val accept = fixture.getJSONObject("accept")
        val dialer = accept.getString("to")
        val now = accept.getLong("createdAt")
        assertNull(VoiceV4InboundAdmission.admit(accept, accept.getString("from"), dialer, now))
    }

    // ---- Recovered signer in EIP-55 checksum form; inner `from` stays lower-case (checksum mirror) ----
    // Checksum literals are from ethers 6.16.0 getAddress and eth_utils to_checksum_address (independent oracles).

    private val calleeLower = "0x1563915e194d8cfba1943570603f7606a3115508"
    private val callerLower = "0x19e7e376e7c213b7e7e7e46cc70a5dd086daff2a"
    private val calleeChecksum = "0x1563915e194D8CfBA1943570603F7606A3115508"
    private val callerChecksum = "0x19E7E376E7C213B7E7e7e46cc70A5dD086DAff2A"
    private val otherChecksum = "0xABaBaBaBABabABabAbAbABAbABabababaBaBABaB"

    private fun controlFrame(type: String, from: String, to: String, now: Long): JSONObject {
        val frame = JSONObject()
            .put("type", type)
            .put("proto", 4)
            .put("callId", fixture.getJSONObject("offer").getString("callId"))
            .put("sessionId", fixture.getJSONObject("offer").getString("sessionId"))
            .put("from", from)
            .put("to", to)
            .put("createdAt", now)
            .put("expiresAt", now + 60_000)
            .put("timestamp", now)
        if (type == "voice_call_reject_v1") frame.put("reason", "declined")
        if (type == "voice_call_timeout_v1") frame.put("reason", "timeout")
        return frame
    }

    private val controlTypes = listOf(
        "voice_call_ringing_v1",
        "voice_call_reject_v1",
        "voice_call_timeout_v1",
        "voice_end_v1",
    )

    @Test
    fun checksumOuterSignerAdmitsOfferWithLowerCaseInner() {
        val offer = fixture.getJSONObject("offer")
        val now = offer.getLong("createdAt") + 1000
        // offer.from = caller (lower), offer.to = callee (local)
        assertNull(VoiceV4InboundAdmission.admit(offer, callerChecksum, calleeLower, now))
        assertTrue(VoiceV4CallStage.hasRetained(offer.getString("callId"), offer.getString("sessionId"), now))
    }

    @Test
    fun checksumOuterSignerAdmitsAcceptWithLowerCaseInner() {
        val accept = fixture.getJSONObject("accept")
        val now = accept.getLong("createdAt")
        // accept.from = callee (lower), accept.to = caller (local)
        assertNull(VoiceV4InboundAdmission.admit(accept, calleeChecksum, callerLower, now))
    }

    @Test
    fun checksumOuterSignerAdmitsEachControlFrameWithLowerCaseInner() {
        val offer = fixture.getJSONObject("offer")
        val now = 1796256001000L
        VoiceV4CallStage.retain(offer.getString("callId"), offer.getString("sessionId"), offer.getLong("expiresAt"), callerLower)
        for (type in controlTypes) {
            assertNull(
                type,
                VoiceV4InboundAdmission.admit(controlFrame(type, calleeLower, callerLower, now), calleeChecksum, callerLower, now),
            )
        }
    }

    @Test
    fun checksumOuterOfAnotherAddressIsStillRefused() {
        val offer = fixture.getJSONObject("offer")
        val accept = fixture.getJSONObject("accept")
        val now = 1796256001000L
        VoiceV4CallStage.retain(offer.getString("callId"), offer.getString("sessionId"), offer.getLong("expiresAt"), callerLower)
        assertEquals("inner_from_mismatch", VoiceV4InboundAdmission.admit(offer, otherChecksum, calleeLower, now))
        assertEquals("inner_from_mismatch", VoiceV4InboundAdmission.admit(accept, otherChecksum, callerLower, now))
        for (type in controlTypes) {
            assertEquals(
                type,
                "inner_from_mismatch",
                VoiceV4InboundAdmission.admit(controlFrame(type, calleeLower, callerLower, now), otherChecksum, callerLower, now),
            )
        }
    }

    @Test
    fun checksumOuterDoesNotLoosenInnerLowerCaseFormat() {
        val offer = fixture.getJSONObject("offer")
        val accept = fixture.getJSONObject("accept")
        val now = 1796256001000L
        VoiceV4CallStage.retain(offer.getString("callId"), offer.getString("sessionId"), offer.getLong("expiresAt"), callerLower)
        // Inner `from` in checksum form: the case-insensitive compare passes, the lower-case EOA rule refuses it.
        val offerChecksumInner = JSONObject(offer.toString()).put("from", callerChecksum)
        assertEquals("identity", VoiceV4InboundAdmission.admit(offerChecksumInner, callerChecksum, calleeLower, now))
        val acceptChecksumInner = JSONObject(accept.toString()).put("from", calleeChecksum)
        assertEquals("shape", VoiceV4InboundAdmission.admit(acceptChecksumInner, calleeChecksum, callerLower, accept.getLong("createdAt")))
        assertEquals(
            "shape",
            VoiceV4InboundAdmission.admit(
                controlFrame("voice_call_ringing_v1", calleeChecksum, callerLower, now),
                calleeChecksum,
                callerLower,
                now,
            ),
        )
    }
}
