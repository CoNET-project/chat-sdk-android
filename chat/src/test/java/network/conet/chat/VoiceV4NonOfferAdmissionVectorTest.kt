package network.conet.chat

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Before
import org.junit.Test

/**
 * Shared three-SDK non-offer admission vectors — product [VoiceV4InboundAdmission] /
 * [VoiceV4Wire.verifyAccept] by `layer` (D91 cont.3 / protocol 5A).
 */
class VoiceV4NonOfferAdmissionVectorTest {
    @get:org.junit.Rule
    val relayFixtures = VoiceV4RelayTestFixtures.rule()
    private val shared: JSONObject by lazy {
        JSONObject(
            javaClass.classLoader!!
                .getResource("voice-v4/vectors/wire/non-offer-admission-shared.json")!!
                .readText(),
        )
    }

    @Before
    fun clearCallStage() {
        VoiceV4CallStage.clear()
    }

    @Test
    fun sharedNonOfferAdmissionVectorsMatchExpectedAcceptOrNamedReject() {
        val cases: JSONArray = shared.getJSONArray("cases")
        val localEoa = shared.getString("localEoa")
        val nowMs = shared.getLong("nowMs")
        assertEquals(44, cases.length())
        for (i in 0 until cases.length()) {
            val case = cases.getJSONObject(i)
            val id = case.getString("id")
            val layer = case.getString("layer")
            if (layer == "sdk_inbound_discard") {
                val plaintext = case.getString("plaintext")
                val discard = BeamioVoiceInboundGuard.shouldDiscardUnknownVoiceType(plaintext)
                assertEquals(id, case.getBoolean("discard"), discard)
                continue
            }
            val inner = when {
                case.has("accept") -> JSONObject(case.getJSONObject("accept").toString())
                case.has("signal") -> JSONObject(case.getJSONObject("signal").toString())
                else -> fail("case $id missing accept/signal") as Nothing
            }
            val offer = if (case.has("offer")) {
                JSONObject(case.getJSONObject("offer").toString())
            } else {
                null
            }
            val outerFrom = if (case.has("outerFrom") && !case.isNull("outerFrom")) {
                case.getString("outerFrom")
            } else {
                inner.optString("from")
            }
            val caseLocalEoa = case.optString("localEoa", localEoa)
            val caseNowMs = case.optLong("nowMs", nowMs)
            VoiceV4CallStage.clear()
            if (offer != null && layer == "sdk_inbound" && !inner.optString("type").startsWith("voice_call_accept")) {
                // Retain with the real call peer so active post-answer admission tests real F7 rules.
                val peer = if (caseLocalEoa.equals(offer.getString("to"), ignoreCase = true)) {
                    offer.getString("from")
                } else {
                    offer.getString("to")
                }.lowercase()
                VoiceV4CallStage.retain(
                    offer.getString("callId"),
                    offer.getString("sessionId"),
                    offer.getLong("expiresAt"),
                    caseLocalEoa,
                    peer = peer,
                )
            }
            if (case.optBoolean("callStageActive", false) && offer != null) {
                VoiceV4CallStage.markActive(offer.getString("callId"), offer.getString("sessionId"))
            }
            if (case.optBoolean("callStageEnded", false) && offer != null) {
                VoiceV4CallStage.markEnded(offer.getString("callId"), offer.getString("sessionId"))
            }
            val err = when (layer) {
                "host_accept" -> {
                    requireNotNull(offer) { "$id host_accept requires offer" }
                    VoiceV4Wire.verifyAccept(offer, inner, caseLocalEoa, caseNowMs)
                }
                "sdk_inbound" -> VoiceV4InboundAdmission.admit(inner, outerFrom, caseLocalEoa, caseNowMs)
                else -> fail("unknown layer $layer in $id") as Nothing
            }
            when (case.getString("expect")) {
                "accept" -> assertNull("$id expected accept but got $err", err)
                "reject" -> assertEquals(id, case.getString("failureCode"), err)
                else -> fail("unknown expect in $id")
            }
        }
    }

    @Test
    fun depthCapVectorsFromSharedFixtureMatchDiscardExpectation() {
        // Reuse the frozen shared plaintext (hand-escaped literals drift easily).
        val cases = shared.getJSONArray("cases")
        var depth9 = false
        var within8 = false
        for (i in 0 until cases.length()) {
            val case = cases.getJSONObject(i)
            when (case.getString("id")) {
                "reject_unknown_voice_nested_depth_9" -> {
                    depth9 = true
                    assertTrue(BeamioVoiceInboundGuard.shouldDiscardUnknownVoiceType(case.getString("plaintext")))
                }
                "accept_nested_text_within_depth_8" -> {
                    within8 = true
                    assertFalse(BeamioVoiceInboundGuard.shouldDiscardUnknownVoiceType(case.getString("plaintext")))
                }
            }
        }
        assertTrue(depth9)
        assertTrue(within8)
    }

    @Test
    fun depthRuleVectorsCoverUserJsonBeyondEightAndTheHardCapEdge() {
        // Depth is not a refusal reason: user JSON at layers 8, 20 and 31 is kept; an unknown voice* name beyond 8 and
        // a string at layer 32 (HARD_CAP) are refused. Each id must be present, with the discard value from the file.
        val expected = mapOf(
            "accept_user_json_depth_8" to false,
            "accept_user_json_depth_9plus" to false,
            "reject_unknown_voice_beyond_8" to true,
            "accept_user_json_layer_31_below_hard_cap" to false,
            "reject_user_json_layer_32_hard_cap" to true,
        )
        val cases = shared.getJSONArray("cases")
        val seen = HashMap<String, Boolean>()
        for (i in 0 until cases.length()) {
            val case = cases.getJSONObject(i)
            val id = case.getString("id")
            if (id !in expected) continue
            seen[id] = BeamioVoiceInboundGuard.shouldDiscardUnknownVoiceType(case.getString("plaintext"))
            assertEquals(id, expected.getValue(id), seen.getValue(id))
            assertEquals(id, expected.getValue(id), case.getBoolean("discard"))
        }
        assertEquals(expected.keys, seen.keys)
    }

    @Test
    fun unknownVoiceTypeDiscardAlignsWithIosMailboxGuardNameRules() {
        assertTrue(
            BeamioVoiceInboundGuard.shouldDiscardUnknownVoiceType(
                """{"type":"voice_call_cancel_v1","callId":"x"}""",
            ),
        )
        assertTrue(
            BeamioVoiceInboundGuard.shouldDiscardUnknownVoiceType(
                """{"type":"Voice_call_offer_v1"}""",
            ),
        )
        assertFalse(
            BeamioVoiceInboundGuard.shouldDiscardUnknownVoiceType(
                """{"type":"voice_call_offer_v1"}""",
            ),
        )
        assertFalse(
            BeamioVoiceInboundGuard.shouldDiscardUnknownVoiceType(
                """{"type":"voice_message_v1","durationMs":1000}""",
            ),
        )
        assertFalse(
            BeamioVoiceInboundGuard.shouldDiscardUnknownVoiceType(
                """{"type":"text","text":"hello"}""",
            ),
        )
    }

    @Test
    fun typeAndCommandKeysAreBothJudgedAtAnyLayerWithoutDepthRefusal() {
        // A `command` unknown voice* name, nested under plain objects (depth 3), is dropped.
        val commandNested = JSONObject().put("n", JSONObject().put("c", JSONObject().put("command", "voice_nested_unknown_v1")))
        assertTrue(BeamioVoiceInboundGuard.shouldDiscardUnknownVoiceType(commandNested.toString()))
        // A `type` unknown voice* name inside a JSON string layer is dropped.
        val typeInText = JSONObject().put("text", JSONObject().put("type", "voice_nested_unknown_v1").toString())
        assertTrue(BeamioVoiceInboundGuard.shouldDiscardUnknownVoiceType(typeInText.toString()))
        // The same unknown name inside strict standard base64 of JSON is dropped too.
        val b64 = java.util.Base64.getEncoder().encodeToString("""{"type":"voice_nested_unknown_v1"}""".toByteArray(Charsets.UTF_8))
        assertTrue(BeamioVoiceInboundGuard.shouldDiscardUnknownVoiceType(JSONObject().put("text", b64).toString()))
        // Allowed signal names under `command` are kept; a non-voice command is kept.
        assertFalse(BeamioVoiceInboundGuard.shouldDiscardUnknownVoiceType("""{"command":"voice_call_offer_v1"}"""))
        assertFalse(BeamioVoiceInboundGuard.shouldDiscardUnknownVoiceType("""{"command":"gossip_delivery_ack"}"""))
        // A deep user-text chain with no voice* name is kept (depth below HARD_CAP is not a reason).
        val deepPlain = JSONObject().put("v", "x")
        var o: JSONObject = deepPlain
        for (i in 0 until 20) o = JSONObject().put("n", o)
        assertFalse(BeamioVoiceInboundGuard.shouldDiscardUnknownVoiceType(o.toString()))
    }

    @Test
    fun bomPrefixedJsonIsWalkedAtStringAndBase64LayersAndKnownSignalStillKept() {
        // A leading byte-order mark (one or several, or mixed with whitespace) does not hide JSON from the walk.
        val bom = "\uFEFF"
        val unknownJson = """{"type":"voice_probe_unknown_v1"}"""
        val unknownB64 = java.util.Base64.getEncoder().encodeToString((bom + unknownJson).toByteArray(Charsets.UTF_8))
        assertTrue(BeamioVoiceInboundGuard.shouldDiscardUnknownVoiceType(JSONObject().put("text", unknownB64).toString()))
        assertTrue(BeamioVoiceInboundGuard.shouldDiscardUnknownVoiceType(JSONObject().put("text", bom + unknownJson).toString()))
        assertTrue(BeamioVoiceInboundGuard.shouldDiscardUnknownVoiceType(JSONObject().put("text", bom + bom + unknownJson).toString()))
        assertTrue(BeamioVoiceInboundGuard.shouldDiscardUnknownVoiceType(JSONObject().put("text", bom + " " + unknownJson).toString()))
        // A BOM in front of a known call signal is kept: the allowed name still decides.
        val knownOffer = """{"type":"voice_call_offer_v1","callId":"aa","sessionId":"bb"}"""
        assertFalse(BeamioVoiceInboundGuard.shouldDiscardUnknownVoiceType(JSONObject().put("text", bom + knownOffer).toString()))
    }
}
