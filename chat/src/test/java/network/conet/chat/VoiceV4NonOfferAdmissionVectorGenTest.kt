package network.conet.chat

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import network.conet.chat.nativekey.Eip191Signer
import java.io.File
import java.security.MessageDigest

private const val CHECKSUM_CASE_ID = "positive_reject_preconnect_checksum_outer"
private const val CHECKSUM_SOURCE_ID = "positive_reject_preconnect"
private const val DEPTH9_ID = "reject_unknown_voice_nested_depth_9"
private const val ENVELOPE_MS = 1796256001000L
private val DEPTH_RULE_CASE_IDS = listOf(
    "accept_user_json_depth_8",
    "accept_user_json_depth_9plus",
    "reject_unknown_voice_beyond_8",
    "accept_user_json_layer_31_below_hard_cap",
    "reject_user_json_layer_32_hard_cap",
)
private val BOM_CASE_IDS = listOf(
    "reject_unknown_voice_bom_base64",
    "reject_unknown_voice_bom_string",
    "accept_bom_known_signal_control",
)
private val BASE64_CASE_IDS = listOf(
    "accept_std_b64_with_hyphen_not_decoded",
    "accept_bom_before_std_b64_text_not_decoded",
)
private val ASCII_WHITESPACE_CASE_IDS = listOf(
    "reject_std_b64_lf_every_76_unknown_voice",
    "reject_std_b64_crlf_every_76_unknown_voice",
    "reject_std_b64_space_inserted_unknown_voice",
    "reject_std_b64_tab_inserted_unknown_voice",
)

/**
 * Freeze checker / optional regenerator for non-offer-admission-shared.json.
 *
 * Default: assert every case has `layer`, case count is 32 (16 admission + 16 discard-layer), the hard cap is 32,
 * and SHA256SUMS.package matches on-disk bytes. Set `-Pvoice.v4.regen=true` to rewrite the shared file from its own
 * payload: it derives the checksum-outer case and the depth-rule cases, then rewrites layer annotations and SHA256SUMS.
 */
class VoiceV4NonOfferAdmissionVectorGenTest {
    @get:org.junit.Rule
    val relayFixtures = VoiceV4RelayTestFixtures.rule()
    private val layers = mapOf(
        "positive_accept_in_window" to "sdk_inbound",
        "positive_reject_preconnect" to "sdk_inbound",
        "positive_reject_preconnect_checksum_outer" to "sdk_inbound",
        "positive_ringing_preconnect" to "sdk_inbound",
        "positive_timeout_preconnect" to "sdk_inbound",
        "positive_end_preconnect" to "sdk_inbound",
        "reject_unknown_voice_type" to "sdk_inbound",
        "reject_accept_signer_not_callee" to "host_accept",
        "reject_accept_to_not_local" to "sdk_inbound",
        "reject_accept_expired" to "sdk_inbound",
        "reject_control_sid_not_this_call" to "sdk_inbound",
        "reject_control_never_retained" to "sdk_inbound",
        "reject_control_to_not_local" to "sdk_inbound",
        "reject_control_expired" to "sdk_inbound",
        "accept_chat_end_after_active" to "sdk_inbound",
        "accept_chat_end_after_active_long_call_15min" to "sdk_inbound",
        "end_after_active_signer_not_peer" to "sdk_inbound",
        "end_after_active_ids_mismatch" to "sdk_inbound",
        "end_after_active_to_not_local" to "sdk_inbound",
        "end_after_active_expired" to "sdk_inbound",
        "end_after_ended" to "sdk_inbound",
        "reject_ringing_after_active" to "sdk_inbound",
        "reject_reject_after_active" to "sdk_inbound",
        "reject_timeout_after_active" to "sdk_inbound",
        "control_missing_proto" to "sdk_inbound",
        "end_extra_reason_key" to "sdk_inbound",
        "end_missing_expiresAt" to "sdk_inbound",
        "reject_inner_from_mismatch" to "sdk_inbound",
        "reject_unknown_voice_nested_depth_9" to "sdk_inbound_discard",
        "accept_nested_text_within_depth_8" to "sdk_inbound_discard",
        "accept_user_json_depth_8" to "sdk_inbound_discard",
        "accept_user_json_depth_9plus" to "sdk_inbound_discard",
        "reject_unknown_voice_beyond_8" to "sdk_inbound_discard",
        "accept_user_json_layer_31_below_hard_cap" to "sdk_inbound_discard",
        "reject_user_json_layer_32_hard_cap" to "sdk_inbound_discard",
        "reject_unknown_voice_bom_base64" to "sdk_inbound_discard",
        "reject_unknown_voice_bom_string" to "sdk_inbound_discard",
        "accept_bom_known_signal_control" to "sdk_inbound_discard",
        "accept_std_b64_with_hyphen_not_decoded" to "sdk_inbound_discard",
        "accept_bom_before_std_b64_text_not_decoded" to "sdk_inbound_discard",
        "reject_std_b64_lf_every_76_unknown_voice" to "sdk_inbound_discard",
        "reject_std_b64_crlf_every_76_unknown_voice" to "sdk_inbound_discard",
        "reject_std_b64_space_inserted_unknown_voice" to "sdk_inbound_discard",
        "reject_std_b64_tab_inserted_unknown_voice" to "sdk_inbound_discard",
    )

    @Test
    fun frozenSharedVectorHasLayersNeverRetainedAndMatchingSha256() {
        if (System.getProperty("voice.v4.regen") == "true") {
            regenerateLayerAnnotationsAndSha256Sums()
        }
        val bytes = javaClass.classLoader!!
            .getResource("voice-v4/vectors/wire/non-offer-admission-shared.json")!!
            .readBytes()
        val shared = JSONObject(String(bytes, Charsets.UTF_8))
        val cases = shared.getJSONArray("cases")
        assertEquals(44, cases.length())
        assertEquals(32, BeamioVoiceInboundGuard.HARD_CAP)
        val ids = HashSet<String>()
        for (i in 0 until cases.length()) {
            val c = cases.getJSONObject(i)
            val id = c.getString("id")
            ids.add(id)
            assertEquals(id, layers[id], c.getString("layer"))
        }
        assertTrue(ids.contains("reject_control_never_retained"))
        assertTrue(ids.contains(DEPTH9_ID))
        assertTrue(ids.contains("accept_nested_text_within_depth_8"))
        assertTrue(ids.contains(CHECKSUM_CASE_ID))
        for (id in DEPTH_RULE_CASE_IDS) assertTrue(id, ids.contains(id))
        for (id in BOM_CASE_IDS) assertTrue(id, ids.contains(id))
        for (id in BASE64_CASE_IDS) assertTrue(id, ids.contains(id))
        for (id in ASCII_WHITESPACE_CASE_IDS) assertTrue(id, ids.contains(id))
        // Independent oracle: ethers 6.16.0 getAddress (cross-checked with eth_utils).
        val checksumCase = (0 until cases.length()).map { cases.getJSONObject(it) }.first { it.getString("id") == CHECKSUM_CASE_ID }
        assertEquals("0x1563915e194D8CfBA1943570603F7606A3115508", checksumCase.getString("outerFrom"))
        assertEquals("accept", checksumCase.getString("expect"))
        val digest = sha256Hex(bytes)
        val sumsLine = javaClass.classLoader!!
            .getResource("voice-v4/SHA256SUMS.package")!!
            .readText()
            .lineSequence()
            .first { it.contains("non-offer-admission-shared.json") }
        assertTrue("SHA256SUMS mismatch: $sumsLine vs $digest", sumsLine.startsWith(digest))
    }

    /**
     * The shared vector file holds only ASCII bytes. Non-ASCII characters are written as unicode escapes by the
     * generator; a raw byte (0x80 or above) in the file fails this check.
     */
    @Test
    fun sharedVectorFileContainsOnlyAsciiBytes() {
        val bytes = javaClass.classLoader!!
            .getResource("voice-v4/vectors/wire/non-offer-admission-shared.json")!!
            .readBytes()
        val nonAsciiBytes = bytes.count { (it.toInt() and 0xFF) >= 0x80 }
        assertEquals("non-ASCII bytes in the shared vector file", 0, nonAsciiBytes)
    }

    @Test
    fun frozenWrongAcceptSigStillFailsWithSignatureCodeOnHostLayer() {
        val shared = JSONObject(
            javaClass.classLoader!!
                .getResource("voice-v4/vectors/wire/non-offer-admission-shared.json")!!
                .readText(),
        )
        val cases = shared.getJSONArray("cases")
        var found = false
        for (i in 0 until cases.length()) {
            val case = cases.getJSONObject(i)
            if (case.getString("id") != "reject_accept_signer_not_callee") continue
            found = true
            assertEquals("host_accept", case.getString("layer"))
            val offer = case.getJSONObject("offer")
            val accept = case.getJSONObject("accept")
            assertEquals(
                "signature",
                VoiceV4Wire.verifyAccept(
                    offer,
                    accept,
                    shared.getString("localEoa"),
                    shared.getLong("nowMs"),
                ),
            )
            assertNull(
                VoiceV4InboundAdmission.admit(
                    accept,
                    case.getString("outerFrom"),
                    shared.getString("localEoa"),
                    shared.getLong("nowMs"),
                ),
            )
        }
        assertEquals(true, found)
    }

    /**
     * Derives the checksum-outer case from [CHECKSUM_SOURCE_ID]: the same frame and signatures, with
     * `outerFrom` written in EIP-55 checksum form (what ethers `verifyMessage` returns). Idempotent.
     */
    private fun addChecksumOuterCase(cases: JSONArray) {
        for (i in 0 until cases.length()) {
            if (cases.getJSONObject(i).getString("id") == CHECKSUM_CASE_ID) return
        }
        val source = (0 until cases.length()).map { cases.getJSONObject(it) }
            .first { it.getString("id") == CHECKSUM_SOURCE_ID }
        val derived = JSONObject(source.toString())
        derived.put("id", CHECKSUM_CASE_ID)
        derived.put("outerFrom", eip55(source.getString("outerFrom")))
        derived.put(
            "note",
            "Recovered signer in EIP-55 checksum form (as ethers verifyMessage returns); inner from stays lower-case. " +
                "Derived from $CHECKSUM_SOURCE_ID by addChecksumOuterCase.",
        )
        cases.put(derived)
    }

    /**
     * The envelope a sender produces around user content: the plaintext (layer 0) is the envelope object (layer 1); its
     * `text` is the pending row (layer 2 string, layer 3 object); the pending row's `text` is the content (layer 4 string).
     * A content object therefore sits at layer 5, and a string leaf inside an object at layer d sits at layer d+1.
     */
    private fun envelopeAround(content: String): String {
        val pending = JSONObject()
            .put("sendId", "5f3c1a2b-0000-4000-8000-000000000001")
            .put("from", "me")
            .put("text", content)
            .put("createdAt", ENVELOPE_MS)
        return JSONObject()
            .put("timestamp", ENVELOPE_MS)
            .put("text", pending.toString())
            .put("from", "0x19e7e376e7c213b7e7e7e46cc70a5dd086daff2a")
            .put("signMessage", "0x" + "11".repeat(65))
            .toString()
    }

    /** A chain of `{"n": …}` wrappers whose innermost object sits at layer [innermostLayer] (content object is layer 5). */
    private fun nestedContent(innermostLayer: Int, innermost: JSONObject): String {
        var o = innermost
        for (layer in innermostLayer - 1 downTo 5) o = JSONObject().put("n", o)
        return o.toString()
    }

    private fun depthRuleCase(id: String, expect: String, discard: Boolean, failureCode: String?, plaintext: String, note: String): JSONObject =
        JSONObject()
            .put("id", id)
            .put("expect", expect)
            .put("discard", discard)
            .put("failureCode", failureCode ?: JSONObject.NULL)
            .put("plaintext", plaintext)
            .put("note", note)
            .put("layer", "sdk_inbound_discard")

    /**
     * Depth rule (protocol §5A): depth is not a refusal reason. Updates the existing unknown-voice depth case (its
     * discard and plaintext are unchanged; only the failure name and note change), then appends the depth-rule cases
     * built in a real envelope. Idempotent: an existing case is left as it is.
     */
    private fun updateDepthRuleCases(cases: JSONArray) {
        val byId = (0 until cases.length()).map { cases.getJSONObject(it) }.associateBy { it.getString("id") }
        val depth9 = byId[DEPTH9_ID] ?: error("missing $DEPTH9_ID")
        depth9.put("failureCode", "unknown_voice_type")
        depth9.put(
            "note",
            "Unknown voice* type in a leaf at layer 9, inside four JSON text wrappers. Depth is not a refusal reason; " +
                "the leaf refuses the line by its name. discard=true.",
        )
        val added = listOf(
            depthRuleCase(
                "accept_user_json_depth_8", "accept", false, null,
                envelopeAround("""{"a":{"b":{"c":"x"}}}"""),
                "Plain user JSON in a real envelope; the string leaf is at layer 8. No voice* name, so kept.",
            ),
            depthRuleCase(
                "accept_user_json_depth_9plus", "accept", false, null,
                envelopeAround(nestedContent(19, JSONObject().put("v", "x"))),
                "Deeper plain user JSON; the string leaf is at layer 20. No voice* name, so kept.",
            ),
            depthRuleCase(
                "reject_unknown_voice_beyond_8", "reject", true, "unknown_voice_type",
                envelopeAround(nestedContent(10, JSONObject().put("type", "voice_call_cancel_v1").put("callId", "x"))),
                "Unknown voice* type at layer 10 (beyond 8). Refused by name.",
            ),
            depthRuleCase(
                "accept_user_json_layer_31_below_hard_cap", "accept", false, null,
                envelopeAround(nestedContent(30, JSONObject().put("v", "x"))),
                "String leaf at layer 31, one below HARD_CAP=32. No voice* name, so kept.",
            ),
            depthRuleCase(
                "reject_user_json_layer_32_hard_cap", "reject", true, "hard_cap",
                envelopeAround(nestedContent(31, JSONObject().put("v", "x"))),
                "String leaf at layer 32 reaches HARD_CAP=32. The walk refuses the whole line.",
            ),
        )
        for (c in added) {
            if (c.getString("id") !in byId) cases.put(c)
        }
    }

    /**
     * A byte-order mark (U+FEFF) in front of JSON is skipped by the walk. The two refusals put an unknown voice* object
     * behind a mark, once inside a base64 layer and once inside a plain string layer. The allow control puts a known
     * call signal behind a mark. Appends the cases that are missing (idempotent).
     */
    private fun addBomCases(cases: JSONArray) {
        val present = (0 until cases.length()).map { cases.getJSONObject(it).getString("id") }.toSet()
        val bom = "\uFEFF"
        val unknownJson = """{"type":"voice_unknown_bom_v1"}"""
        val knownOffer = """{"type":"voice_call_offer_v1","callId":"a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1","sessionId":"b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2"}"""
        val unknownBase64 = java.util.Base64.getEncoder().encodeToString((bom + unknownJson).toByteArray(Charsets.UTF_8))
        val added = listOf(
            depthRuleCase(
                "reject_unknown_voice_bom_base64", "reject", true, "unknown_voice_type",
                envelopeAround(JSONObject().put("text", unknownBase64).toString()),
                "Standard base64 of a byte-order mark and an unknown voice* object, in a content layer. " +
                    "The mark is skipped and the object refuses the line by its name.",
            ),
            depthRuleCase(
                "reject_unknown_voice_bom_string", "reject", true, "unknown_voice_type",
                envelopeAround(JSONObject().put("text", bom + unknownJson).toString()),
                "A byte-order mark in front of an unknown voice* object, in a string layer. " +
                    "The mark is skipped and the object refuses the line by its name.",
            ),
            depthRuleCase(
                "accept_bom_known_signal_control", "accept", false, null,
                envelopeAround(JSONObject().put("text", bom + knownOffer).toString()),
                "A byte-order mark in front of a known call signal (voice_call_offer_v1). The name is allowed, so kept.",
            ),
        )
        for (c in added) {
            if (c.getString("id") !in present) cases.put(c)
        }
    }

    /**
     * Pins the base64 strictness the guard applies today (Android is the reference). A hyphen inside standard base64 is
     * outside the strict alphabet, so the text is not decoded. A byte-order mark in front of base64 text is not a base64
     * character, so the text is not decoded either. Appends the cases that are missing (idempotent).
     */
    private fun addBase64Cases(cases: JSONArray) {
        val present = (0 until cases.length()).map { cases.getJSONObject(it).getString("id") }.toSet()
        val bom = 0xFEFF.toChar().toString()
        val unknownJson = """{"type":"voice_unknown_b64_v1"}"""
        val standard = java.util.Base64.getEncoder().encodeToString((bom + unknownJson).toByteArray(Charsets.UTF_8))
        val withHyphen = standard.substring(0, 8) + "-" + standard.substring(8)
        val bomBeforeText = bom + java.util.Base64.getEncoder().encodeToString(unknownJson.toByteArray(Charsets.UTF_8))
        val added = listOf(
            depthRuleCase(
                "accept_std_b64_with_hyphen_not_decoded", "accept", false, null,
                envelopeAround(withHyphen),
                "Standard base64 with one hyphen inserted is outside the strict alphabet, so the text is not decoded " +
                    "and the line is kept.",
            ),
            depthRuleCase(
                "accept_bom_before_std_b64_text_not_decoded", "accept", false, null,
                envelopeAround(bomBeforeText),
                "A byte-order mark in front of standard base64 text is not a base64 character, so the text is not " +
                    "decoded and the line is kept.",
            ),
        )
        for (c in added) {
            if (c.getString("id") !in present) cases.put(c)
        }
    }

    /**
     * Pins the ASCII whitespace rule the guard applies today: space, tab, LF, CR, VT and FF are removed before base64
     * decoding, so the decoded unknown voice* object refuses the line. Built with the same construction as the probe:
     * standard base64 of an unknown object, broken every 76 characters (LF, or CRLF), or with one character inserted
     * at position 10. The payload is long enough to hold two line breaks, so the break cases really contain one.
     * Appends the cases that are missing (idempotent).
     */
    private fun addAsciiWhitespaceCases(cases: JSONArray) {
        val present = (0 until cases.length()).map { cases.getJSONObject(it).getString("id") }.toSet()
        val lf = 10.toChar().toString()
        val cr = 13.toChar().toString()
        val tab = 9.toChar().toString()
        val pad = "a".repeat(120)
        val unknownJson = """{"type":"voice_unknown_b64_v1","pad":"$pad"}"""
        val standard = java.util.Base64.getEncoder().encodeToString(unknownJson.toByteArray(Charsets.UTF_8))
        require(standard.length > 152) { "payload must span at least two 76-character lines" }
        val added = listOf(
            depthRuleCase(
                "reject_std_b64_lf_every_76_unknown_voice", "reject", true, "unknown_voice_type",
                envelopeAround(standard.chunked(76).joinToString(lf)),
                "Standard base64 broken by a line feed every 76 characters. The line feeds are removed before decoding, " +
                    "so the unknown voice* object is decoded and refuses the line.",
            ),
            depthRuleCase(
                "reject_std_b64_crlf_every_76_unknown_voice", "reject", true, "unknown_voice_type",
                envelopeAround(standard.chunked(76).joinToString(cr + lf)),
                "Standard base64 broken by a CRLF every 76 characters. The CR and LF characters are removed before " +
                    "decoding, so the unknown voice* object is decoded and refuses the line.",
            ),
            depthRuleCase(
                "reject_std_b64_space_inserted_unknown_voice", "reject", true, "unknown_voice_type",
                envelopeAround(standard.substring(0, 10) + " " + standard.substring(10)),
                "Standard base64 with one ASCII space inserted. The space is removed before decoding, so the unknown " +
                    "voice* object is decoded and refuses the line.",
            ),
            depthRuleCase(
                "reject_std_b64_tab_inserted_unknown_voice", "reject", true, "unknown_voice_type",
                envelopeAround(standard.substring(0, 10) + tab + standard.substring(10)),
                "Standard base64 with one tab character inserted. The tab is removed before decoding, so the unknown " +
                    "voice* object is decoded and refuses the line.",
            ),
        )
        for (c in added) {
            if (c.getString("id") !in present) cases.put(c)
        }
    }

    /**
     * Replaces every embedded offer and accept with the r7 relayArmor / pay-free canonical
     * structure from offer-accept.json, preserving each negative case's single mutation, and
     * replaces legacy reject_chat_end_after_active with the split active/F7/control-shape cases.
     */
    private fun upgradeToR7AndSplitActiveCases(cases: JSONArray, root: File) {
        val wire = JSONObject(File(root, "vectors/wire/offer-accept.json").readText())
        val r7Offer = wire.getJSONObject("offer")
        val r7Accept = wire.getJSONObject("accept")
        val calleeKey = ByteArray(32) { 0x22 }
        val callerKey = ByteArray(32) { 0x11 }
        val caller = r7Offer.getString("from")
        val callee = r7Offer.getString("to")
        val callId = r7Offer.getString("callId")
        val sessionId = r7Offer.getString("sessionId")
        val baseCreatedAt = r7Offer.getLong("createdAt") + 1_000L
        val baseExpiresAt = r7Offer.getLong("expiresAt")
        val stranger = "0x" + "3".repeat(40)

        fun signalJson(
            type: String,
            from: String = callee,
            to: String = caller,
            cid: String = callId,
            sid: String = sessionId,
            createdAt: Long = baseCreatedAt,
            expiresAt: Long = baseExpiresAt,
            reason: String? = null,
            includeProto: Boolean = true,
            includeExpiresAt: Boolean = true,
        ): JSONObject = JSONObject().apply {
            put("type", type)
            if (includeProto) put("proto", 4)
            put("callId", cid)
            put("sessionId", sid)
            put("from", from)
            put("to", to)
            put("createdAt", createdAt)
            if (includeExpiresAt) put("expiresAt", expiresAt)
            put("timestamp", createdAt)
            if (reason != null) put("reason", reason)
        }

        fun splitCase(
            id: String,
            expect: String,
            failureCode: String?,
            signal: JSONObject,
            outerFrom: String = callee,
            active: Boolean = false,
            ended: Boolean = false,
            nowOverride: Long? = null,
            note: String,
        ): JSONObject = JSONObject().apply {
            put("id", id)
            put("layer", "sdk_inbound")
            put("expect", expect)
            put("failureCode", failureCode ?: JSONObject.NULL)
            put("outerFrom", outerFrom)
            put("offer", JSONObject(r7Offer.toString()))
            if (active) put("callStageActive", true)
            if (ended) put("callStageEnded", true)
            if (nowOverride != null) put("nowMs", nowOverride)
            put("signal", signal)
            put("note", note)
        }

        val splitReplacementIds = setOf(
            "reject_chat_end_after_active",
            "accept_chat_end_after_active",
            "accept_chat_end_after_active_long_call_15min",
            "end_after_active_signer_not_peer",
            "end_after_active_ids_mismatch",
            "end_after_active_to_not_local",
            "end_after_active_expired",
            "end_after_ended",
            "reject_ringing_after_active",
            "reject_reject_after_active",
            "reject_timeout_after_active",
            "control_missing_proto",
            "end_extra_reason_key",
            "end_missing_expiresAt",
        )
        val longCreated = r7Offer.getLong("createdAt") + 20 * 60_000L - 1_000L
        val longNow = r7Offer.getLong("createdAt") + 20 * 60_000L
        val replacementList = listOf(
            splitCase(
                id = "accept_chat_end_after_active",
                expect = "accept",
                failureCode = null,
                signal = signalJson("voice_end_v1"),
                active = true,
                note = "Peer voice_end_v1 meeting all four post-answer conditions is admitted after active.",
            ),
            splitCase(
                id = "accept_chat_end_after_active_long_call_15min",
                expect = "accept",
                failureCode = null,
                signal = signalJson("voice_end_v1", createdAt = longCreated, expiresAt = longCreated + 900_000L),
                active = true,
                nowOverride = longNow,
                note = "Post-answer voice_end_v1 beyond 15 min call (expiresAt = createdAt + 15 min) is admitted past offer expiry.",
            ),
            splitCase(
                id = "end_after_active_signer_not_peer",
                expect = "reject",
                failureCode = "not_preconnect",
                signal = signalJson("voice_end_v1", from = stranger),
                outerFrom = stranger,
                active = true,
                note = "Post-answer voice_end_v1 from non-peer signer is refused.",
            ),
            splitCase(
                id = "end_after_active_ids_mismatch",
                expect = "reject",
                failureCode = "session",
                signal = signalJson("voice_end_v1", cid = "c1".repeat(16)),
                active = true,
                note = "Post-answer voice_end_v1 with mismatched callId is refused as session.",
            ),
            splitCase(
                id = "end_after_active_to_not_local",
                expect = "reject",
                failureCode = "recipient",
                signal = signalJson("voice_end_v1", to = stranger),
                active = true,
                note = "Post-answer voice_end_v1 addressed to another account is refused.",
            ),
            splitCase(
                id = "end_after_active_expired",
                expect = "reject",
                failureCode = "time",
                signal = signalJson("voice_end_v1", expiresAt = baseCreatedAt + 60_000L),
                active = true,
                nowOverride = baseCreatedAt + 60_001L,
                note = "Post-answer voice_end_v1 outside its time window is refused.",
            ),
            splitCase(
                id = "end_after_ended",
                expect = "reject",
                failureCode = "session",
                signal = signalJson("voice_end_v1"),
                active = true,
                ended = true,
                note = "voice_end_v1 arriving after the call stage is already ended is refused as session.",
            ),
            splitCase(
                id = "reject_ringing_after_active",
                expect = "reject",
                failureCode = "not_preconnect",
                signal = signalJson("voice_call_ringing_v1"),
                active = true,
                note = "voice_call_ringing_v1 stays refused after active.",
            ),
            splitCase(
                id = "reject_reject_after_active",
                expect = "reject",
                failureCode = "not_preconnect",
                signal = signalJson("voice_call_reject_v1", reason = "declined"),
                active = true,
                note = "voice_call_reject_v1 stays refused after active.",
            ),
            splitCase(
                id = "reject_timeout_after_active",
                expect = "reject",
                failureCode = "not_preconnect",
                signal = signalJson("voice_call_timeout_v1", reason = "timeout"),
                active = true,
                note = "voice_call_timeout_v1 stays refused after active.",
            ),
            splitCase(
                id = "control_missing_proto",
                expect = "reject",
                failureCode = "shape",
                signal = signalJson("voice_call_ringing_v1", includeProto = false),
                note = "Control signal missing proto fails closed-set shape validation.",
            ),
            splitCase(
                id = "end_extra_reason_key",
                expect = "reject",
                failureCode = "shape",
                signal = signalJson("voice_end_v1", reason = "hangup"),
                note = "voice_end_v1 carrying an extra reason key fails nine-key closed-set shape validation.",
            ),
            splitCase(
                id = "end_missing_expiresAt",
                expect = "reject",
                failureCode = "shape",
                signal = signalJson("voice_end_v1", includeExpiresAt = false),
                note = "voice_end_v1 missing expiresAt fails closed-set shape validation.",
            ),
        )

        val rebuilt = ArrayList<JSONObject>()
        var insertedSplit = false
        for (i in 0 until cases.length()) {
            val c = cases.getJSONObject(i)
            val id = c.getString("id")
            if (id in splitReplacementIds) {
                if (!insertedSplit) {
                    rebuilt.addAll(replacementList)
                    insertedSplit = true
                }
                continue
            }
            if (c.has("offer") && !c.isNull("offer")) {
                c.put("offer", JSONObject(r7Offer.toString()))
            }
            if (c.has("accept") && !c.isNull("accept")) {
                val oldAccept = c.getJSONObject("accept")
                val accept = JSONObject(r7Accept.toString())
                if (oldAccept.has("to")) accept.put("to", oldAccept.getString("to"))
                if (oldAccept.has("createdAt")) accept.put("createdAt", oldAccept.getLong("createdAt"))
                if (oldAccept.has("expiresAt")) accept.put("expiresAt", oldAccept.getLong("expiresAt"))
                val key = if (id == "reject_accept_signer_not_callee") callerKey else calleeKey
                val text = VoiceV4Wire.acceptCanonical(r7Offer, accept)
                accept.put("sig", Eip191Signer.sign(key, text.toByteArray(Charsets.UTF_8))!!)
                c.put("accept", accept)
            }
            rebuilt.add(c)
        }
        if (!insertedSplit) rebuilt.addAll(replacementList)
        while (cases.length() > 0) cases.remove(cases.length() - 1)
        for (item in rebuilt) cases.put(item)
    }

    private fun updateOfferAdmissionShared(root: File): Pair<String, String> {
        val resourceRel = "vectors/wire/offer-admission-shared.json"
        val jsonFile = File(root, resourceRel)
        assertTrue("missing $jsonFile", jsonFile.isFile)
        val doc = JSONObject(jsonFile.readText())
        val wire = JSONObject(File(root, "vectors/wire/offer-accept.json").readText())
        val r7Offer = wire.getJSONObject("offer")
        val otherSig = Eip191Signer.sign(ByteArray(32) { 0x22 }, VoiceV4Wire.offerCanonical(r7Offer).toByteArray(Charsets.UTF_8))!!
        val cases = doc.getJSONArray("cases")
        for (i in 0 until cases.length()) {
            val c = cases.getJSONObject(i)
            val id = c.getString("id")
            val nextOffer = JSONObject(r7Offer.toString())
            when (id) {
                "positive_v4_offer" -> Unit
                "reject_callId_eq_sessionId" -> nextOffer.put("callId", r7Offer.getString("sessionId"))
                "reject_codec_lf" -> nextOffer.put("codec", "opus\n")
                "reject_codec_cr" -> nextOffer.put("codec", "opus\r")
                "reject_sig_not_from" -> nextOffer.put("sig", otherSig)
                "reject_proto3_callerSignature" -> {
                    nextOffer.put("proto", 3)
                    nextOffer.put("callerSignature", r7Offer.getString("sig"))
                    nextOffer.remove("sig")
                }
                else -> error("unexpected offer-admission-shared case: $id")
            }
            c.put("offer", nextOffer)
        }
        val text = escapeNonAscii(doc.toString(2)) + "\n"
        val bytes = text.toByteArray(Charsets.UTF_8)
        jsonFile.writeBytes(bytes)
        return resourceRel to sha256Hex(bytes)
    }

    /** EIP-55 checksum form of a lower-case 0x address, using the SDK keccak256 (tests compare against ethers literals). */
    private fun eip55(lowerEoa: String): String {
        val hex = lowerEoa.removePrefix("0x").lowercase()
        val hash = ConetChatCryptoUtil.toHex(ConetChatCryptoUtil.keccak256(hex.toByteArray(Charsets.US_ASCII)))
        val sb = StringBuilder("0x")
        for (i in hex.indices) {
            val c = hex[i]
            sb.append(if (c in 'a'..'f' && hash[i] in '8'..'f') c.uppercaseChar() else c)
        }
        return sb.toString()
    }

    private fun regenerateLayerAnnotationsAndSha256Sums() {
        val resourceRel = "vectors/wire/non-offer-admission-shared.json"
        val root = findVoiceV4ResourcesRoot()
        val jsonFile = File(root, resourceRel)
        assertTrue("missing $jsonFile", jsonFile.isFile)
        val shared = JSONObject(jsonFile.readText())
        val cases = shared.getJSONArray("cases")
        addChecksumOuterCase(cases)
        updateDepthRuleCases(cases)
        addBomCases(cases)
        addBase64Cases(cases)
        addAsciiWhitespaceCases(cases)
        upgradeToR7AndSplitActiveCases(cases, root)
        for (i in 0 until cases.length()) {
            val c = cases.getJSONObject(i)
            val id = c.getString("id")
            c.put("layer", layers[id] ?: error("no layer for $id"))
        }
        shared.put(
            "source",
            "Protocol 5A shared inbound admission and layer; frozen offer/accept from voice-v4/vectors/wire/offer-accept.json; " +
                "sdk_inbound_discard vectors under the depth rule (depth is not a refusal reason; hard cap 32)",
        )
        val text = escapeNonAscii(shared.toString(2)) + "\n"
        val bytes = text.toByteArray(Charsets.UTF_8)
        jsonFile.writeBytes(bytes)
        val digest = sha256Hex(bytes)
        val (offerRel, offerDigest) = updateOfferAdmissionShared(root)
        val sums = File(root, "SHA256SUMS.package")
        val out = ArrayList<String>()
        var foundNonOffer = false
        var foundOffer = false
        for (line in sums.readLines()) {
            when {
                line.contains("non-offer-admission-shared.json") -> {
                    out.add("$digest  $resourceRel")
                    foundNonOffer = true
                }
                line.contains("offer-admission-shared.json") -> {
                    out.add("$offerDigest  $offerRel")
                    foundOffer = true
                }
                else -> out.add(line)
            }
        }
        if (!foundNonOffer) out.add("$digest  $resourceRel")
        if (!foundOffer) out.add("$offerDigest  $offerRel")
        sums.writeText(out.joinToString("\n", postfix = "\n"), Charsets.UTF_8)
    }

    private fun findVoiceV4ResourcesRoot(): File {
        val candidates = listOf(
            File("chat/src/test/resources/voice-v4"),
            File("src/test/resources/voice-v4"),
            File("../chat/src/test/resources/voice-v4"),
        )
        return candidates.firstOrNull { it.isDirectory }
            ?: error("voice-v4 resources root not found from ${File(".").absolutePath}")
    }

    /**
     * Writes every non-ASCII UTF-16 unit as a JSON unicode escape (`u` plus four lower-case hex digits), so the
     * shared file holds only ASCII bytes. JSON syntax is ASCII; a non-ASCII unit can only sit inside a string value,
     * so the parsed values do not change. Astral characters come out as surrogate-pair escapes, which JSON allows.
     */
    private fun escapeNonAscii(json: String): String {
        val backslash = 0x5C.toChar()
        val sb = StringBuilder(json.length + 16)
        for (ch in json) {
            if (ch.code < 0x80) {
                sb.append(ch)
            } else {
                sb.append(backslash).append('u').append(String.format("%04x", ch.code))
            }
        }
        return sb.toString()
    }

    private fun sha256Hex(bytes: ByteArray): String {
        val d = MessageDigest.getInstance("SHA-256").digest(bytes)
        return d.joinToString("") { "%02x".format(it) }
    }
}
