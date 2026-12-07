package network.conet.chat

import java.io.File
import java.security.MessageDigest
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
import org.junit.Assert.assertTrue
import org.junit.Test

private const val RESOURCE_REL = "vectors/wire/inbound-pipeline-shared.json"

/**
 * Generator and freeze check for inbound-pipeline-shared.json. The expectations are written by hand here, not derived from the product code.
 * Without the regen property the test checks the on-disk file against its line in SHA256SUMS.package (package-owned; the authority SHA256SUMS does not list package extras). With `-Pvoice.v4.regen=true` it rewrites the file and
 * its SHA256SUMS line.
 */
class InboundPipelineVectorGenTest {
    private fun retained(callId: String, sessionId: String) = JSONObject().put("callId", callId).put("sessionId", sessionId).put("expiresAt", NOW + 60000)

    private fun deliver(type: String, callId: String, sessionId: String) =
        JSONObject().put("type", type).put("callId", callId).put("sessionId", sessionId).put("from", SENDER)

    /** The expected outcome of one case: whether the frame is admitted, the delivered control (or null), and a diagnostic name. */
    private fun expect(admitted: Boolean, deliver: JSONObject?, diagnostic: String) =
        JSONObject().put("admitted", admitted).put("deliver", deliver ?: JSONObject.NULL).put("diagnostic", diagnostic)

    private fun case(id: String, note: String, plaintext: String, retain: JSONObject?, expect: JSONObject) = JSONObject()
        .put("id", id).put("note", note).put("plaintext", plaintext).put("recoveredSigner", SENDER)
        .put("localEoa", LOCAL).put("nowMs", NOW).put("retain", retain ?: JSONObject.NULL).put("expect", expect)

    fun buildCases(): JSONArray {
        val end = signal("voice_end_v1").toString()
        val arr = JSONArray()
        arr.put(case("deliver_end_signed_text", "a signed end whose call is retained", envelope(end).toString(), retained(CALL_A, SESSION_A),
            expect(true, deliver("voice_end_v1", CALL_A, SESSION_A), "deliver")))
        arr.put(case("deliver_timeout_signed_text", "a signed timeout", envelope(signal("voice_call_timeout_v1").toString()).toString(),
            retained(CALL_A, SESSION_A), expect(true, deliver("voice_call_timeout_v1", CALL_A, SESSION_A), "deliver")))
        arr.put(case("deliver_base64_signed_end", "a signed end carried as standard base64", envelope(b64(end)).toString(),
            retained(CALL_A, SESSION_A), expect(true, deliver("voice_end_v1", CALL_A, SESSION_A), "deliver")))
        arr.put(case("deliver_shallow_one_layer_signed_end", "a signed end one layer deep, retained", envelope(nested(1, end)).toString(),
            retained(CALL_A, SESSION_A), expect(true, deliver("voice_end_v1", CALL_A, SESSION_A), "deliver")))
        arr.put(case("deliver_depth3_signed_end_retained", "a signed end three layers deep, retained", envelope(nested(3, end)).toString(),
            retained(CALL_A, SESSION_A), expect(true, deliver("voice_end_v1", CALL_A, SESSION_A), "deliver")))
        arr.put(case("deliver_array_first_hit_end", "a signed array whose first hit is a retained end",
            envelope(JSONArray().put(signal("voice_end_v1")).put(signal("voice_call_reject_v1", CALL_B, SESSION_B)).toString()).toString(),
            retained(CALL_A, SESSION_A), expect(true, deliver("voice_end_v1", CALL_A, SESSION_A), "deliver")))
        arr.put(case("refuse_end_call_not_retained", "a signed end whose call is not retained", envelope(end).toString(), null,
            expect(false, null, "session")))
        arr.put(case("refuse_depth3_signed_end_not_retained", "a signed end three layers deep, not retained", envelope(nested(3, end)).toString(), null,
            expect(false, null, "session")))
        arr.put(case("refuse_comp_signed_deep_end_with_live_sibling", "a signed deep end not retained, an unsigned sibling end retained",
            envelope(nested(3, signal("voice_end_v1").toString())).put("extra", signal("voice_end_v1", CALL_B, SESSION_B)).toString(),
            retained(CALL_B, SESSION_B), expect(false, null, "session")))
        arr.put(case("refuse_array_first_hit_reject_not_retained", "a signed array whose first hit is a reject for a call not retained",
            envelope(JSONArray().put(signal("voice_call_reject_v1", CALL_B, SESSION_B)).put(signal("voice_end_v1")).toString()).toString(),
            retained(CALL_A, SESSION_A), expect(false, null, "session")))
        arr.put(case("ordinary_beyond_depth_signed_end", "a signed end four layers deep, beyond the depth limit", envelope(nested(4, end)).toString(),
            retained(CALL_A, SESSION_A), expect(true, null, "not_control")))
        arr.put(case("ordinary_object_text_with_message", "text is an object, the signed field is message", JSONObject()
            .put("timestamp", NOW).put("text", JSONObject(end)).put("message", "a message the signature covers").put("signMessage", "0xsig")
            .put("from", SENDER).toString(), retained(CALL_A, SESSION_A), expect(true, null, "not_envelope")))
        arr.put(case("ordinary_base64_outside_character", "a base64 control with a character outside the alphabet",
            envelope(b64(end).substring(0, 10) + "-" + b64(end).substring(10)).toString(), retained(CALL_A, SESSION_A), expect(true, null, "not_control")))
        arr.put(case("ordinary_bom_prefixed_base64", "a byte-order mark before base64 in the signed text", envelope("\uFEFF" + b64(end)).toString(),
            retained(CALL_A, SESSION_A), expect(true, null, "not_control")))
        arr.put(case("ordinary_unsigned_sibling_only", "the signed text has no control, an unsigned sibling holds a retained end",
            envelope("hello, not a control signal").put("extra", signal("voice_end_v1", CALL_B, SESSION_B)).toString(),
            retained(CALL_B, SESSION_B), expect(true, null, "not_control")))
        arr.put(case("ordinary_plain_text_line", "a signed ordinary text line", envelope("hello").toString(), null, expect(true, null, "not_control")))
        // Walk-depth boundary cases (depth counted by BeamioConetChatCallSignal walk from the signed text, depth 0). The leaf is reached through
        // seven or six keys other than `text`; see the walk-depth note of InboundPipelineFixtures.
        arr.put(case("deliver_walk_depth7_signed_end_retained",
            "a signed end at walk depth 7 of BeamioConetChatCallSignal (depth 0 is the signed text; six object keys other than text lead to it); the call is retained, so it is delivered",
            envelope(keyChain(7, signal("voice_end_v1"))).toString(), retained(CALL_A, SESSION_A),
            expect(true, deliver("voice_end_v1", CALL_A, SESSION_A), "deliver")))
        arr.put(case("ordinary_walk_depth8_signed_end_beyond_limit",
            "a signed end at walk depth 8 (seven object keys other than text); the walk stops at depth 8 (MAX_DEPTH), so no control is found and the line is ordinary, though the call is retained",
            envelope(keyChain(8, signal("voice_end_v1"))).toString(), retained(CALL_A, SESSION_A),
            expect(true, null, "not_control")))
        return arr
    }

    private fun escapeNonAscii(json: String): String {
        val sb = StringBuilder()
        for (ch in json) {
            if (ch.code < 0x80) sb.append(ch) else sb.append("\\u%04x".format(ch.code))
        }
        return sb.toString()
    }

    private fun sha256Hex(bytes: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }

    private fun resourcesRoot(): File = listOf(
        File("chat/src/test/resources/voice-v4"),
        File("src/test/resources/voice-v4"),
        File("../chat/src/test/resources/voice-v4"),
    ).firstOrNull { it.isDirectory } ?: error("voice-v4 resources root not found")

    @Test
    fun inboundPipelineVectorsAreFrozenOrRegenerated() {
        val root = resourcesRoot()
        val file = File(root, RESOURCE_REL)
        if (System.getProperty("voice.v4.regen") == "true") {
            val shared = JSONObject().put("layer", "sdk_inbound_pipeline").put("cases", buildCases())
            val bytes = (escapeNonAscii(shared.toString(2)) + "\n").toByteArray(Charsets.US_ASCII)
            file.parentFile.mkdirs()
            file.writeBytes(bytes)
            val sums = File(root, "SHA256SUMS.package")
            val line = "${sha256Hex(bytes)}  vectors/wire/inbound-pipeline-shared.json"
            val kept = sums.readLines(Charsets.UTF_8).filterNot { it.endsWith("vectors/wire/inbound-pipeline-shared.json") }
            val at = kept.indexOfFirst { it.endsWith("vectors/wire/non-offer-admission-shared.json") }
            val out = kept.toMutableList().also { it.add(if (at < 0) kept.size else at + 1, line) }
            sums.writeText(out.joinToString("\n", postfix = "\n"), Charsets.UTF_8)
        }
        val bytes = file.readBytes()
        val sumsLine = File(root, "SHA256SUMS.package").readLines(Charsets.UTF_8).first { it.endsWith("vectors/wire/inbound-pipeline-shared.json") }
        assertTrue("SHA256SUMS line matches the file", sumsLine.startsWith(sha256Hex(bytes)))
        assertEquals(18, JSONObject(String(bytes, Charsets.UTF_8)).getJSONArray("cases").length())
    }
}
