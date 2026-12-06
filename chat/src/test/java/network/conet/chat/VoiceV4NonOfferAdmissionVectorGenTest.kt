package network.conet.chat

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.security.MessageDigest

/**
 * Freeze checker / optional regenerator for non-offer-admission-shared.json (D91 cont.3).
 *
 * Default: assert every case has `layer`, case count is 17 (15 admission + 2 J253 depth),
 * and SHA256SUMS matches on-disk bytes. Set `-Dvoice.v4.regen=true` to rewrite
 * layer annotations + SHA256SUMS from the existing payload (Kotlin-only path).
 */
class VoiceV4NonOfferAdmissionVectorGenTest {
    private val layers = mapOf(
        "positive_accept_in_window" to "sdk_inbound",
        "positive_reject_preconnect" to "sdk_inbound",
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
        "reject_chat_end_after_active" to "sdk_inbound",
        "reject_inner_from_mismatch" to "sdk_inbound",
        "reject_unknown_voice_nested_depth_9" to "sdk_inbound_discard",
        "accept_nested_text_within_depth_8" to "sdk_inbound_discard",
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
        assertEquals(17, cases.length())
        val ids = HashSet<String>()
        for (i in 0 until cases.length()) {
            val c = cases.getJSONObject(i)
            val id = c.getString("id")
            ids.add(id)
            assertEquals(id, layers[id], c.getString("layer"))
        }
        assertTrue(ids.contains("reject_control_never_retained"))
        assertTrue(ids.contains("reject_unknown_voice_nested_depth_9"))
        assertTrue(ids.contains("accept_nested_text_within_depth_8"))
        val digest = sha256Hex(bytes)
        val sumsLine = javaClass.classLoader!!
            .getResource("voice-v4/SHA256SUMS")!!
            .readText()
            .lineSequence()
            .first { it.contains("non-offer-admission-shared.json") }
        assertTrue("SHA256SUMS mismatch: $sumsLine vs $digest", sumsLine.startsWith(digest))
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

    private fun regenerateLayerAnnotationsAndSha256Sums() {
        val resourceRel = "vectors/wire/non-offer-admission-shared.json"
        val root = findVoiceV4ResourcesRoot()
        val jsonFile = File(root, resourceRel)
        assertTrue("missing $jsonFile", jsonFile.isFile)
        val shared = JSONObject(jsonFile.readText())
        val cases = shared.getJSONArray("cases")
        for (i in 0 until cases.length()) {
            val c = cases.getJSONObject(i)
            val id = c.getString("id")
            c.put("layer", layers[id] ?: error("no layer for $id"))
        }
        shared.put(
            "source",
            "D91 cont.3 / D91 cont.5 J253; protocol 5A shared inbound admission + layer; " +
                "frozen accept from voice-v4/vectors/wire/offer-accept.json; " +
                "sdk_inbound_discard depth vectors (max_depth / within-8 text)",
        )
        val text = shared.toString(2) + "\n"
        val bytes = text.toByteArray(Charsets.UTF_8)
        jsonFile.writeBytes(bytes)
        val digest = sha256Hex(bytes)
        val sums = File(root, "SHA256SUMS")
        val out = ArrayList<String>()
        var found = false
        for (line in sums.readLines()) {
            if (line.contains("non-offer-admission-shared.json")) {
                out.add("$digest  $resourceRel")
                found = true
            } else {
                out.add(line)
            }
        }
        if (!found) out.add("$digest  $resourceRel")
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

    private fun sha256Hex(bytes: ByteArray): String {
        val d = MessageDigest.getInstance("SHA-256").digest(bytes)
        return d.joinToString("") { "%02x".format(it) }
    }
}
