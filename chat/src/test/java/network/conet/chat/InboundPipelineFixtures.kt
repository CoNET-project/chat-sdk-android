package network.conet.chat

import org.json.JSONObject

/**
 * Builders for the inbound control pipeline tests and for the shared inbound-pipeline vectors. Synthetic values only.
 *
 * Layer arithmetic (classify walks from the string it is given): a string that parses to an object costs one depth step, and each `text`
 * field holding the next layer as a string costs two. [nested] with `layers` layers puts the leaf at depth 2 * layers + 1 from the signed text
 * (found below the limit 8 for `layers` up to 3) and at depth 2 * layers + 3 from the envelope's plaintext (never found for `layers` of 3 or more).
 */
internal object InboundPipelineFixtures {
    const val LOCAL = "0x1111111111111111111111111111111111111111"
    const val SENDER = "0x39581c72b8c7d0de85ff22cf3ae178ae813957aa"
    const val NOW = 1763600000000L
    const val CALL_A = "0123456789abcdef0123456789abcdef"
    const val SESSION_A = "fedcba9876543210fedcba9876543210"
    const val CALL_B = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    const val SESSION_B = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"

    /** A control signal object of [type], with the key set the preconnect guard expects. */
    fun signal(type: String, callId: String = CALL_A, sessionId: String = SESSION_A, from: String = SENDER): JSONObject {
        val o = JSONObject().put("type", type).put("proto", 4).put("callId", callId).put("sessionId", sessionId)
            .put("from", from).put("to", LOCAL).put("createdAt", NOW - 1000).put("expiresAt", NOW + 60000).put("timestamp", NOW)
        if (type == "voice_call_reject_v1") o.put("reason", "busy")
        if (type == "voice_call_timeout_v1") o.put("reason", "timeout")
        return o
    }

    /** The envelope the sender signs: `text` is the signed field, `from` the sender. */
    fun envelope(text: Any, from: String = SENDER): JSONObject =
        JSONObject().put("timestamp", NOW).put("text", text).put("signMessage", "0xsig").put("from", from)

    /** [leaf] (a JSON string) wrapped in [layers] objects whose `text` holds the next layer as a string. */
    fun nested(layers: Int, leaf: String): String = if (layers == 0) leaf else JSONObject().put("text", nested(layers - 1, leaf)).toString()

    /** Standard base64 with padding of [text] (UTF-8). */
    fun b64(text: String): String = java.util.Base64.getEncoder().encodeToString(text.toByteArray(Charsets.UTF_8))
}
