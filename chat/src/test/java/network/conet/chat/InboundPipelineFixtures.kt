package network.conet.chat

import org.json.JSONObject

/**
 * Builders for the inbound control pipeline tests and for the shared inbound-pipeline vectors. Synthetic values only.
 *
 * Walk-depth arithmetic (BeamioConetChatCallSignal.walk, MAX_DEPTH 8; the signed `text` string is depth 0). A string that parses to an object
 * costs one depth step. A `text` field holding the next layer as a string costs two more, so a "layer" of [nested] adds two depths and puts the
 * signal object at walk depth 2 * layers + 1 from the signed text (found for `layers` up to 3, that is depth 7). Object nesting through keys
 * other than `text` adds one depth per object, so [keyChain] reaches every depth, including the even ones (depth 8 is not reachable by
 * [nested]). From the envelope's plaintext the same leaf is two depths deeper, so a signal that is found in the signed text can be missed by a
 * walk of the whole plaintext.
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

    /**
     * [leaf] (an object) at walk depth [depth] from the signed text (depth 0 is the signed text string). The signed text parses to an object at
     * depth 1; each object level below it, reached through a non-`text` key, adds one depth. So the chain has `depth - 1` keys named `k`.
     */
    fun keyChain(depth: Int, leaf: JSONObject): String {
        var node: JSONObject = leaf
        repeat(depth - 1) { node = JSONObject().put("k", node) }
        return node.toString()
    }

    /** Standard base64 with padding of [text] (UTF-8). */
    fun b64(text: String): String = java.util.Base64.getEncoder().encodeToString(text.toByteArray(Charsets.UTF_8))
}
