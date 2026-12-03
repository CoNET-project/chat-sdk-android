package network.conet.chat

import org.json.JSONObject

/** SDK-side signed-offer admission for the two native system-call payloads. */
object VoiceV4NativePayload {
    private fun keys(value: JSONObject) = value.keys().asSequence().toSet()

    fun matchesOutgoing(payload: JSONObject, retainedOffer: JSONObject, localEoa: String, nowMs: Long): Boolean {
        val supplied = payload.optJSONObject("offer") ?: return false
        if (keys(payload) != setOf("prepareId", "dialId", "displayName", "offerCreatedAt", "dialerProto", "callId", "sessionId", "peerAddress", "offer") ||
            (payload.opt("prepareId") as? String).isNullOrBlank() || (payload.opt("dialId") as? String).isNullOrBlank() ||
            payload.opt("displayName") !is String ||
            !VoiceV4JsonSame.check(supplied, retainedOffer) || retainedOffer.opt("from") != localEoa ||
            payload.opt("dialerProto") != 4 || payload.opt("callId") != retainedOffer.opt("callId") ||
            payload.opt("sessionId") != retainedOffer.opt("sessionId") ||
            payload.opt("peerAddress") != retainedOffer.opt("to") ||
            payload.opt("offerCreatedAt") != retainedOffer.opt("createdAt")) return false
        return VoiceV4Wire.verifyOffer(retainedOffer, retainedOffer.optString("to"), nowMs) == null
    }

    fun matchesIncoming(payload: JSONObject, retainedOffer: JSONObject, localEoa: String, nowMs: Long): Boolean {
        val supplied = payload.optJSONObject("offer") ?: return false
        if (keys(payload) != setOf("proto", "callId", "sessionId", "peerAddress", "to", "offer") ||
            !VoiceV4JsonSame.check(supplied, retainedOffer) || retainedOffer.opt("to") != localEoa ||
            payload.opt("proto") != 4 || payload.opt("callId") != retainedOffer.opt("callId") ||
            payload.opt("sessionId") != retainedOffer.opt("sessionId") ||
            payload.opt("peerAddress") != retainedOffer.opt("from") || payload.opt("to") != localEoa) return false
        return VoiceV4Wire.verifyOffer(retainedOffer, localEoa, nowMs) == null
    }
}
