package network.conet.chat

import org.json.JSONObject

/**
 * Product gate for inbound Voice V4 chat signals (protocol 5A).
 *
 * Used by [BeamioConetChatModule.handleInbound] and shared three-SDK vectors.
 * Returns null when the signal is admitted; otherwise a stable failureCode.
 *
 * Accept path is shape-only ([VoiceV4Wire.acceptShape]); host [VoiceV4Wire.verifyAccept]
 * remains outside this gate. Control frames require a live retained preconnect call
 * ([VoiceV4CallStage.isRetainedPreconnect]). Product code never clears call stage here.
 */
object VoiceV4InboundAdmission {
    /** null = admit; otherwise failureCode. */
    fun admit(parsed: JSONObject, outerFrom: String, localEoa: String, nowMs: Long): String? {
        val type = parsed.opt("type") as? String ?: return "shape"
        if (BeamioVoiceInboundGuard.isVoiceName(type) &&
            type !in BeamioVoiceInboundGuard.ALLOWED_CHAT_TYPES &&
            type != BeamioVoiceInboundGuard.VOICE_MESSAGE_TYPE
        ) {
            return "unknown_voice_type"
        }
        return when (type) {
            "voice_call_offer_v1" -> admitOffer(parsed, outerFrom, localEoa, nowMs)
            "voice_call_accept_v1" -> admitAccept(parsed, outerFrom, localEoa, nowMs)
            "voice_call_reject_v1", "voice_call_ringing_v1", "voice_call_timeout_v1", "voice_end_v1" ->
                admitControl(parsed, outerFrom, localEoa, nowMs)
            else -> null
        }
    }

    private fun admitOffer(offer: JSONObject, outerFrom: String, localEoa: String, nowMs: Long): String? {
        if (offer.opt("from") != outerFrom) return "inner_from_mismatch"
        val err = VoiceV4Wire.verifyOffer(offer, localEoa, nowMs)
        if (err == null) {
            val callId = offer.optString("callId")
            val sessionId = offer.optString("sessionId")
            val expiresAt = when (val v = offer.opt("expiresAt")) {
                is Number -> v.toLong()
                else -> null
            }
            if (expiresAt != null) VoiceV4CallStage.retain(callId, sessionId, expiresAt)
        }
        return err
    }

    private fun admitAccept(accept: JSONObject, outerFrom: String, localEoa: String, nowMs: Long): String? {
        if (accept.opt("from") != outerFrom) return "inner_from_mismatch"
        if (VoiceV4Wire.acceptShape(accept, localEoa, nowMs)) return null
        if (accept.opt("to") != localEoa) return "recipient"
        val expires = when (val v = accept.opt("expiresAt")) {
            is Number -> v.toLong()
            else -> null
        }
        if (expires != null && nowMs > expires) return "time"
        return "shape"
    }

    private fun admitControl(signal: JSONObject, outerFrom: String, localEoa: String, nowMs: Long): String? {
        if (signal.opt("from") != outerFrom) return "inner_from_mismatch"
        val callId = signal.opt("callId") as? String ?: return "shape"
        val sessionId = signal.opt("sessionId") as? String ?: return "shape"
        if (!VoiceV4CallStage.hasRetained(callId, sessionId, nowMs)) return "session"
        if (!VoiceV4CallStage.isPreconnect(callId, sessionId)) return "not_preconnect"
        if (!VoiceV4PreconnectGuard.valid(signal, outerFrom, localEoa, nowMs)) {
            if (signal.opt("to") != localEoa) return "recipient"
            val expires = when (val v = signal.opt("expiresAt")) {
                is Number -> v.toLong()
                else -> null
            }
            if (expires != null && nowMs > expires) return "time"
            return "shape"
        }
        return null
    }
}
