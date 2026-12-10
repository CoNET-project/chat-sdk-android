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
    /**
     * null = admit; otherwise failureCode. [outerFrom] is the EIP-191 recovered signer. The recovered
     * address may be EIP-55 checksum case (ethers `verifyMessage`); the inner `from` is lower-case by protocol.
     */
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

    /**
     * Both sides lower-cased before comparing. The inner format is not relaxed here:
     * [VoiceV4Wire.verifyOfferWireFailureCode], [VoiceV4Wire.acceptShape] and [VoiceV4PreconnectGuard.valid]
     * still require the lower-case EOA rule on the inner `from`.
     */
    private fun sameFrom(inner: Any?, outerFrom: String): Boolean =
        inner is String && inner.lowercase() == outerFrom.lowercase()

    private fun admitOffer(offer: JSONObject, outerFrom: String, localEoa: String, nowMs: Long): String? {
        if (!sameFrom(offer.opt("from"), outerFrom)) return "inner_from_mismatch"
        // Wire only (shape + signature). Relay is checked after busy + key so a miss can seal declined.
        val err = VoiceV4Wire.verifyOfferWireFailureCode(offer, localEoa, nowMs)
        if (err == null) {
            val callId = offer.optString("callId")
            val sessionId = offer.optString("sessionId")
            val expiresAt = when (val v = offer.opt("expiresAt")) {
                is Number -> v.toLong()
                else -> null
            }
            // The caller is the peer of this call: protocol 5A F7 checks an end from it after the answer.
            if (expiresAt != null) VoiceV4CallStage.retain(callId, sessionId, expiresAt, localEoa, peer = offer.optString("from").lowercase())
        }
        return err
    }

    private fun admitAccept(accept: JSONObject, outerFrom: String, localEoa: String, nowMs: Long): String? {
        if (!sameFrom(accept.opt("from"), outerFrom)) return "inner_from_mismatch"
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
        if (!sameFrom(signal.opt("from"), outerFrom)) return "inner_from_mismatch"
        val callId = signal.opt("callId") as? String ?: return "shape"
        val sessionId = signal.opt("sessionId") as? String ?: return "shape"
        if (!VoiceV4CallStage.hasRetainedFor(localEoa, callId, sessionId, nowMs)) return "session"
        if (!VoiceV4CallStage.isPreconnect(callId, sessionId)) return admitAnsweredEnd(signal, outerFrom, localEoa, callId, sessionId, nowMs)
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

    /**
     * Protocol 5A F7: once the call is answered (voiceV4MarkActive), exactly one frame is admitted, a voice_end_v1 that meets four conditions
     * at once: the outer signer is the peer of this call; callId and sessionId are this call (checked by the caller); `to` is this account;
     * and the time window holds. Its shape is the same closed set as the pre-connection cancel. Ringing, reject and timeout stay refused.
     */
    private fun admitAnsweredEnd(
        signal: JSONObject,
        outerFrom: String,
        localEoa: String,
        callId: String,
        sessionId: String,
        nowMs: Long,
    ): String? {
        if (signal.opt("type") != "voice_end_v1") return "not_preconnect"
        if (VoiceV4CallStage.peerFor(localEoa, callId, sessionId, nowMs)?.lowercase() != outerFrom.lowercase()) return "not_preconnect"
        if (!VoiceV4PreconnectGuard.shapeValid(signal, outerFrom)) return "shape"
        if (signal.opt("to") != localEoa) return "recipient"
        if (!VoiceV4PreconnectGuard.windowValid(signal, nowMs)) return "time"
        return null
    }
}
