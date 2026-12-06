package network.conet.chat

import org.json.JSONObject

/**
 * Shared three-SDK evaluator for non-offer Voice V4 chat-signal admission vectors (D91).
 *
 * Uses existing product gates ([VoiceV4Wire.acceptShape] / [VoiceV4Wire.verifyAccept],
 * [VoiceV4PreconnectGuard], [VoiceV4CallStage], [BeamioVoiceInboundGuard]) — tests must
 * not re-implement the rules. Returns null when the signal is admitted; otherwise a
 * stable [failureCode] string matched by the shared JSON.
 */
object VoiceV4NonOfferAdmission {
    data class Context(
        val nowMs: Long,
        val localEoa: String,
        /** EIP-191 recovered outer envelope signer (lower/exact as on the wire). */
        val outerFrom: String? = null,
        /** Retained offer for accept verification and control SID binding. */
        val retainedOffer: JSONObject? = null,
        /**
         * When true, the callId/sessionId of the inner signal is treated as already
         * [VoiceV4CallStage.markActive] (chat `voice_end` must not revive).
         */
        val callStageActive: Boolean = false,
    )

    /** null = accept; otherwise the failureCode for the shared vector. */
    fun evaluate(inner: JSONObject, ctx: Context): String? {
        val type = inner.opt("type") as? String ?: return "shape"
        if (BeamioVoiceInboundGuard.isVoiceName(type) &&
            type !in BeamioVoiceInboundGuard.ALLOWED_CHAT_TYPES &&
            type != BeamioVoiceInboundGuard.VOICE_MESSAGE_TYPE
        ) {
            return "unknown_voice_type"
        }
        return when (type) {
            "voice_call_accept_v1" -> evaluateAccept(inner, ctx)
            "voice_call_reject_v1", "voice_call_ringing_v1", "voice_call_timeout_v1", "voice_end_v1" ->
                evaluateControl(inner, type, ctx)
            else -> null
        }
    }

    private fun evaluateAccept(accept: JSONObject, ctx: Context): String? {
        val offer = ctx.retainedOffer ?: return "no_offer"
        if (ctx.outerFrom != null && accept.opt("from") != ctx.outerFrom) {
            return "inner_from_mismatch"
        }
        if (!VoiceV4Wire.acceptShape(accept, ctx.localEoa, ctx.nowMs)) {
            if (accept.opt("to") != ctx.localEoa) return "recipient"
            val expires = when (val v = accept.opt("expiresAt")) {
                is Number -> v.toLong()
                else -> null
            }
            if (expires != null && ctx.nowMs > expires) return "time"
            return "shape"
        }
        return VoiceV4Wire.verifyAccept(offer, accept, ctx.localEoa, ctx.nowMs)
    }

    private fun evaluateControl(signal: JSONObject, type: String, ctx: Context): String? {
        val authenticatedFrom = ctx.outerFrom ?: (signal.opt("from") as? String) ?: return "no_outer_from"
        if (signal.opt("from") != authenticatedFrom) return "inner_from_mismatch"
        val offer = ctx.retainedOffer
        if (offer != null) {
            if (signal.optString("callId") != offer.optString("callId") ||
                signal.optString("sessionId") != offer.optString("sessionId")
            ) {
                return "session"
            }
        }
        val callId = signal.optString("callId")
        val sessionId = signal.optString("sessionId")
        if (ctx.callStageActive) {
            VoiceV4CallStage.markActive(callId, sessionId)
        }
        try {
            if (!VoiceV4CallStage.isPreconnect(callId, sessionId)) return "not_preconnect"
            if (!VoiceV4PreconnectGuard.valid(signal, authenticatedFrom, ctx.localEoa, ctx.nowMs)) {
                if (signal.opt("to") != ctx.localEoa) return "recipient"
                val expires = when (val v = signal.opt("expiresAt")) {
                    is Number -> v.toLong()
                    else -> null
                }
                if (expires != null && ctx.nowMs > expires) return "time"
                return "shape"
            }
            return null
        } finally {
            if (ctx.callStageActive) VoiceV4CallStage.clear()
        }
    }
}
