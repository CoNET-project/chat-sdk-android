package network.conet.chat

import org.json.JSONObject

/** Keeps plain chat voice signaling on the frozen V4 wire shape before signing or posting. */
internal object VoiceV4OutgoingGuard {
    fun check(payload: String, localEoa: String, targetEoa: String, nowMs: Long): String? =
        check(payload, localEoa, targetEoa, nowMs, null)

    internal fun check(payload: String, localEoa: String, targetEoa: String, nowMs: Long, verifier: VoiceV4WireVerifier?): String? {
        val signal = BeamioConetChatCallSignal.classify(payload)
        if (signal == null) {
            val raw = runCatching { JSONObject(payload) }.getOrNull()
            val type = raw?.opt("type") as? String
            val malformedVoice = raw == null && Regex("\\\"type\\\"\\s*:\\s*\\\"voice").containsMatchIn(payload)
            return if (malformedVoice || (type != "voice_message_v1" && type?.startsWith("voice") == true)) "bad_voice_signal" else null
        }
        if (payload.toByteArray(Charsets.UTF_8).size > 16_384) return "bad_voice_signal"
        val obj = signal.signalJson?.let { runCatching { JSONObject(it) }.getOrNull() } ?: return "bad_voice_signal"
        if (obj.opt("from") != localEoa || obj.opt("to") != targetEoa) return "bad_voice_signal"
        // Reject / timeout / ringing stay pre-connect only. F7 voice_end is allowed while the call
        // is still retained, including after markActive (connected hangup).
        if (signal.kind in setOf("reject", "timeout", "ringing") &&
            !VoiceV4CallStage.isRetainedPreconnect(signal.callId, signal.sessionId, nowMs)
        ) {
            return "bad_voice_signal"
        }
        if (signal.kind == "end" &&
            !VoiceV4CallStage.hasRetained(signal.callId, signal.sessionId, nowMs)
        ) {
            return "bad_voice_signal"
        }
        val valid = when (signal.kind) {
            "offer" -> {
                val failure = if (verifier == null) VoiceV4Wire.verifyOffer(obj, targetEoa, nowMs)
                    else verifier.verifyOffer(obj, targetEoa, nowMs)
                val ok = failure == null
                if (ok) {
                    val expiresAt = when (val v = obj.opt("expiresAt")) {
                        is Number -> v.toLong()
                        else -> null
                    }
                    if (expiresAt != null) {
                        // The target is the peer of this outgoing call (protocol 5A F7).
                        VoiceV4CallStage.retain(signal.callId, signal.sessionId, expiresAt, localEoa, peer = targetEoa.lowercase())
                    }
                }
                ok
            }
            "reject", "end", "timeout", "ringing" ->
                VoiceV4PreconnectGuard.valid(obj, localEoa, targetEoa, nowMs)
            // Callback accept is carried in a protected temporary-PGP inner message. A plain
            // accept here has no retained offer with which to verify its signatures/payments.
            else -> false
        }
        return if (valid) null else "bad_voice_signal"
    }
}
