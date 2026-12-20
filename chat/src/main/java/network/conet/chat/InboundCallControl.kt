package network.conet.chat

import org.json.JSONObject

/**
 * The inbound control decision of one frame, after the frame's signer is verified (the caller passes that signer in).
 *
 * One signal per frame: it is classified once, from the envelope's signed `text` ([CallControlGate.signedSignal]). That same object goes to the
 * protocol 5A admission, then to the delivery gate, then to the preconnect check, and the delivered fields are read from it. A frame with no
 * control signal in its signed text is an ordinary line: nothing is delivered for it, and nothing in its unsigned fields is read.
 */
internal object InboundCallControl {
    sealed class Outcome {
        /** The admission refused the frame as a whole ([code] names the reason): it is not stored and not delivered. See [confirmsExpired]. */
        class Refused(val code: String) : Outcome()

        /** The frame goes on as an ordinary line; [reason] names why no control was delivered. */
        class Ordinary(val reason: String) : Outcome()

        /** The control is delivered to the shell with the fields of the admitted object. */
        class Deliver(val type: String, val callId: String, val sessionId: String, val from: String) : Outcome()
    }

    /**
     * [signer] is the verified EIP-191 signer of the frame. [classify] is the classifier, the production default; a test counts its calls.
     */
    fun decide(
        plaintext: String,
        signer: String,
        armorHash: String,
        replays: CallControlGate.ReplayGuard,
        localEoa: String,
        nowMs: Long,
        classify: (String) -> BeamioConetChatCallSignal.Signal? = BeamioConetChatCallSignal::classify,
    ): Outcome {
        val sig = CallControlGate.signedSignal(plaintext, classify)
        if (sig != null) {
            // The recovered EIP-191 signer may be EIP-55 checksum case; lower-case it before the protocol 5A gate.
            val parsed = runCatching { JSONObject(sig.signalJson ?: "") }.getOrNull() ?: return Outcome.Refused("unparsed")
            VoiceV4InboundAdmission.admit(parsed, signer.lowercase(), localEoa, nowMs)?.let { return Outcome.Refused(it) }
            if (sig.kind == "offer" || sig.type == "voice_call_offer_v1") {
                val signerLc = signer.lowercase()
                val hex32 = Regex("^[0-9a-f]{32}$")
                val addr = Regex("^0x[0-9a-f]{40}$")
                if (sig.kind != "offer" || sig.type != "voice_call_offer_v1") return Outcome.Refused("offer_kind_type_mismatch")
                if ((parsed.opt("type") as? String) != "voice_call_offer_v1") return Outcome.Refused("offer_inner_type_mismatch")
                if ((parsed.opt("proto") as? Int) != 4) return Outcome.Refused("offer_proto_mismatch")
                if (!hex32.matches(sig.callId) || !hex32.matches(sig.sessionId)) return Outcome.Refused("offer_id_format")
                if ((parsed.opt("callId") as? String) != sig.callId || (parsed.opt("sessionId") as? String) != sig.sessionId) return Outcome.Refused("offer_id_mismatch")
                if (!addr.matches(signerLc) || (parsed.opt("from") as? String) != signerLc) return Outcome.Refused("offer_from_mismatch")
                val inTo = parsed.opt("to") as? String
                if (inTo == null || inTo.lowercase() != localEoa.lowercase()) return Outcome.Refused("offer_to_mismatch")
                val env = try {
                    org.json.JSONObject(plaintext)
                } catch (e: org.json.JSONException) {
                    return Outcome.Refused("offer_envelope_unparseable")
                }
                val signMessage = env.opt("signMessage") as? String
                if (signMessage == null || signMessage.isBlank()) return Outcome.Refused("offer_sign_message_invalid")
                val envFrom = env.opt("from") as? String
                if (envFrom == null || envFrom.lowercase() != signerLc) return Outcome.Refused("offer_envelope_from_mismatch")
                val text = env.opt("text") as? String ?: return Outcome.Refused("offer_text_invalid")
                val sibling = org.json.JSONObject(env.toString())
                sibling.remove("text")
                if (BeamioConetChatCallSignal.classify(sibling.toString()) != null) return Outcome.Refused("offer_unsigned_sibling_signal")
                if (runCatching { org.json.JSONTokener(text).let { t -> (t.nextValue() as? org.json.JSONObject)?.takeIf { t.nextClean() == '\u0000' && it.toString() == parsed.toString() } } }.getOrNull() == null) return Outcome.Refused("offer_text_not_signal")
                if (armorHash.isBlank()) return Outcome.Refused("offer_armor_hash_invalid")
                if (!replays.admit(armorHash)) return Outcome.Refused("offer_replay")
                return Outcome.Deliver(sig.type, sig.callId, sig.sessionId, signerLc)
            }
        }
        return when (val v = CallControlGate.admit(plaintext, signer, armorHash, replays, sig)) {
            is CallControlGate.Verdict.Drop -> Outcome.Ordinary(v.reason)
            is CallControlGate.Verdict.Deliver -> {
                // An accept requires the retained offer and four pay signatures; the page/host verifies it with VoiceV4Wire.verifyAccept.
                val approved = v.type != "voice_call_accept_v1" && runCatching {
                    VoiceV4PreconnectGuard.valid(JSONObject(v.signalJson ?: ""), v.from, localEoa, nowMs)
                }.getOrDefault(false)
                if (approved) Outcome.Deliver(v.type, v.callId, v.sessionId, v.from) else Outcome.Ordinary("not_approved")
            }
        }
    }

    /**
     * Whether a frame that [decide] refused is confirmed to the mailbox (delivery ack only), which would otherwise redeliver it for ever: a call
     * signal whose signed expiry has passed, and which is authentic and well formed. This judgement is apart from the admission and only reads
     * the frame: whether the call is retained, answered or ended, who its recorded peer is, the refusal code and the replay guard play no part.
     * [signer] is the verified EIP-191 signer. A [replay] of the stored inbox, an unknown [armorHash] or a missing own route is never confirmed.
     */
    fun confirmsExpired(
        plaintext: String,
        signer: String,
        armorHash: String,
        replay: Boolean,
        ownRouteArmoredPublicKey: String,
        localEoa: String,
        nowMs: Long,
    ): Boolean {
        if (replay || armorHash.isBlank() || !ownRouteArmoredPublicKey.contains("BEGIN PGP PUBLIC KEY")) return false
        return runCatching { isExpiredSignal(plaintext, signer.lowercase(), localEoa, nowMs) }.getOrDefault(false)
    }

    /** The six signals are judged with the wire rules that need no call, at their own `createdAt`; then the expiry must have passed at [nowMs]. */
    private fun isExpiredSignal(plaintext: String, signerLc: String, localEoa: String, nowMs: Long): Boolean {
        val sig = CallControlGate.signedSignal(plaintext) ?: return false
        val signal = JSONObject(sig.signalJson ?: return false)
        val envelope = JSONObject(plaintext)
        if ((envelope.opt("signMessage") as? String).isNullOrBlank()) return false
        if (signerLc.isEmpty() || (envelope.opt("from") as? String)?.lowercase() != signerLc) return false
        if ((signal.opt("from") as? String)?.lowercase() != signerLc) return false
        val createdAt = wholeMillis(signal, "createdAt") ?: return false
        val expiresAt = wholeMillis(signal, "expiresAt") ?: return false
        // At expiresAt itself the signal is still valid.
        if (createdAt > expiresAt || expiresAt >= nowMs) return false
        // An accept has no timestamp. On the others a timestamp ahead of the clock contradicts an expiry that has passed.
        if (sig.type != "voice_call_accept_v1" && (wholeMillis(signal, "timestamp") ?: return false) > nowMs) return false
        if (!isSignalEnvelope(envelope, signal)) return false
        return when (sig.type) {
            "voice_call_ringing_v1", "voice_call_reject_v1", "voice_call_timeout_v1", "voice_end_v1" ->
                VoiceV4PreconnectGuard.valid(signal, signerLc, localEoa, createdAt)
            "voice_call_accept_v1" -> VoiceV4Wire.acceptShape(signal, localEoa, createdAt)
            "voice_call_offer_v1" -> VoiceV4Wire.verifyOfferWireFailureCode(signal, localEoa, createdAt) == null
            else -> false
        }
    }

    /** The signed text is the signal itself, not an object around it, and no unsigned field holds a signal. */
    private fun isSignalEnvelope(envelope: JSONObject, signal: JSONObject): Boolean {
        val tokens = org.json.JSONTokener(envelope.opt("text") as? String ?: return false)
        val text = tokens.nextValue() as? JSONObject ?: return false
        if (tokens.nextClean() != '\u0000' || text.toString() != signal.toString()) return false
        val sibling = JSONObject(envelope.toString())
        sibling.remove("text")
        return BeamioConetChatCallSignal.classify(sibling.toString()) == null
    }

    private fun wholeMillis(signal: JSONObject, key: String): Long? = when (val v = signal.opt(key)) {
        is Int -> v.toLong()
        is Long -> v
        else -> null
    }
}
