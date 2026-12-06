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
        /** The admission refused the frame as a whole ([code] names the reason): it is not stored, not acknowledged and not delivered. */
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
}
