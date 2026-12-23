package network.conet.chat.nativekey

import android.content.Context
import network.conet.chat.BeamioConetChatCallSignal
import network.conet.chat.VoiceV4CallStage
import network.conet.chat.VoiceV4Wire
import network.conet.chat.VoiceV4WireVerifier

/**
 * The narrow decrypt the shell uses to resolve an incoming call offer (2026-11-20, plan B: a call is recognised while the wallet is locked).
 *
 * It decrypts one armored PGP message with the device's PGP record and accepts the plaintext only when it is a `voice_call_offer_v1` payload.
 * It returns that payload text, or a fixed failure code. It never returns a key, a passphrase or any session material, and it does not expose the
 * vault. The PGP record is sealed with the hardware wrap, not the passcode, so the decrypt does not depend on the passcode lock.
 *
 * Fail closed: an unreadable store, an exception, a refused decrypt, or a plaintext that is not an offer all give a [Result.Fail]. Nothing is
 * decided on a partial answer.
 *
 * UNVERIFIED (condition 1 and 2): a [Result.Ok] is NOT a verified offer. It does not check the offer's signature, its validity
 * period (validUntil), its duplicates, or the match of its R and from fields. The payload, callId and sessionId come from the unverified plaintext.
 * The caller must not use them as an identity, to bind a call, or to ring. Per §六 (G-3), what follows a verified offer is taken only
 * from the signed payload, which this function does not provide.
 */
object VoiceOfferDecrypt {
    /** The plaintext decrypted, but it is not a `voice_call_offer_v1` payload. */
    const val NOT_VOICE_OFFER = "not_voice_offer"

    /** The store could not be read, or the decrypt threw. Unknown, never a success. */
    const val STORE_UNREADABLE = "store_unreadable"
    const val INVALID_V4_OFFER = "invalid_v4_offer"

    private const val OFFER_TYPE = "voice_call_offer_v1"

    sealed class Result {
        /**
         * UNVERIFIED (see the class note). [payload] is the PGP-decrypted plaintext exactly as it came out of the message, not unwrapped and not
         * re-serialised. It is one of two shapes, depending on the sender:
         *  (a) the chat envelope, base64 of the JSON `{"timestamp":1763600000000,"text":"<inner>","from":"0x...","signMessage":"..."}`, where the
         *      offer sits inside `text`, and `text` is itself the signal JSON (or another wrapper);
         *  (b) the signal JSON directly: `{"type":"voice_call_offer_v1","callId":"<8-128 chars>","sessionId":"<id>", ...}`.
         * The offer is found by [BeamioConetChatCallSignal.classify], which accepts both shapes, base64, and nested `text`. So the caller must not
         * parse [payload] with one fixed rule; read [callId] and [sessionId] from this result instead. Example values are illustrative, not keys.
         * Do not bind a call or ring on these values until the offer is verified.
         */
        class Ok(
            val payload: String,
            val callId: String,
            val sessionId: String,
            /**
             * The expanded `voice_call_offer_v1` signal JSON, exactly as classify found it, with its own fields as sent (for example `callerSignature`
             * and `from`). Produced by the same rule as the classification, so the shell does not expand the payload itself. Still UNVERIFIED.
             */
            val signalJson: String,
            /** The outer envelope's `from`, when the plaintext is an envelope; empty when the plaintext is the signal JSON itself. Unverified. */
            val envelopeFrom: String = "",
            /** The outer envelope's `signMessage`, when the plaintext is an envelope; empty otherwise. Unverified. The shell checks the outer signature. */
            val envelopeSignMessage: String = "",
            /**
             * The envelope's `text` field, byte for byte as the JSON carries it: the text that the outer `signMessage` signs. Empty when the plaintext
             * is the signal JSON itself. Unverified; the shell recovers the signer of the signature over this text.
             */
            val envelopeText: String = "",
        ) : Result()

        /** [code] is a fixed word: a decrypt refusal (for example `not_recipient`), [NOT_VOICE_OFFER] or [STORE_UNREADABLE]. */
        class Fail(val code: String) : Result()
    }

    sealed class V4Result {
        class Verified(val offer: org.json.JSONObject, val callId: String, val sessionId: String, val from: String) : V4Result()
        class Fail(val code: String) : V4Result()
    }

    /**
     * The locked-screen entry must use this result for V4 ringing. Both the outer EIP-191
     * envelope and the inner offer signatures are checked before returning a caller identity.
     *
     * Do not call it on the main thread: it may block for up to 12 seconds and then return [V4Result.Fail]. It asks the caller key judgement:
     * a call already refused returns [INVALID_V4_OFFER], and a call held as unconfirmed is judged once more and waited for; without a pass it
     * returns [INVALID_V4_OFFER]. A call never judged, or in its first judgement, is returned Verified without waiting. On the main thread it
     * neither waits nor judges again, so an unconfirmed call is refused.
     */
    fun decryptVerifiedV4Offer(app: Context, armoredCiphertext: String, localEoa: String, nowMs: Long): V4Result {
        VoiceV4Wire.bindContext(app)
        val verified = verifyV4(decryptVoiceOffer(app, armoredCiphertext), localEoa, nowMs)
        var result = verified
        if (verified is V4Result.Verified) {
            val createdAt = (verified.offer.opt("createdAt") as? Number)?.toLong()
            val epoch = CallKeyStore.epochOf(localEoa)
            // A call of this device in progress comes first (contract G1, H1). A silenced offer is still returned Verified: the shell arbitrates
            // the refusal, and the accept gate refuses it because it is never judged.
            NativeBusyGate.routeOffer(
                localEoa, verified.callId, verified.sessionId,
                silent = {
                    // A call already refused by the key judgement is not returned again (plan r2 §5.2), and is not a missed busy call.
                    if (CallKeyJudgeFlow.shared.denied(localEoa, verified.callId, verified.sessionId, nowMs)) {
                        result = V4Result.Fail(INVALID_V4_OFFER)
                    } else {
                        VoiceV4CallStage.markEnded(verified.callId, verified.sessionId)
                        CallBusyNote.write(CallKeyNotes.storeOf(app), localEoa, verified.callId, verified.sessionId, verified.from, createdAt, nowMs, epoch) {
                            network.conet.chat.BeamioConetChatModule.keyNoteSinkFor(localEoa)
                        }
                    }
                },
                judge = {
                    // The caller key judgement starts once the offer is verified. The flow tells the shell the verdict. A deny verdict ends the call;
                    // an unconfirmed verdict does not end it (it is held and may be re-judged once). The accept gate refuses until a pass.
                    // Signature, signer, from and recipient are checked above, so this entry may be released offline with its own pin (ruling A1).
                    val expiresAt = CallKeyJudgeFlow.keepUntil(createdAt, (verified.offer.opt("expiresAt") as? Number)?.toLong(), nowMs)
                    createdAt?.let { at ->
                        CallKeyNotes.offerSeen(app, localEoa, verified.callId, verified.sessionId, at, nowMs, epoch) {
                            network.conet.chat.BeamioConetChatModule.keyNoteSinkFor(localEoa)
                        }
                    }
                    // A refused call is failed here, after its offer was seen: a note of a refusal found without the offer's time is completed above.
                    val mainThread = try { android.os.Looper.getMainLooper().thread == Thread.currentThread() } catch (_: Throwable) { false }
                    result = gateVerified(
                        CallKeyJudgeFlow.shared, verified, localEoa, expiresAt, nowMs,
                        CallKeyJudgeFlow.incomingWork(app, verified.from, localEoa, epoch),
                        CallKeyJudgeFlow.offlinePin(app, verified.from, localEoa),
                        mainThread,
                        onFirst = { v ->
                            CallKeyNotes.onFirstVerdict(
                                app, localEoa, verified.callId, verified.sessionId, verified.from, createdAt, epoch, v, nowMs,
                            ) {
                                network.conet.chat.BeamioConetChatModule.keyNoteSinkFor(localEoa)
                            }
                        },
                    )
                },
            )
        }
        return result
    }

    /** A verified offer is returned for ringing only when the flow admits it (plan r2 §5.2); otherwise with the existing failure code. */
    internal fun gateVerified(
        flow: CallKeyJudgeFlow, verified: V4Result.Verified, localEoa: String, expiresAt: Long, nowMs: Long,
        work: JudgeWork, offlinePin: () -> CallerKeyJudge.Verdict, mainThread: Boolean,
        onFirst: ((CallerKeyJudge.Verdict) -> Unit)? = null,
    ): V4Result {
        val ring = flow.admitColdPull(
            localEoa, verified.callId, verified.sessionId, verified.from, expiresAt, nowMs, work, offlinePin, mainThread, onFirst,
        )
        return if (ring) verified else V4Result.Fail(INVALID_V4_OFFER)
    }

    internal fun verifyV4(result: Result, localEoa: String, nowMs: Long): V4Result {
        return verifyV4(result, localEoa, nowMs, null)
    }

    internal fun verifyV4(result: Result, localEoa: String, nowMs: Long, verifier: VoiceV4WireVerifier?): V4Result {
        if (result !is Result.Ok) return V4Result.Fail((result as Result.Fail).code)
        val offer = runCatching { org.json.JSONObject(result.signalJson) }.getOrNull() ?: return V4Result.Fail(INVALID_V4_OFFER)
        val sender = VoiceV4Wire.recover(result.envelopeText, result.envelopeSignMessage)
        if (sender == null || sender != result.envelopeFrom || sender != offer.optString("from")) {
            return V4Result.Fail(INVALID_V4_OFFER)
        }
        val offerFailure = if (verifier == null) VoiceV4Wire.verifyOffer(offer, localEoa, nowMs)
            else verifier.verifyOffer(offer, localEoa, nowMs)
        offerFailure?.let { err ->
            return V4Result.Fail(if (err == VoiceV4Wire.RELAY_KEY_CHECK_FAILED) VoiceV4Wire.RELAY_KEY_CHECK_FAILED else INVALID_V4_OFFER)
        }
        val callId = offer.getString("callId")
        val sessionId = offer.getString("sessionId")
        val expiresAt = when (val v = offer.opt("expiresAt")) {
            is Number -> v.toLong()
            else -> null
        }
        // The verified caller is the peer of this incoming call (protocol 5A F7).
        if (expiresAt != null) VoiceV4CallStage.retain(callId, sessionId, expiresAt, localEoa, peer = sender.lowercase())
        return V4Result.Verified(offer, callId, sessionId, sender)
    }

    /** Decrypts [armoredCiphertext] with the device PGP record and returns the offer payload, or a failure code. */
    fun decryptVoiceOffer(app: Context, armoredCiphertext: String): Result =
        decryptVoiceOfferWith(armoredCiphertext) { armored ->
            try {
                NativeWallet.pgp(app).decryptInbound(armored)
            } catch (_: Exception) {
                NativePgp.Outcome.fail(STORE_UNREADABLE)
            }
        }

    /** The same rule with the decrypt supplied by the caller. The device path passes the vault; the tests pass a fixed outcome. */
    internal fun decryptVoiceOfferWith(armoredCiphertext: String, decrypt: (String) -> NativePgp.Outcome): Result {
        val outcome = try {
            decrypt(armoredCiphertext)
        } catch (_: Exception) {
            return Result.Fail(STORE_UNREADABLE)
        }
        val text = outcome.value
        if (!outcome.ok || text == null) return Result.Fail(outcome.code.ifEmpty { STORE_UNREADABLE })
        val signal = try {
            BeamioConetChatCallSignal.classify(text)
        } catch (_: Exception) {
            null
        }
        // An offer without its call identifier cannot be matched to a call, so it is refused (fail closed).
        if (signal == null || signal.kind != "offer" || signal.type != OFFER_TYPE || signal.callId.isEmpty()) {
            return Result.Fail(NOT_VOICE_OFFER)
        }
        val outer = outerEnvelope(text)
        // The envelope's own fields are taken from the outer object only when that object is an envelope, not the signal itself.
        val isEnvelope = outer != null && outer.optString("type") != OFFER_TYPE
        return Result.Ok(
            text,
            signal.callId,
            signal.sessionId,
            signal.signalJson ?: return Result.Fail(NOT_VOICE_OFFER),
            envelopeFrom = if (isEnvelope) outer!!.optString("from", "") else "",
            envelopeSignMessage = if (isEnvelope) outer!!.optString("signMessage", "") else "",
            envelopeText = if (isEnvelope) outer!!.optString("text", "") else "",
        )
    }

    /** The outermost JSON object of [text] (JSON, or base64 of JSON as UTF-8), or null. Only the outer layer; the nested offer is not read here. */
    private fun outerEnvelope(text: String): org.json.JSONObject? {
        val t = text.trim()
        if (t.startsWith("{")) return runCatching { org.json.JSONObject(t) }.getOrNull()
        val decoded = runCatching { String(java.util.Base64.getDecoder().decode(t.filter { !it.isWhitespace() }), Charsets.UTF_8) }.getOrNull()
        return decoded?.trim()?.takeIf { it.startsWith("{") }?.let { runCatching { org.json.JSONObject(it) }.getOrNull() }
    }
}
