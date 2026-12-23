package network.conet.chat

import network.conet.chat.nativekey.CallKeyJudgeFlow
import java.security.MessageDigest
import org.json.JSONObject

/** Constructs the callee's complete r4 accept in memory. The supplied signer must hold the callee account. */
object VoiceV4AcceptFactory {
    private val eoa = Regex("^0x[0-9a-f]{40}$")
    private const val MAX_SAFE = 9007199254740991L

    fun offerSigSha256(offer: JSONObject): String? {
        val sig = offer.opt("sig") as? String ?: return null
        if (!Regex("^0x[0-9a-f]{130}$").matches(sig)) return null
        return MessageDigest.getInstance("SHA-256").digest(sig.toByteArray(Charsets.UTF_8))
            .joinToString("") { "%02x".format(it) }
    }

    /** Caller admission uses the in-memory original, never the bridge's replacement offer as authority. */
    fun verifyReceived(retainedOffer: JSONObject, bridgeOffer: JSONObject, accept: JSONObject,
                       callerEoa: String, nowMs: Long): String? {
        return verifyReceived(retainedOffer, bridgeOffer, accept, callerEoa, nowMs, null)
    }

    internal fun verifyReceived(retainedOffer: JSONObject, bridgeOffer: JSONObject, accept: JSONObject,
                                callerEoa: String, nowMs: Long, verifier: VoiceV4WireVerifier?): String? {
        if (!VoiceV4JsonSame.check(retainedOffer, bridgeOffer)) return "offer_mismatch"
        if (retainedOffer.opt("from") != callerEoa) return "account"
        return if (verifier == null) VoiceV4Wire.verifyAccept(retainedOffer, accept, callerEoa, nowMs)
        else verifier.verifyAccept(retainedOffer, accept, callerEoa, nowMs)
    }

    /** [evRelay] and [eVRelay] are the callee's receiving relay OpenPGP public armors for ev and eV; they are signed inside the accept. */
    @Suppress("UNUSED_PARAMETER")
    fun create(
        offer: JSONObject, evPrepared: JSONObject, eVPrepared: JSONObject, evRelay: String, eVRelay: String,
        calleeEoa: String, nowMs: Long, notAfter: Long, maxBytes: Long, maxSeconds: Long,
        sign: (String) -> String?,
    ): JSONObject = create(offer, evPrepared, eVPrepared, evRelay, eVRelay, calleeEoa, nowMs,
        notAfter, maxBytes, maxSeconds, sign, null)

    internal fun create(
        offer: JSONObject, evPrepared: JSONObject, eVPrepared: JSONObject, evRelay: String, eVRelay: String,
        calleeEoa: String, nowMs: Long, notAfter: Long, maxBytes: Long, maxSeconds: Long,
        sign: (String) -> String?, verifier: VoiceV4WireVerifier?,
    ): JSONObject {
        fun fail(code: String) = JSONObject().put("ok", false).put("error", code)
        try {
            if (!eoa.matches(calleeEoa)) return fail("account")
            // The caller key judgement of this call must have passed (pass_*); until then nothing is accepted, whatever the page sent.
            val mainThread = try { android.os.Looper.getMainLooper().thread == Thread.currentThread() } catch (_: Throwable) { false }
            if (!CallKeyJudgeFlow.shared.passedOrRecheckedForAccept(calleeEoa, offer.optString("callId"), offer.optString("sessionId"), offer.optString("from"), nowMs, mainThread)) {
                return fail("not_approved")
            }
            val offerFailure = if (verifier == null) VoiceV4Wire.verifyOffer(offer, calleeEoa, nowMs)
                else verifier.verifyOffer(offer, calleeEoa, nowMs)
            offerFailure?.let { err ->
                return fail(if (err == VoiceV4Wire.RELAY_KEY_CHECK_FAILED) err else "offer:$err")
            }
            val expires = offer.getLong("expiresAt")
            if (nowMs !in 0..MAX_SAFE) return fail("limits")
            // Copy prepared public material; never mutate a host-owned channel or accept an existing auth.
            val preparedKeys = setOf("sid", "key", "wk", "temp", "tempPgpFpr", "tempPgpArmor")
            val ev = JSONObject(evPrepared.toString())
            val eV = JSONObject(eVPrepared.toString())
            for (c in listOf(ev, eV)) {
                if (c.keys().asSequence().any { it !in preparedKeys } ||
                    !c.keys().asSequence().toSet().containsAll(preparedKeys - "tempPgpArmor")) return fail("channel")
            }
            if (BeamioGuardianNodeWatch.keyIdOfArmor(evRelay) == null || BeamioGuardianNodeWatch.keyIdOfArmor(eVRelay) == null) return fail("relay")
            ev.put("relayArmor", evRelay)
            eV.put("relayArmor", eVRelay)
            val ids = listOf(offer.getString("callId"), offer.getString("sessionId"),
                offer.getJSONObject("cv").getString("sid"), offer.getJSONObject("cV").getString("sid"),
                ev.getString("sid"), eV.getString("sid"))
            if (ids.toSet().size != 6) return fail("channel_sid")
            for ((role, channel) in listOf("ev" to ev, "eV" to eV)) {
                val auth = JSONObject().put("from", calleeEoa).put("validUntil", expires)
                channel.put("auth", auth)
                val text = VoiceV4Wire.authCanonical(ids[0], ids[1], role, channel)
                auth.put("sig", sign(text) ?: return fail("sign_failed"))
                if (VoiceV4Wire.recover(text, auth.getString("sig")) != calleeEoa) return fail("signature")
            }
            val accept = JSONObject().put("type", "voice_call_accept_v1").put("proto", 4)
                .put("callId", ids[0]).put("sessionId", ids[1]).put("from", calleeEoa)
                .put("to", offer.getString("from")).put("createdAt", nowMs).put("expiresAt", expires)
                .put("ev", ev).put("eV", eV)
            val canonical = VoiceV4Wire.acceptCanonical(offer, accept)
            accept.put("sig", sign(canonical) ?: return fail("sign_failed"))
            val acceptFailure = if (verifier == null) VoiceV4Wire.verifyAccept(offer, accept, offer.getString("from"), nowMs)
                else verifier.verifyAccept(offer, accept, offer.getString("from"), nowMs)
            acceptFailure?.let { return fail(it) }
            return JSONObject().put("ok", true).put("accept", accept)
                .put("offerSigSha256", offerSigSha256(offer))
        } catch (_: Exception) {
            return fail("malformed")
        }
    }
}
