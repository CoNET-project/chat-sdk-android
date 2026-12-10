package network.conet.chat

import java.io.ByteArrayInputStream
import java.math.BigInteger
import java.security.MessageDigest
import java.util.Base64
import network.conet.chat.nativekey.Eip191Signer
import org.bouncycastle.openpgp.PGPPublicKeyRing
import org.bouncycastle.openpgp.PGPUtil
import org.bouncycastle.openpgp.operator.bc.BcKeyFingerprintCalculator
import org.json.JSONObject

/**
 * Pure V4 wire verification. Callers pass the local account and the current clock; a decrypted
 * payload is never treated as an authenticated offer or accept until this returns null.
 */
object VoiceV4Wire {
    private val sid = Regex("^[0-9a-f]{32}$")
    private val eoa = Regex("^0x[0-9a-f]{40}$")
    private val fingerprint = Regex("^[0-9a-f]{40}$")
    private val signature = Regex("^0x[0-9a-f]{130}$")
    private const val MAX_SAFE = 9007199254740991L
    private const val FUTURE_OFFER_MS = 300_000L
    private const val MAX_SIGNAL_BYTES = 16_384
    private val productionVerifier = VoiceV4WireVerifier()

    internal fun bindContext(context: android.content.Context) {
        productionVerifier.bindContext(context)
    }

    internal fun recordPeerRouteArmor(rawEoa: String, armor: String) {
        productionVerifier.recordPeerRouteArmor(rawEoa, armor)
    }

    internal fun recordPeerRouteKeyId(rawEoa: String, keyId: String) {
        productionVerifier.recordPeerRouteKeyId(rawEoa, keyId)
    }

    internal fun verifyRelayArmorForCall(
        armor: String,
        localEoa: String,
        peerEoa: String,
        context: android.content.Context? = null,
    ): Boolean = productionVerifier.verifyRelayArmorForCall(armor, localEoa, peerEoa, context)

    /** Shared failure code when a verified offer/accept `relayArmor` is not a listed CoNET infrastructure node. */
    const val RELAY_KEY_CHECK_FAILED = "relay_key_check_failed"

    private val offerKeys = setOf("type", "proto", "callId", "sessionId", "from", "to", "codec", "createdAt", "expiresAt", "timestamp", "cv", "cV", "sig")
    private val acceptKeys = setOf("type", "proto", "callId", "sessionId", "from", "to", "createdAt", "expiresAt", "ev", "eV", "sig")
    private val channelRequired = setOf("sid", "key", "wk", "temp", "tempPgpFpr", "auth", "relayArmor")
    private val authKeys = setOf("from", "validUntil", "sig")
    private val relayId = Regex("^[A-Z0-9](?:[A-Z0-9-]{0,61}[A-Z0-9])?$")

    private fun keys(o: JSONObject): Set<String> = o.keys().asSequence().toSet()
    private fun string(o: JSONObject, key: String): String? = o.opt(key) as? String
    private fun number(o: JSONObject, key: String): Long? {
        val raw = o.opt(key)
        val n = when (raw) {
            is Int -> raw.toLong()
            is Long -> raw
            else -> return null
        }
        return n.takeIf { it in 0..MAX_SAFE }
    }
    private fun sha(text: String): String =
        MessageDigest.getInstance("SHA-256").digest(text.toByteArray(Charsets.UTF_8)).joinToString("") { "%02x".format(it) }
    private fun canonicalBase64(value: String): Boolean = try {
        value.isNotEmpty() && Base64.getEncoder().encodeToString(Base64.getDecoder().decode(value)) == value
    } catch (_: IllegalArgumentException) { false }

    fun channelsDigest(channels: List<Pair<String, JSONObject>>): String = sha(
        channels.joinToString("\n") { (role, c) ->
            val armor = string(c, "tempPgpArmor")
            val relayArmor = string(c, "relayArmor")
            "role:$role sid:${string(c, "sid")} key:${string(c, "key")} wk:${string(c, "wk")} " +
                "temp:${string(c, "temp")} tempPgpFpr:${string(c, "tempPgpFpr")} armorSha256:${armor?.let(::sha) ?: ""} " +
                "relayArmorSha256:${relayArmor?.let(::sha) ?: ""}"
        }
    )

    /** Node identifier of a relay: the node-table domain, upper case, one DNS label. */
    fun relayIdOk(value: String?): Boolean = value != null && relayId.matches(value)

    fun authCanonical(callId: String, sessionId: String, role: String, channel: JSONObject): String {
        val auth = channel.getJSONObject("auth")
        return listOf("CoNET voice_pgp_auth_v1", "callId:$callId", "sessionId:$sessionId", "channel:$role",
            "temp:${channel.getString("temp")}", "tempPgpFpr:${channel.getString("tempPgpFpr")}",
            "from:${auth.getString("from")}", "validUntil:${auth.getLong("validUntil")}").joinToString("\n")
    }

    fun offerCanonical(offer: JSONObject): String = listOf(
        "CoNET voice_call_offer_v4", "callId:${offer.getString("callId")}", "sessionId:${offer.getString("sessionId")}",
        "from:${offer.getString("from")}", "to:${offer.getString("to")}",
        "createdAt:${offer.getLong("createdAt")}", "expiresAt:${offer.getLong("expiresAt")}",
        "timestamp:${offer.getLong("timestamp")}", "codec:${offer.getString("codec")}",
        "chansDigest:${channelsDigest(listOf("cv" to offer.getJSONObject("cv"), "cV" to offer.getJSONObject("cV")))}",
    ).joinToString("\n")

    fun payCanonical(pay: JSONObject): String = listOf(
        "conet.voice.sse.pay.v3", "temp=${pay.getString("temp")}", "notAfter=${pay.getLong("notAfter")}",
        "maxBytes=${pay.getLong("maxBytes")}", "maxSeconds=${pay.getLong("maxSeconds")}",
    ).joinToString("\n")

    fun acceptCanonical(offer: JSONObject, accept: JSONObject): String = listOf(
        "CoNET voice_call_accept_v4", "callId:${accept.getString("callId")}",
        "sessionId:${accept.getString("sessionId")}", "from:${accept.getString("from")}", "to:${accept.getString("to")}",
        "offerSigSha256:${sha(offer.getString("sig"))}",
        "chansDigest:${channelsDigest(listOf("ev" to accept.getJSONObject("ev"), "eV" to accept.getJSONObject("eV")))}",
        "createdAt:${accept.getLong("createdAt")}", "expiresAt:${accept.getLong("expiresAt")}",
    ).joinToString("\n")

    /** EIP-191 recovery returns a lower-case EOA; malformed signatures return null. */
    fun recover(text: String, sig: String): String? {
        return try {
        if (!signature.matches(sig)) return null
        val raw = ConetChatCryptoUtil.hexToBytes(sig.substring(2)) ?: return null
        val rec = (raw[64].toInt() and 0xff) - 27
        if (rec !in 0..1) return null
        val pub = Eip191Signer.recoverPublicKey(Eip191Signer.hashMessage(text.toByteArray(Charsets.UTF_8)),
            BigInteger(1, raw.copyOfRange(0, 32)), BigInteger(1, raw.copyOfRange(32, 64)), rec) ?: return null
        val body = if (pub.size == 65) pub.copyOfRange(1, 65) else pub
        "0x" + ConetChatCryptoUtil.toHex(ConetChatCryptoUtil.keccak256(body).copyOfRange(12, 32)).lowercase()
    } catch (_: Exception) { null }
    }

    private fun armorFingerprint(armor: String): String? = try {
        val ring = PGPPublicKeyRing(PGPUtil.getDecoderStream(ByteArrayInputStream(armor.toByteArray(Charsets.UTF_8))),
            BcKeyFingerprintCalculator())
        ConetChatCryptoUtil.toHex(ring.publicKey.fingerprint).lowercase()
    } catch (_: Exception) { null }

    private fun channelOk(c: JSONObject, role: String, callId: String, sessionId: String, owner: String, expires: Long, now: Long): Boolean {
        val k = keys(c)
        if (!k.containsAll(channelRequired) || !k.all { it in channelRequired || it == "tempPgpArmor" }) return false
        if (string(c, "relayArmor") == null) return false
        if (!sid.matches(string(c, "sid") ?: "") || !eoa.matches(string(c, "temp") ?: "")) return false
        if (!canonicalBase64(string(c, "key") ?: "") || !canonicalBase64(string(c, "wk") ?: "")) return false
        val fpr = string(c, "tempPgpFpr") ?: return false
        val armor = string(c, "tempPgpArmor")
        if (armor == null && fpr != "") return false
        if (armor != null && (!fingerprint.matches(fpr) || armorFingerprint(armor) != fpr)) return false
        val auth = c.optJSONObject("auth") ?: return false
        if (keys(auth) != authKeys || string(auth, "from") != owner) return false
        val until = number(auth, "validUntil") ?: return false
        if (until < now || until > expires) return false
        val sig = string(auth, "sig") ?: return false
        return recover(authCanonical(callId, sessionId, role, c), sig) == owner
    }

    /** Syntax gate only. A caller must still invoke verifyAccept with the retained offer. */
    fun acceptShape(accept: JSONObject, localEoa: String, nowMs: Long): Boolean {
        return try {
        if (accept.toString().toByteArray(Charsets.UTF_8).size > MAX_SIGNAL_BYTES ||
            keys(accept) != acceptKeys || number(accept, "proto") != 4L ||
            string(accept, "type") != "voice_call_accept_v1") return false
        if (!sid.matches(string(accept, "callId") ?: "") || !sid.matches(string(accept, "sessionId") ?: "") ||
            !eoa.matches(string(accept, "from") ?: "") || string(accept, "to") != localEoa || !eoa.matches(localEoa)) return false
        val created = number(accept, "createdAt") ?: return false
        val expires = number(accept, "expiresAt") ?: return false
        if (created > nowMs + FUTURE_OFFER_MS || nowMs > expires || expires < created) return false
        for (role in listOf("ev", "eV")) {
            val c = accept.optJSONObject(role) ?: return false
            val k = keys(c)
            if (!k.containsAll(channelRequired) || !k.all { it in channelRequired || it == "tempPgpArmor" } ||
                string(c, "relayArmor") == null ||
                !sid.matches(string(c, "sid") ?: "") || !eoa.matches(string(c, "temp") ?: "") ||
                !canonicalBase64(string(c, "key") ?: "") || !canonicalBase64(string(c, "wk") ?: "")) return false
            if (keys(c.optJSONObject("auth") ?: return false) != authKeys) return false
        }
        signature.matches(string(accept, "sig") ?: "")
        } catch (_: Exception) { false }
    }

    /**
     * Shape + signature only (no infrastructure-node relay check). Used by inbound admission so a
     * relay miss can still retain the offer, run busy/key, then seal declined on the host path.
     */
    internal fun verifyOfferWireFailureCode(offer: JSONObject, localEoa: String, nowMs: Long): String? {
        return try {
            if (offer.toString().toByteArray(Charsets.UTF_8).size > MAX_SIGNAL_BYTES) return "too_large"
            if (keys(offer) != offerKeys || number(offer, "proto") != 4L || string(offer, "type") != "voice_call_offer_v1") return "shape"
            val callId = string(offer, "callId") ?: return "call_id"
            val sessionId = string(offer, "sessionId") ?: return "session_id"
            val from = string(offer, "from") ?: return "from"
            val to = string(offer, "to") ?: return "to"
            if (!sid.matches(callId) || !sid.matches(sessionId) || callId == sessionId || !eoa.matches(from) || !eoa.matches(to)) return "identity"
            if (to != localEoa || !eoa.matches(localEoa)) return "recipient"
            val codec = string(offer, "codec")
            if (codec.isNullOrEmpty() || codec.contains('\n') || codec.contains('\r')) return "codec"
            val created = number(offer, "createdAt") ?: return "time"
            val expires = number(offer, "expiresAt") ?: return "time"
            if (number(offer, "timestamp") != created || created > nowMs + FUTURE_OFFER_MS || nowMs > expires || expires < created) return "time"
            val cv = offer.optJSONObject("cv") ?: return "channel"
            val cV = offer.optJSONObject("cV") ?: return "channel"
            if (listOf(callId, sessionId, string(cv, "sid"), string(cV, "sid")).toSet().size != 4) return "channel_sid"
            if (!channelOk(cv, "cv", callId, sessionId, from, expires, nowMs) ||
                !channelOk(cV, "cV", callId, sessionId, from, expires, nowMs)
            ) {
                return "channel"
            }
            if (recover(offerCanonical(offer), string(offer, "sig") ?: "") != from) return "signature"
            null
        } catch (_: Exception) {
            "malformed"
        }
    }

    /** True when both offer channel `relayArmor` values are listed CoNET infrastructure nodes. */
    internal fun offerRelayKeyCheckPasses(offer: JSONObject, localEoa: String): Boolean =
        productionVerifier.offerRelayKeyCheckPasses(offer, localEoa)

    internal fun offerRelayKeyCheckPasses(offer: JSONObject, localEoa: String, verifier: VoiceV4WireVerifier): Boolean {
        return try {
            val from = string(offer, "from") ?: return false
            val cv = offer.optJSONObject("cv") ?: return false
            val cV = offer.optJSONObject("cV") ?: return false
            val cvArmor = string(cv, "relayArmor") ?: return false
            val cVArmor = string(cV, "relayArmor") ?: return false
            verifier.verifyRelayArmorForCall(cvArmor, localEoa, from) && verifier.verifyRelayArmorForCall(cVArmor, localEoa, from)
        } catch (_: Exception) {
            false
        }
    }

    /** Returns null only for a fully authenticated, locally addressed V4 offer (wire + relay). */
    fun verifyOffer(offer: JSONObject, localEoa: String, nowMs: Long): String? =
        verifyOffer(offer, localEoa, nowMs, productionVerifier)

    internal fun verifyOffer(offer: JSONObject, localEoa: String, nowMs: Long, verifier: VoiceV4WireVerifier): String? {
        verifyOfferWireFailureCode(offer, localEoa, nowMs)?.let { return it }
        return if (offerRelayKeyCheckPasses(offer, localEoa, verifier)) null else RELAY_KEY_CHECK_FAILED
    }

    /** Revalidates the retained offer before accepting the accept signature. */
    fun verifyAccept(offer: JSONObject, accept: JSONObject, localEoa: String, nowMs: Long): String? =
        verifyAccept(offer, accept, localEoa, nowMs, productionVerifier)

    internal fun verifyAccept(offer: JSONObject, accept: JSONObject, localEoa: String, nowMs: Long, verifier: VoiceV4WireVerifier): String? {
        return try {
        verifyOffer(offer, string(offer, "to") ?: "", nowMs, verifier)?.let { return if (it == RELAY_KEY_CHECK_FAILED) it else "offer:$it" }
        if (accept.toString().toByteArray(Charsets.UTF_8).size > MAX_SIGNAL_BYTES) return "too_large"
        if (keys(accept) != acceptKeys || number(accept, "proto") != 4L || string(accept, "type") != "voice_call_accept_v1") return "shape"
        val from = string(accept, "from") ?: return "from"
        val to = string(accept, "to") ?: return "to"
        if (from != string(offer, "to") || to != string(offer, "from") || to != localEoa) return "identity"
        if (string(accept, "callId") != string(offer, "callId") || string(accept, "sessionId") != string(offer, "sessionId")) return "session"
        val created = number(accept, "createdAt") ?: return "time"
        val expires = number(accept, "expiresAt") ?: return "time"
        if (expires != number(offer, "expiresAt") || created > expires || created > nowMs + FUTURE_OFFER_MS) return "time"
        val ev = accept.optJSONObject("ev") ?: return "channel"
        val eV = accept.optJSONObject("eV") ?: return "channel"
        val all = listOf(offer.getJSONObject("cv"), offer.getJSONObject("cV"), ev, eV)
        if ((listOf(string(offer, "callId"), string(offer, "sessionId")) + all.map { string(it, "sid") }).toSet().size != 6) return "channel_sid"
        for ((role, c) in listOf("ev" to ev, "eV" to eV)) {
            if (!channelOk(c, role, offer.getString("callId"), offer.getString("sessionId"), from, expires, nowMs)) return "channel"
        }
        if (recover(acceptCanonical(offer, accept), string(accept, "sig") ?: "") != from) return "signature"
        if (!verifier.verifyRelayArmorForCall(string(ev, "relayArmor") ?: return RELAY_KEY_CHECK_FAILED, localEoa, from) ||
            !verifier.verifyRelayArmorForCall(string(eV, "relayArmor") ?: return RELAY_KEY_CHECK_FAILED, localEoa, from)
        ) {
            return RELAY_KEY_CHECK_FAILED
        }
        null
    } catch (_: Exception) { "malformed" }
    }

    /**
     * Checks that a voice_channel_ready_v3 frame's voiceRelay and videoRelay match the
     * uppercase hex encryption subkey keyIDs derived from the announced relayArmor fields.
     */
    internal fun readyRelaysMatch(ready: JSONObject, source: JSONObject, voiceRole: String, videoRole: String): Boolean {
        val voiceRelay = string(ready, "voiceRelay") ?: return false
        val videoRelay = string(ready, "videoRelay") ?: return false
        if (!relayIdOk(voiceRelay) || !relayIdOk(videoRelay)) return false
        val voiceArmor = source.optJSONObject(voiceRole)?.let { string(it, "relayArmor") } ?: return false
        val videoArmor = source.optJSONObject(videoRole)?.let { string(it, "relayArmor") } ?: return false
        val expectedVoice = BeamioGuardianNodeWatch.keyIdOfArmor(voiceArmor) ?: return false
        val expectedVideo = BeamioGuardianNodeWatch.keyIdOfArmor(videoArmor) ?: return false
        return voiceRelay == expectedVoice && videoRelay == expectedVideo
    }
}

/** Instance-scoped relay verification state and dependencies for wire validation. */
internal class VoiceV4WireVerifier(
    private val loadInfrastructureNodeRows: (() -> List<BeamioChatPgpStore.SiNode>)? = null,
    private val refreshInfrastructureNodeRows: (() -> Unit)? = null,
    private val loadMailboxRouteKeyIds: ((localEoa: String, peerEoa: String) -> Set<String>)? = null,
) {
    @Volatile private var boundContext: android.content.Context? = null
    private val peerRouteKeyIds = java.util.concurrent.ConcurrentHashMap<String, String>()

    internal fun verifyOffer(offer: JSONObject, localEoa: String, nowMs: Long): String? =
        VoiceV4Wire.verifyOffer(offer, localEoa, nowMs, this)

    internal fun verifyAccept(offer: JSONObject, accept: JSONObject, localEoa: String, nowMs: Long): String? =
        VoiceV4Wire.verifyAccept(offer, accept, localEoa, nowMs, this)

    internal fun bindContext(context: android.content.Context) {
        boundContext = context.applicationContext
    }

    internal fun recordPeerRouteArmor(rawEoa: String, armor: String) {
        val addr = rawEoa.trim().lowercase()
        if (!Regex("^0x[0-9a-f]{40}$").matches(addr)) return
        val keyId = BeamioGuardianNodeWatch.keyIdOfArmor(armor) ?: return
        recordPeerRouteKeyId(addr, keyId)
    }

    internal fun recordPeerRouteKeyId(rawEoa: String, keyId: String) {
        val addr = rawEoa.trim().lowercase()
        val id = keyId.trim().uppercase()
        if (!Regex("^0x[0-9a-f]{40}$").matches(addr) || id.isEmpty()) return
        if (peerRouteKeyIds.size >= 2048) peerRouteKeyIds.clear()
        peerRouteKeyIds[addr] = id
    }

    internal fun verifyRelayArmorForCall(
        armor: String,
        localEoa: String,
        peerEoa: String,
        context: android.content.Context? = null,
    ): Boolean {
        val keyId = BeamioGuardianNodeWatch.keyIdOfArmor(armor) ?: return false
        val ctx = context?.applicationContext ?: boundContext
        val excluded = loadMailboxRouteKeyIds?.invoke(localEoa, peerEoa) ?: runtimeMailboxKeyIds(ctx, localEoa, peerEoa)
        if (keyId in excluded) return false
        val loader = loadInfrastructureNodeRows
        if (loader != null) {
            return BeamioGuardianNodeWatch.relayKeyCheck(armor, loader, refreshInfrastructureNodeRows ?: {})
        }
        return if (ctx != null) BeamioGuardianNodeWatch.relayKeyIsInfrastructure(ctx, armor) else false
    }

    private fun runtimeMailboxKeyIds(ctx: android.content.Context?, localEoa: String, peerEoa: String): Set<String> {
        val out = HashSet<String>()
        val isMain = runCatching {
            android.os.Looper.myLooper() != null && android.os.Looper.myLooper() == android.os.Looper.getMainLooper()
        }.getOrDefault(false)
        fun collectParty(rawEoa: String) {
            val addr = rawEoa.trim().lowercase()
            if (!Regex("^0x[0-9a-f]{40}$").matches(addr)) return
            peerRouteKeyIds[addr]?.let { out.add(it); return }
            if (ctx != null) {
                val localArmor = runCatching { BeamioChatPgpStore.loadRouteForAccount(ctx, addr) }.getOrNull().orEmpty()
                if (localArmor.isNotEmpty()) {
                    BeamioGuardianNodeWatch.keyIdOfArmor(localArmor)?.let {
                        recordPeerRouteKeyId(addr, it)
                        out.add(it)
                        return
                    }
                }
                network.conet.chat.nativekey.FirstIdentityRegistered.routeOf[addr]
                    ?.takeIf { it.isNotBlank() }
                    ?.let {
                        val id = it.uppercase()
                        recordPeerRouteKeyId(addr, id)
                        out.add(id)
                        return
                    }
            }
            if (ctx != null && !isMain) {
                val ep = network.conet.chat.nativekey.AddressPgpConfig.default.endpoints.firstOrNull()?.url ?: return
                val res = BeamioOwnRouteCheck.readChainRoute(ep, addr, timeoutMs = 4_000)
                if (res is BeamioOwnRouteCheck.ChainRoute.Ok) {
                    val id = res.routeKeyId.ifBlank { BeamioGuardianNodeWatch.keyIdOfArmor(res.routeArmor).orEmpty() }.uppercase()
                    if (id.isNotEmpty()) {
                        recordPeerRouteKeyId(addr, id)
                        out.add(id)
                    }
                }
            }
        }
        collectParty(localEoa)
        collectParty(peerEoa)
        return out
    }

    internal fun offerRelayKeyCheckPasses(offer: JSONObject, localEoa: String): Boolean =
        VoiceV4Wire.offerRelayKeyCheckPasses(offer, localEoa, this)
}
