package network.conet.chat

import org.json.JSONObject

/** Validates the post-envelope, pre-connection chat controls before native UI delivery. */
object VoiceV4PreconnectGuard {
    private val sid = Regex("^[0-9a-f]{32}$")
    private val eoa = Regex("^0x[0-9a-f]{40}$")
    private val base = setOf("type", "proto", "callId", "sessionId", "from", "to", "createdAt", "expiresAt", "timestamp")
    private const val MAX_SAFE = 9007199254740991L
    private fun time(o: JSONObject, key: String): Long? = when (val v = o.opt(key)) {
        is Int -> v.toLong().takeIf { it in 0..MAX_SAFE }
        is Long -> v.takeIf { it in 0..MAX_SAFE }
        else -> null
    }

    fun valid(signal: JSONObject, authenticatedFrom: String, localEoa: String, nowMs: Long): Boolean {
        val type = signal.opt("type") as? String ?: return false
        val expected = when (type) {
            "voice_call_ringing_v1", "voice_end_v1" -> base
            "voice_call_reject_v1", "voice_call_timeout_v1" -> base + "reason"
            else -> return false
        }
        if (signal.keys().asSequence().toSet() != expected ||
            time(signal, "proto") != 4L ||
            !sid.matches(signal.opt("callId") as? String ?: "") ||
            !sid.matches(signal.opt("sessionId") as? String ?: "")) return false
        // The recovered signer may be EIP-55 checksum case; compare both sides lower-cased.
        // The inner `from` must still match the lower-case EOA rule, so the wire format is not relaxed.
        val innerFrom = signal.opt("from") as? String ?: return false
        if (!eoa.matches(innerFrom) || innerFrom.lowercase() != authenticatedFrom.lowercase() ||
            signal.opt("to") != localEoa ||
            !eoa.matches(authenticatedFrom.lowercase()) || !eoa.matches(localEoa)) return false
        val created = time(signal, "createdAt") ?: return false
        val expires = time(signal, "expiresAt") ?: return false
        if (time(signal, "timestamp") == null || created > nowMs + 300_000L ||
            expires < created || nowMs > expires) return false
        return when (type) {
            "voice_call_reject_v1" -> signal.opt("reason") in setOf("declined", "busy")
            "voice_call_timeout_v1" -> signal.opt("reason") == "timeout"
            else -> true
        }
    }
}
