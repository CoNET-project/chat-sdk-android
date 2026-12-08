package network.conet.chat

import java.security.SecureRandom
import org.json.JSONObject

/** Process-memory binding for one host call. Rotate on WebView reload, account change or a new answer attempt. */
class VoiceV4GenerationGate(val eoa: String, val callId: String, val sessionId: String) {
    private val requests = HashMap<Long, String>()
    private var terminal = false
    var generation: String = fresh()
        private set

    init {
        require(Regex("^0x[0-9a-f]{40}$").matches(eoa))
        require(Regex("^[0-9a-f]{32}$").matches(callId) && Regex("^[0-9a-f]{32}$").matches(sessionId) && callId != sessionId)
    }

    @Synchronized fun rotate() {
        var next: String
        do { next = fresh() } while (next == generation)
        generation = next
        requests.clear()
        terminal = false
    }

    @Synchronized fun matches(payload: JSONObject): Boolean = !terminal &&
        payload.opt("eoa") == eoa && payload.opt("callId") == callId &&
        payload.opt("sessionId") == sessionId && payload.opt("generation") == generation

    /** Unlock events must carry a live, positive safe-integer remainder. */
    @Synchronized fun matchesLiveUnlock(payload: JSONObject, nowMs: Long, deadlineMs: Long): Boolean {
        val remaining = when (val value = payload.opt("remainingMs")) {
            is Int -> value.toLong(); is Long -> value; else -> return false
        }
        return matches(payload) && payload.opt("phase") in setOf("load", "input") &&
            remaining in 1..9007199254740991L && deadlineMs > nowMs && remaining <= deadlineMs - nowMs
    }

    @Synchronized fun bindRequest(reqId: Long, command: String): Boolean {
        if (terminal || reqId !in 1..9007199254740991L || command !in setOf("voiceV4ResumeAnswer", "voiceV4AcceptReceived", "nativeIdentityCheck")) return false
        return requests.putIfAbsent(reqId, command) == null
    }

    /** Consumes a matching ACK once, including a failure ACK. Caller must also check result and current deadline. */
    @Synchronized fun acceptAck(ack: JSONObject, command: String): Boolean {
        val raw = ack.opt("reqId")
        val reqId = when (raw) { is Int -> raw.toLong(); is Long -> raw; else -> return false }
        if (terminal || ack.opt("type") != "ack" || ack.opt("generation") != generation ||
            requests[reqId] != command || ack.opt("ok") !is Boolean) return false
        requests.remove(reqId)
        return true
    }

    /** Builds the r4 ACK envelope after the host has checked its live call ledger. */
    @Synchronized fun ack(reqId: Long, result: JSONObject? = null, error: String? = null): JSONObject {
        require(reqId in 1..9007199254740991L && (result == null) != (error == null))
        return JSONObject().put("type", "ack").put("reqId", reqId).put("generation", generation)
            .put("ok", result != null).apply {
                if (result != null) put("result", result) else put("error", error)
            }
    }

    @Synchronized fun terminalOnce(forGeneration: String): Boolean {
        if (terminal || forGeneration != generation) return false
        terminal = true
        requests.clear()
        return true
    }

    companion object {
        private val random = SecureRandom()
        private fun fresh(): String = ByteArray(16).also { random.nextBytes(it) }.joinToString("") { "%02x".format(it) }
    }
}
