package network.conet.chat

import org.json.JSONObject

/** Authenticated connection-end action for an already bound CVC2 channel. */
class VoiceV4EndFrameGate(
    private val callId: String,
    private val sessionId: String,
    private val peerEoa: String,
    private val peerRole: Int,
) {
    companion object {
        // r2 engineering window; cross-device clock, lock-screen and SSE latency still need release validation.
        const val MAX_PAST_MS = 60_000L
        const val MAX_FUTURE_MS = 5_000L
        private val frameKeys = setOf("type", "callId", "sessionId", "from", "at", "seq", "sig")
        fun canonical(frame: JSONObject): String = listOf(
            "CoNET voice_frame_v2", "type:${frame.getString("type")}", "callId:${frame.getString("callId")}",
            "sessionId:${frame.getString("sessionId")}", "from:${frame.getString("from")}",
            "at:${frame.getLong("at")}", "seq:${frame.getLong("seq")}",
        ).joinToString("\n")
    }
    private var acceptedSeq = 0L
    private var ended = false

    /** The caller must immediately stop media/system UI and Forget all locally held sid on true. */
    @Synchronized
    fun admit(frame: JSONObject, cvc2Role: Int, nowMs: Long): Boolean {
        return try {
        if (ended || cvc2Role != peerRole || frame.keys().asSequence().toSet() != frameKeys) return false
        if (frame.opt("type") != "voice_end_v1" || frame.opt("callId") != callId ||
            frame.opt("sessionId") != sessionId || frame.opt("from") != peerEoa) return false
        fun integer(value: Any?): Long? = when (value) {
            is Int -> value.toLong()
            is Long -> value
            else -> null
        }
        val at = integer(frame.opt("at")) ?: return false
        val seq = integer(frame.opt("seq")) ?: return false
        if (at < 0 || at > 9007199254740991L || nowMs < 0 || nowMs > 9007199254740991L ||
            nowMs - at > MAX_PAST_MS || at - nowMs > MAX_FUTURE_MS ||
            seq <= acceptedSeq || seq < 1 || seq > 9007199254740991L) return false
        if (VoiceV4Wire.recover(canonical(frame), frame.opt("sig") as? String ?: "") != peerEoa) return false
        acceptedSeq = seq
        ended = true
        true
        } catch (_: Exception) { false }
    }
}
