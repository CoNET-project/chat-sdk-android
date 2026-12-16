package network.conet.chat.media

import org.json.JSONObject
import java.nio.charset.StandardCharsets

/**
 * Media control messages, kind 2 (CONTRACT-V4 section 3A.3). Each message is at most 1024 bytes of JSON and is
 * authenticated by the CVC2 channel; no EIP-191 signature is carried. Only active calls accept them, and a
 * media control never advances the signed control sequence, triggers active, switches relay or hangs up.
 */
internal object MediaControl {
    const val MAX_BYTES: Int = 1024
    const val TYPE_ENABLE: String = "voice_video_enable_v1"
    const val TYPE_DISABLE: String = "voice_video_disable_v1"
    const val TYPE_PLI: String = "voice_video_pli_v1"
    const val PLI_INTERVAL_MS: Long = 1000L
    const val VIDEO_VERSION_BV01: Int = 3
    private val HEX32 = Regex("^[0-9a-f]{32}$")

    /** Per-call state a media control is judged against. */
    class Context(
        val callId: String,
        val sessionId: String,
        val peerFrom: String,
        val active: Boolean,
        val nowMs: Long,
    )

    sealed class Checked {
        class Ok(val type: String, val obj: JSONObject) : Checked()
        class Reject(val reason: String) : Checked()
    }

    /** Judges one inbound media control. Checks run in the contract order; the first failure gives the reason. */
    fun check(text: String, ctx: Context): Checked {
        if (text.toByteArray(StandardCharsets.UTF_8).size > MAX_BYTES) return Checked.Reject("oversize")
        val obj = try {
            JSONObject(text)
        } catch (e: Exception) {
            return Checked.Reject("bad_json")
        }
        if (!ctx.active) return Checked.Reject("before_active")
        val type = obj.opt("type") as? String ?: return Checked.Reject("unknown_type")
        if (type == MediaCaps.TYPE) {
            val reason = MediaCaps.validate(obj, ctx.callId, ctx.sessionId, ctx.peerFrom, ctx.nowMs)
            return if (reason == null) Checked.Ok(type, obj) else Checked.Reject(reason)
        }
        if (type != TYPE_ENABLE && type != TYPE_DISABLE && type != TYPE_PLI) return Checked.Reject("unknown_type")
        val cid = obj.opt("callId") as? String ?: return Checked.Reject("call_id_not_32_hex")
        if (!HEX32.matches(cid)) return Checked.Reject("call_id_not_32_hex")
        if (cid != ctx.callId) return Checked.Reject("call_id_mismatch")
        val sid = obj.opt("sessionId") as? String ?: return Checked.Reject("session_id_not_32_hex")
        if (!HEX32.matches(sid)) return Checked.Reject("session_id_not_32_hex")
        if (sid != ctx.sessionId) return Checked.Reject("session_id_mismatch")
        val from = obj.opt("from") as? String ?: return Checked.Reject("from_not_peer")
        if (from.lowercase() != ctx.peerFrom.lowercase()) return Checked.Reject("from_not_peer")
        val at = obj.opt("at") as? Number ?: return Checked.Reject("bad_at")
        val atMs = at.toLong()
        if (atMs < ctx.nowMs - MediaCaps.WINDOW_PAST_MS || atMs > ctx.nowMs + MediaCaps.WINDOW_FUTURE_MS) {
            return Checked.Reject("at_stale")
        }
        if (type == TYPE_ENABLE) {
            val v = obj.opt("v") as? Number ?: return Checked.Reject("bad_v")
            if (v.toInt() != 2 && v.toInt() != 3) return Checked.Reject("bad_v")
        }
        return Checked.Ok(type, obj)
    }

    fun enable(callId: String, sessionId: String, from: String, atMs: Long, v: Int = VIDEO_VERSION_BV01): JSONObject =
        base(TYPE_ENABLE, callId, sessionId, from, atMs).put("v", v)

    fun disable(callId: String, sessionId: String, from: String, atMs: Long): JSONObject =
        base(TYPE_DISABLE, callId, sessionId, from, atMs)

    fun pli(callId: String, sessionId: String, from: String, atMs: Long): JSONObject =
        base(TYPE_PLI, callId, sessionId, from, atMs)

    private fun base(type: String, callId: String, sessionId: String, from: String, atMs: Long): JSONObject =
        JSONObject()
            .put("type", type)
            .put("callId", callId)
            .put("sessionId", sessionId)
            .put("from", from)
            .put("at", atMs)
}

/**
 * Rate limit for PLI, one event per [MediaControl.PLI_INTERVAL_MS] (section 3A.3 D5). A receiver accepts at most one
 * PLI per interval, and a sender forces at most one keyframe per interval. Ignored events do not move the window.
 */
internal class PliRateLimiter(private val intervalMs: Long = MediaControl.PLI_INTERVAL_MS) {
    private var lastAcceptedMs: Long? = null

    fun allow(nowMs: Long): Boolean {
        val last = lastAcceptedMs
        if (last != null && nowMs - last < intervalMs) return false
        lastAcceptedMs = nowMs
        return true
    }
}
