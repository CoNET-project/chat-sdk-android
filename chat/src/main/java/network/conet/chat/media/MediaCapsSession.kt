package network.conet.chat.media

import org.json.JSONObject

/**
 * Per-call caps state (section 3A.4). The host calls [activate] when media becomes active, [due] on its clock
 * and [onRemote] for each verified-by-CVC2 control. Negotiated codecs change only between frames: the host reads
 * [audioCodecForNextFrame] before encoding each frame.
 *
 * Until a valid remote caps arrives, or when the intersection does not include opus, audio stays BPCM
 * (transitional). The 10-byte BPCM silence heartbeat is not affected by this session.
 */
class MediaCapsSession(
    private val callId: String,
    private val sessionId: String,
    private val localEoa: String,
    private val peerEoa: String,
    private val local: MediaCaps.Local,
    opusReady: Boolean,
) {
    sealed class RemoteResult {
        data class Rejected(val reason: String) : RemoteResult()
        data class Accepted(val reply: JSONObject?, val audioCodec: String, val videoCodec: String?) : RemoteResult()
    }

    private var activeAtMs: Long? = null
    private var burstIndex = 0
    private var remote: JSONObject? = null
    private var opusUsable = opusReady
    private var negotiated: MediaCaps.Negotiated? = null
    private var audioCodec: String = "bpcm"
    private var codecSwitches = 0

    /** Count of audio codec changes so far (for receipts and tests). */
    internal val switchCount: Int get() = codecSwitches

    fun activate(atMs: Long) {
        if (activeAtMs == null) activeAtMs = atMs
    }

    /** Caps objects whose burst instant is at or before [nowMs] and not yet sent. */
    fun due(nowMs: Long): List<JSONObject> {
        val start = activeAtMs ?: return emptyList()
        val out = ArrayList<JSONObject>()
        while (burstIndex < MediaCaps.BURST_OFFSETS_MS.size && nowMs >= start + MediaCaps.BURST_OFFSETS_MS[burstIndex]) {
            out.add(buildLocal(nowMs))
            burstIndex++
        }
        return out
    }

    /** A verified control from the peer. A first valid caps also returns the immediate reply (section 3A.4 rule 1). */
    fun onRemote(obj: JSONObject, nowMs: Long): RemoteResult {
        val reason = MediaCaps.validate(obj, callId, sessionId, peerEoa, nowMs)
        if (reason != null) return RemoteResult.Rejected(reason)
        val first = remote == null
        remote = JSONObject(obj.toString())
        recompute()
        return RemoteResult.Accepted(
            reply = if (first) buildLocal(nowMs) else null,
            audioCodec = audioCodec,
            videoCodec = negotiated?.videoSend,
        )
    }

    /** Local Opus failure: drop Opus from the declaration, fall back to BPCM and re-declare once. */
    fun onLocalOpusFailure(nowMs: Long): JSONObject {
        opusUsable = false
        recompute()
        return buildLocal(nowMs)
    }

    /** Codec for the next frame. Switches take effect here, which is a frame boundary by construction. */
    fun audioCodecForNextFrame(): String = audioCodec

    private fun effectiveLocal(): MediaCaps.Local =
        if (opusUsable) local else local.copy(audio = local.audio.filter { it != "opus" })

    private fun recompute() {
        val result = MediaCaps.negotiate(effectiveLocal(), remote)
        negotiated = result
        val next = if (result?.audioSend == "opus" && opusUsable) "opus" else "bpcm"
        if (next != audioCodec) codecSwitches++
        audioCodec = next
    }

    /** Declarations advertise only what is usable now, so a failed Opus is not re-announced. */
    private fun buildLocal(nowMs: Long): JSONObject = MediaCaps.build(effectiveLocal(), callId, sessionId, localEoa, nowMs)
}
