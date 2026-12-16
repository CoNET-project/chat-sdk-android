package network.conet.chat.media

import org.json.JSONArray
import org.json.JSONObject

/**
 * voice_media_caps_v1 wire (CONTRACT-V4 r16 section 3A.3 and 3A.4). Media controls carry no EIP-191 `sig`;
 * they are authenticated by the CVC2 L/HMAC and AES-GCM layers before they reach this code.
 * Locked fields only: top-level integer `video` (2 or 3), `audioCodecs[]`, `videoCodecs[]`, optional
 * top-level Opus and video limits. Legacy keys (`audio`, `videoVersion`, array `video`) are rejected.
 */
object MediaCaps {
    const val TYPE = "voice_media_caps_v1"

    /** Burst offsets from media active, in ms (section 3A.4 rule 1). */
    internal val BURST_OFFSETS_MS: LongArray = longArrayOf(0L, 500L, 1500L, 4000L, 8000L)

    /** Section 3A.3 window: now - 60000 <= at <= now + 5000. */
    internal const val WINDOW_PAST_MS: Long = 60_000L
    internal const val WINDOW_FUTURE_MS: Long = 5_000L

    private val CODECS = setOf("opus", "h264", "vp8", "bpcm", "bjp2")
    private val HEX32 = Regex("^[0-9a-f]{32}$")
    private val ADDRESS = Regex("^0x[0-9a-f]{40}$")

    /** This SDK's declared capabilities. Video is outside this package, so it stays on BJP2. */
    data class Local(
        internal val audio: List<String>,
        internal val video: List<String>,
        internal val videoVersion: Int,
        internal val opusFrameMsMax: Int,
        internal val opusBitrateMaxBps: Int,
        internal val videoMaxFrag: Int,
        internal val videoMaxEdge: Int,
    ) {
        companion object {
            /**
             * Declaration with BV01 video. Call only after the SDK sender and receiver are attached. Probes the device:
             * H.264 first, VP8 when H.264 is unusable, and falls back to [androidDefault] when neither is usable.
             * The video list keeps bjp2 as the transitional fallback (CONTRACT-V4 3A.4 rule 2).
             */
            fun androidWithVideo(): Local {
                val probe = VideoCaps.available()
                val codec = when {
                    Bv01.CODEC_H264 in probe -> "h264"
                    Bv01.CODEC_VP8 in probe -> "vp8"
                    else -> return androidDefault()
                }
                return androidDefault().copy(video = listOf(codec, "bjp2"), videoVersion = 3)
            }

            fun androidDefault(): Local = Local(
                audio = listOf("opus", "bpcm"),
                video = listOf("bjp2"),
                videoVersion = 2,
                opusFrameMsMax = 60,
                opusBitrateMaxBps = 24_000,
                videoMaxFrag = 4,
                videoMaxEdge = 480,
            )
        }
    }

    data class Negotiated(
        internal val audioSend: String?,
        internal val videoSend: String?,
        internal val videoMaxFrag: Int,
        internal val videoMaxEdge: Int,
        internal val transitional: Boolean,
    )

    /** Builds an outgoing caps object. `from` is the local EOA; `at` is the send instant in ms. */
    fun build(local: Local, callId: String, sessionId: String, from: String, atMs: Long): JSONObject {
        fun codecs(list: List<String>): JSONArray {
            val arr = JSONArray()
            for (c in list) arr.put(JSONObject().put("codec", c))
            return arr
        }
        return JSONObject()
            .put("type", TYPE)
            .put("callId", callId)
            .put("sessionId", sessionId)
            .put("from", from)
            .put("at", atMs)
            .put("video", local.videoVersion)
            .put("audioCodecs", codecs(local.audio))
            .put("videoCodecs", codecs(local.video))
            .put("opusFrameMsMax", local.opusFrameMsMax)
            .put("opusBitrateMaxBps", local.opusBitrateMaxBps)
            .put("videoMaxFrag", local.videoMaxFrag)
            .put("videoMaxEdge", local.videoMaxEdge)
    }

    /**
     * Validates an inbound caps object against this call. Returns null when valid, otherwise the contract reason code.
     * Order follows validateMediaControl: type, ids, peer, time window, then the caps fields.
     */
    internal fun validate(obj: JSONObject, callId: String, sessionId: String, peerFrom: String, nowMs: Long): String? {
        if (obj.opt("type") != TYPE) return "unknown_type"
        val cid = obj.opt("callId") as? String
        if (cid == null || !HEX32.matches(cid)) return "call_id_not_32_hex"
        val sid = obj.opt("sessionId") as? String
        if (sid == null || !HEX32.matches(sid)) return "session_id_not_32_hex"
        if (cid != callId) return "call_id_mismatch"
        if (sid != sessionId) return "session_id_mismatch"
        val from = obj.opt("from") as? String
        if (from == null || !ADDRESS.matches(from)) return "bad_from"
        if (from != peerFrom) return "from_not_peer"
        // Addendum 2026-12-15 (three-end): `at` governs; the legacy `timestamp` is read only when `at` is absent.
        val at: Any? = if (obj.has("at")) obj.opt("at") else if (obj.has("timestamp")) obj.opt("timestamp") else null
        if (at !is Long && at !is Int) return "bad_at"
        val atLong = (at as Number).toLong()
        if (atLong < nowMs - WINDOW_PAST_MS || atLong > nowMs + WINDOW_FUTURE_MS) return "at_stale"
        if (obj.opt("video") is JSONArray) return "forbidden_video_array"
        if (obj.has("videoVersion")) return "forbidden_video_version_key"
        if (obj.has("audio")) return "forbidden_audio_key"
        val video = obj.opt("video")
        if (!(video is Int && (video == 2 || video == 3))) return "bad_video_version"
        if (obj.has("audioCodecs") && !obj.isNull("audioCodecs")) {
            val item = obj.opt("audioCodecs")
            if (item !is JSONArray) return "bad_audio_codecs"
            for (i in 0 until item.length()) checkItem(item.opt(i), "bad_audio_codecs_item")?.let { return it }
        }
        if (obj.has("videoCodecs") && !obj.isNull("videoCodecs")) {
            val item = obj.opt("videoCodecs")
            if (item !is JSONArray) return "bad_video_codecs"
            for (i in 0 until item.length()) checkItem(item.opt(i), "bad_video_codecs_item")?.let { return it }
        }
        if (obj.has("opusFrameMsMax") && !obj.isNull("opusFrameMsMax")) {
            val v = obj.opt("opusFrameMsMax")
            if (!(v is Int && (v == 20 || v == 40 || v == 60))) return "bad_opus_frame_ms_max"
        }
        if (obj.has("opusBitrateMaxBps") && !obj.isNull("opusBitrateMaxBps")) {
            val v = obj.opt("opusBitrateMaxBps")
            if (!(v is Int && v in 16_000..24_000)) return "bad_opus_bitrate_max"
        }
        if (obj.has("videoMaxFrag") && !obj.isNull("videoMaxFrag")) {
            val v = obj.opt("videoMaxFrag")
            if (!(v is Int && v in 1..4)) return "bad_video_max_frag"
        }
        if (obj.has("videoMaxEdge") && !obj.isNull("videoMaxEdge")) {
            val v = obj.opt("videoMaxEdge")
            if (!(v is Int && v in 1..1920)) return "bad_video_max_edge"
        }
        return null
    }

    private fun checkItem(item: Any?, reason: String): String? {
        if (item !is JSONObject) return reason
        if (item.opt("codec") !is String) return reason
        if (item.has("frameMs")) return "forbidden_codec_frame_ms"
        if (item.has("bitrateMaxBps")) return "forbidden_codec_bitrate_max"
        if (item.has("fmtp") && item.opt("fmtp") !is JSONObject) return "bad_fmtp"
        return null
    }

    private fun codecNames(side: Any?, defaultWhenMissing: String): List<String> {
        if (side == null || side == JSONObject.NULL) return listOf(defaultWhenMissing)
        if (side !is JSONArray) return emptyList()
        if (side.length() == 0) return emptyList()
        val out = ArrayList<String>()
        for (i in 0 until side.length()) {
            val item = side.opt(i)
            if (item is JSONObject) {
                val c = item.opt("codec")
                if (c is String && c in CODECS) out.add(c)
            }
        }
        return out
    }

    /**
     * Port of negotiateCodecsExtended (reference vectors). [remote] must already pass [validate].
     * remote == null gives the transitional pair BPCM / BJP2.
     */
    internal fun negotiate(local: Local, remote: JSONObject?): Negotiated? {
        if (remote == null) {
            return Negotiated("bpcm", "bjp2", local.videoMaxFrag, local.videoMaxEdge, transitional = true)
        }
        val rv = remote.opt("video")
        if (!(rv is Int && (rv == 2 || rv == 3))) return null
        if (!(local.videoVersion == 2 || local.videoVersion == 3)) return null
        val aL = local.audio.filter { it in CODECS }
        val aR = codecNames(remote.opt("audioCodecs"), "bpcm")
        val vL = local.video.filter { it in CODECS }
        val vR = codecNames(remote.opt("videoCodecs"), "bjp2")
        val aHit = aL.filter { it in aR }
        val vHit = vL.filter { it in vR }
        var audioSend: String? = null
        for (p in listOf("opus", "bpcm")) if (p in aHit) { audioSend = p; break }
        if (audioSend == null) audioSend = aHit.firstOrNull()
        var videoSend: String? = null
        if (rv == 2) {
            if ("bjp2" in vL) videoSend = "bjp2"
        } else {
            for (p in listOf("h264", "vp8", "bjp2")) if (p in vHit) { videoSend = p; break }
            if (videoSend == null) videoSend = vHit.firstOrNull()
        }
        val fragR = (remote.opt("videoMaxFrag") as? Int) ?: 4
        val edgeR = (remote.opt("videoMaxEdge") as? Int) ?: 480
        return Negotiated(
            audioSend = audioSend,
            videoSend = videoSend,
            videoMaxFrag = minOf(local.videoMaxFrag, fragR),
            videoMaxEdge = minOf(local.videoMaxEdge, edgeR),
            transitional = audioSend == "bpcm" || videoSend == "bjp2",
        )
    }
}
