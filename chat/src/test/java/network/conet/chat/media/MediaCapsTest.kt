package network.conet.chat.media

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class MediaCapsTest {
    private val callId = "a".repeat(32)
    private val sessionId = "b".repeat(32)
    private val peer = "0x" + "1".repeat(40)
    private val me = "0x" + "2".repeat(40)
    private val now = 1_000_000L

    private fun remote(audio: List<String>?, video: Any? = 3, extra: (JSONObject) -> Unit = {}): JSONObject {
        val o = JSONObject()
            .put("type", MediaCaps.TYPE).put("callId", callId).put("sessionId", sessionId)
            .put("from", peer).put("at", now).put("video", video)
        if (audio != null) {
            val arr = JSONArray()
            audio.forEach { arr.put(JSONObject().put("codec", it)) }
            o.put("audioCodecs", arr)
        }
        o.put("videoCodecs", JSONArray().put(JSONObject().put("codec", "bjp2")))
        extra(o)
        return o
    }

    private val local = MediaCaps.Local.androidDefault()

    @Test fun nullRemoteIsTransitionalBpcmAndBjp2() {
        val n = MediaCaps.negotiate(local, null)!!
        assertEquals("bpcm", n.audioSend); assertEquals("bjp2", n.videoSend); assertTrue(n.transitional)
    }

    @Test fun opusWinsWhenBothSidesHaveIt() {
        val n = MediaCaps.negotiate(local, remote(listOf("opus", "bpcm")))!!
        assertEquals("opus", n.audioSend); assertTrue(!n.transitional || n.videoSend == "bjp2")
    }

    @Test fun remoteWithoutOpusStaysBpcm() {
        assertEquals("bpcm", MediaCaps.negotiate(local, remote(listOf("bpcm")))!!.audioSend)
    }

    @Test fun missingAudioCodecsMeansBpcmOnlyAsInReference() {
        assertEquals("bpcm", MediaCaps.negotiate(local, remote(null))!!.audioSend)
    }

    @Test fun remoteVideoTwoForcesBjp2() {
        assertEquals("bjp2", MediaCaps.negotiate(local, remote(listOf("opus"), video = 2))!!.videoSend)
    }

    @Test fun limitsTakeTheSmallerSide() {
        val n = MediaCaps.negotiate(local, remote(listOf("opus")) { it.put("videoMaxFrag", 2).put("videoMaxEdge", 320) })!!
        assertEquals(2, n.videoMaxFrag); assertEquals(320, n.videoMaxEdge)
    }

    @Test fun invalidRemoteVideoVersionHasNoNegotiation() {
        assertNull(MediaCaps.negotiate(local, remote(listOf("opus"), video = 4)))
    }

    @Test fun validCapsPassValidation() {
        assertNull(MediaCaps.validate(remote(listOf("opus")), callId, sessionId, peer, now))
    }

    @Test fun rejectsArrayVideoVersionKeyAndAudioKey() {
        assertEquals("forbidden_video_array", MediaCaps.validate(remote(listOf("opus"), video = JSONArray()), callId, sessionId, peer, now))
        assertEquals("forbidden_video_version_key", MediaCaps.validate(remote(listOf("opus")) { it.put("videoVersion", 3) }, callId, sessionId, peer, now))
        assertEquals("forbidden_audio_key", MediaCaps.validate(remote(listOf("opus")) { it.put("audio", "opus") }, callId, sessionId, peer, now))
    }

    @Test fun rejectsBadVideoVersion() {
        assertEquals("bad_video_version", MediaCaps.validate(remote(listOf("opus"), video = 4), callId, sessionId, peer, now))
    }

    @Test fun rejectsWrongPeerCallSessionAndStaleTime() {
        assertEquals("from_not_peer", MediaCaps.validate(remote(listOf("opus")), callId, sessionId, me, now))
        assertEquals("call_id_mismatch", MediaCaps.validate(remote(listOf("opus")), "c".repeat(32), sessionId, peer, now))
        assertEquals("session_id_mismatch", MediaCaps.validate(remote(listOf("opus")), callId, "c".repeat(32), peer, now))
        assertEquals("at_stale", MediaCaps.validate(remote(listOf("opus")), callId, sessionId, peer, now + 60_001))
        assertEquals("at_stale", MediaCaps.validate(remote(listOf("opus")), callId, sessionId, peer, now - 5_001))
    }

    @Test fun rejectsForbiddenCodecItemKeysAndOpusBitrate() {
        val withFrameMs = JSONObject().put("type", MediaCaps.TYPE).put("callId", callId).put("sessionId", sessionId)
            .put("from", peer).put("at", now).put("video", 3)
            .put("audioCodecs", JSONArray().put(JSONObject().put("codec", "opus").put("frameMs", 60)))
        assertEquals("forbidden_codec_frame_ms", MediaCaps.validate(withFrameMs, callId, sessionId, peer, now))
        assertEquals("bad_opus_bitrate_max", MediaCaps.validate(remote(listOf("opus")) { it.put("opusBitrateMaxBps", 32_000) }, callId, sessionId, peer, now))
    }

    @Test fun outgoingCapsCarryLockedWireFields() {
        val o = MediaCaps.build(local, callId, sessionId, me, now)
        assertEquals(MediaCaps.TYPE, o.getString("type"))
        assertEquals(2, o.getInt("video"))
        assertEquals("opus", o.getJSONArray("audioCodecs").getJSONObject(0).getString("codec"))
        assertTrue(!o.has("audio") && !o.has("videoVersion"))
        assertNull(MediaCaps.validate(o, callId, sessionId, me, now))
    }

    // Addendum 2026-12-15: legacy time field, legacy declaration and legacy keys (positive and negative pairs).
    private fun withoutAt(o: JSONObject): JSONObject = o.also { it.remove("at") }

    @Test fun timeFieldAtIsAcceptedAndTimestampAloneIsReadOnlyWhenAtIsAbsent() {
        // positive: `at` present and in window
        assertNull(MediaCaps.validate(remote(listOf("opus")), callId, sessionId, peer, now))
        // positive: only legacy `timestamp`, inside the window
        val legacyTs = withoutAt(remote(listOf("opus"))).put("timestamp", now)
        assertNull(MediaCaps.validate(legacyTs, callId, sessionId, peer, now))
    }

    @Test fun timeFieldRejectsWhenBothAbsentOrAtIsWrongType() {
        // negative: neither `at` nor `timestamp`
        assertEquals("bad_at", MediaCaps.validate(withoutAt(remote(listOf("opus"))), callId, sessionId, peer, now))
        // negative: `at` present but wrong type; a valid `timestamp` must not rescue it
        val badAt = remote(listOf("opus")).put("at", "1000000").put("timestamp", now)
        assertEquals("bad_at", MediaCaps.validate(badAt, callId, sessionId, peer, now))
    }

    @Test fun legacyDeclarationWithoutAudioCodecsIsBpcmOnlyAndNeverBopu() {
        // positive: no audioCodecs is a legacy declaration, valid, negotiated to BPCM although local has opus
        val legacy = remote(null)
        assertNull(MediaCaps.validate(legacy, callId, sessionId, peer, now))
        assertEquals("bpcm", MediaCaps.negotiate(MediaCaps.Local.androidDefault(), legacy)!!.audioSend)
    }

    @Test fun legacyAudioKeyIsRejectedPositiveAndNegative() {
        // positive: the contract locked form without `audio` passes
        assertNull(MediaCaps.validate(remote(listOf("bpcm")), callId, sessionId, peer, now))
        // negative: a legacy `audio` key is rejected
        assertEquals("forbidden_audio_key", MediaCaps.validate(remote(listOf("opus")) { it.put("audio", JSONArray()) }, callId, sessionId, peer, now))
    }

    @Test fun outgoingDeclarationUsesLockedFieldsAndNoTimestamp() {
        // positive: locked fields present, `at` is the send instant
        val o = MediaCaps.build(MediaCaps.Local.androidDefault(), callId, sessionId, me, now)
        assertEquals(now, o.getLong("at"))
        assertTrue(o.has("audioCodecs") && o.has("videoCodecs") && o.has("video"))
        // negative: no legacy `timestamp` key is ever emitted
        assertTrue(!o.has("timestamp"))
        assertTrue(!o.has("audio") && !o.has("videoVersion"))
    }
}
