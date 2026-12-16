package network.conet.chat.media

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class MediaCapsSessionTest {
    private val callId = "a".repeat(32)
    private val sessionId = "b".repeat(32)
    private val peer = "0x" + "1".repeat(40)
    private val me = "0x" + "2".repeat(40)

    private fun session(opusReady: Boolean = true) =
        MediaCapsSession(callId, sessionId, me, peer, MediaCaps.Local.androidDefault(), opusReady)

    private fun peerCaps(at: Long, audio: List<String> = listOf("opus", "bpcm")): JSONObject =
        JSONObject().put("type", MediaCaps.TYPE).put("callId", callId).put("sessionId", sessionId)
            .put("from", peer).put("at", at).put("video", 3)
            .put("audioCodecs", JSONArray().also { a -> audio.forEach { a.put(JSONObject().put("codec", it)) } })
            .put("videoCodecs", JSONArray().put(JSONObject().put("codec", "bjp2")))

    @Test fun burstFollowsOffsetsZeroFiveHundredFifteenHundredFourThousandEightThousand() {
        val s = session()
        s.activate(1_000)
        assertEquals(0, s.due(999).size)
        assertEquals(1, s.due(1_000).size)
        assertEquals(1, s.due(1_500).size)
        assertEquals(1, s.due(2_500).size)
        assertEquals(1, s.due(5_000).size)
        assertEquals(1, s.due(9_000).size)
        assertEquals(0, s.due(100_000).size)
    }

    @Test fun firstValidRemoteCapsGetsOneImmediateReplyOnly() {
        val s = session()
        s.activate(0)
        val first = s.onRemote(peerCaps(1_000), 1_000)
        assertNotNull((first as MediaCapsSession.RemoteResult.Accepted).reply)
        val second = s.onRemote(peerCaps(1_100), 1_100) as MediaCapsSession.RemoteResult.Accepted
        assertNull(second.reply)
    }

    @Test fun invalidRemoteCapsIsRejectedWithoutChangingState() {
        val s = session()
        s.activate(0)
        val bad = peerCaps(1_000).put("videoVersion", 3)
        val r = s.onRemote(bad, 1_000)
        assertEquals("forbidden_video_version_key", (r as MediaCapsSession.RemoteResult.Rejected).reason)
        assertEquals("bpcm", s.audioCodecForNextFrame())
        assertEquals(0, s.switchCount)
    }

    @Test fun opusOnlyAfterNegotiationAndOnlyWhenLocallyReady() {
        val s = session()
        assertEquals("bpcm", s.audioCodecForNextFrame())
        s.onRemote(peerCaps(1_000), 1_000)
        assertEquals("opus", s.audioCodecForNextFrame())
        assertEquals(1, s.switchCount)

        val notReady = session(opusReady = false)
        notReady.onRemote(peerCaps(1_000), 1_000)
        assertEquals("bpcm", notReady.audioCodecForNextFrame())
    }

    @Test fun peerDegradingToBpcmConvergesBackAndCountsOneSwitch() {
        val s = session()
        s.onRemote(peerCaps(1_000), 1_000)
        s.onRemote(peerCaps(1_200, listOf("bpcm")), 1_200)
        assertEquals("bpcm", s.audioCodecForNextFrame())
        assertEquals(2, s.switchCount)
    }

    @Test fun localOpusFailureFallsBackAndRedeclaresWithoutOpus() {
        val s = session()
        s.onRemote(peerCaps(1_000), 1_000)
        val declared = s.onLocalOpusFailure(1_100)
        assertEquals("bpcm", s.audioCodecForNextFrame())
        val codecs = declared.getJSONArray("audioCodecs")
        for (i in 0 until codecs.length()) assertTrue(codecs.getJSONObject(i).getString("codec") != "opus")
    }
}
