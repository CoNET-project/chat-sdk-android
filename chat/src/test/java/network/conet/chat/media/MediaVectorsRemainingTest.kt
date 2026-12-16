package network.conet.chat.media

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** The four vector groups the first round did not drive: degraded steps, burst schedule, 4-fragment keyframe, heuristic. */
class MediaVectorsRemainingTest {
    private fun resource(name: String): JSONObject =
        JSONObject(javaClass.classLoader!!.getResource("voice-v4/vectors/media/$name")!!.readText())

    private fun codecs(arr: JSONArray?): List<String> =
        if (arr == null) emptyList() else (0 until arr.length()).map { arr.getJSONObject(it).getString("codec") }

    private fun localOf(o: JSONObject): MediaCaps.Local = MediaCaps.Local.androidDefault().copy(
        audio = codecs(o.optJSONArray("audioCodecs")),
        video = codecs(o.optJSONArray("videoCodecs")),
        videoVersion = o.optInt("video", 3),
        videoMaxFrag = o.optInt("videoMaxFrag", 4),
        videoMaxEdge = o.optInt("videoMaxEdge", 480),
    )

    private fun nullable(o: JSONObject, key: String): String? = if (o.isNull(key)) null else o.getString(key)

    private fun bytes(hex: String): ByteArray = ByteArray(hex.length / 2) { hex.substring(2 * it, 2 * it + 2).toInt(16).toByte() }

    @Test fun degradedRemoteRemovingH264StepsMatchTheLockedSequence() {
        val case = (0 until resource("media-caps-negotiation.json").getJSONArray("cases").length())
            .map { resource("media-caps-negotiation.json").getJSONArray("cases").getJSONObject(it) }
            .first { it.getString("id") == "remote-degraded-remove-h264" }
        val steps = case.getJSONArray("steps")
        assertEquals(2, steps.length())
        for (i in 0 until steps.length()) {
            val s = steps.getJSONObject(i)
            val got = MediaCaps.negotiate(localOf(s.getJSONObject("local")), s.optJSONObject("remote"))
            assertNotNull("step $i", got)
            val exp = s.getJSONObject("expect")
            if (exp.has("audioSend")) assertEquals("step $i audio", nullable(exp, "audioSend"), got!!.audioSend)
            if (exp.has("videoSend")) assertEquals("step $i video", nullable(exp, "videoSend"), got!!.videoSend)
        }
    }

    @Test fun burstScheduleFollowsOffsetsAndFirstValidRemoteGetsOneImmediateReply() {
        val case = resource("media-caps-negotiation.json").getJSONArray("cases").let { arr ->
            (0 until arr.length()).map { arr.getJSONObject(it) }.first { it.getString("id") == "caps-burst-schedule" }
        }
        val expectSchedule = case.getJSONObject("expect").getJSONArray("schedule")
        val callId = "a".repeat(32)
        val sessionId = "b".repeat(32)
        val me = "0x" + "2".repeat(40)
        val peer = "0x" + "1".repeat(40)
        val session = MediaCapsSession(callId, sessionId, me, peer, MediaCaps.Local.androidDefault(), opusReady = true)
        val t0 = 1_000_000L
        session.activate(t0)
        val fired = ArrayList<Long>()
        for (i in 0 until expectSchedule.length()) {
            val at = t0 + expectSchedule.getLong(i)
            val due = session.due(at)
            assertEquals("burst at offset ${expectSchedule.getLong(i)}", 1, due.size)
            fired.add(expectSchedule.getLong(i))
        }
        assertEquals(listOf(0L, 500L, 1500L, 4000L, 8000L), fired)
        val peerCaps = MediaCaps.build(MediaCaps.Local.androidDefault(), callId, sessionId, peer, t0)
        val first = session.onRemote(peerCaps, t0)
        assertTrue(first is MediaCapsSession.RemoteResult.Accepted)
        assertNotNull((first as MediaCapsSession.RemoteResult.Accepted).reply)
        val second = session.onRemote(MediaCaps.build(MediaCaps.Local.androidDefault(), callId, sessionId, peer, t0 + 1), t0 + 1)
        assertNull((second as MediaCapsSession.RemoteResult.Accepted).reply)
    }

    @Test fun fourFragmentKeyframeReassemblesToSpsPpsIdrAtBaselineProfile() {
        val case = resource("bv01-frames.json").getJSONArray("valid").let { arr ->
            (0 until arr.length()).map { arr.getJSONObject(it) }.first { it.getString("id") == "bv01-key-4frag-320x240" }
        }
        val frags = case.getJSONArray("fragments")
        assertEquals(4, frags.length())
        val r = Bv01Reassembler()
        var done: Bv01Reassembler.Completed? = null
        for (i in 0 until frags.length()) {
            val hex = frags.getJSONObject(i).getString("hex")
            val parsed = Bv01.parse(bytes(hex)) as Bv01.Parsed.Ok
            val step = r.offer("a".repeat(32), "caller-to-callee", 1000L + i, parsed.frame)
            if (step.completed.isNotEmpty()) done = step.completed[0]
        }
        assertNotNull(done)
        assertEquals(320, done!!.width)
        assertEquals(240, done.height)
        assertEquals(3, done.flags)
        val p = done.payload
        // Annex-B start code, then SPS NAL header 0x67, profile_idc 0x42 (66), constraints 0xE0, level 0x1E.
        assertArrayEquals(byteArrayOf(0, 0, 0, 1, 0x67, 0x42, 0xE0.toByte(), 0x1E), p.copyOfRange(0, 8))
        val firstOnly = Bv01Reassembler().offer("a".repeat(32), "caller-to-callee", 0L, (Bv01.parse(bytes(frags.getJSONObject(0).getString("hex"))) as Bv01.Parsed.Ok).frame)
        assertTrue(firstOnly.completed.isEmpty())
    }

    @Test fun mediaPlainHeuristicClassifiesMediaAndControlPayloads() {
        val heur = resource("media-control.json").getJSONArray("mediaPlainHeuristic")
        for (i in 0 until heur.length()) {
            val c = heur.getJSONObject(i)
            val kind = MediaFrameKind.classify(bytes(c.getString("hex")))
            val isMedia = kind != MediaKind.CONTROL_JSON
            assertEquals(c.getString("id"), c.getBoolean("expect"), isMedia)
        }
    }
}
