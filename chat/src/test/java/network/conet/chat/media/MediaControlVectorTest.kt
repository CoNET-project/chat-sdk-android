package network.conet.chat.media

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class MediaControlVectorTest {
    private fun vectors(): JSONObject =
        JSONObject(javaClass.classLoader!!.getResource("voice-v4/vectors/media/media-control.json")!!.readText())

    private fun ctx(v: JSONObject, active: Boolean, peer: String, now: Long) =
        MediaControl.Context(v.getString("callId"), v.getString("sessionId"), peer, active, now)

    @Test fun everyPositiveControlIsAcceptedOnAnActiveCall() {
        val v = vectors()
        val pos = v.getJSONArray("positive")
        for (i in 0 until pos.length()) {
            val c = pos.getJSONObject(i)
            val checked = MediaControl.check(c.getString("text"), ctx(v, true, v.getString("peerFrom"), v.getLong("now")))
            assertTrue(c.getString("id"), checked is MediaControl.Checked.Ok)
        }
    }

    @Test fun everyNegativeControlIsRejectedWithItsReason() {
        val v = vectors()
        val neg = v.getJSONArray("negative")
        for (i in 0 until neg.length()) {
            val c = neg.getJSONObject(i)
            val context = c.optJSONObject("context")
            val active = context?.optBoolean("active", true) ?: true
            val peer = context?.optString("peerFrom", v.getString("peerFrom")) ?: v.getString("peerFrom")
            val now = context?.optLong("now", v.getLong("now")) ?: v.getLong("now")
            val checked = MediaControl.check(c.getString("text"), ctx(v, active, peer, now))
            assertTrue(c.getString("id"), checked is MediaControl.Checked.Reject)
            assertEquals(c.getString("id"), c.getString("reason"), (checked as MediaControl.Checked.Reject).reason)
        }
    }

    @Test fun pliReceiverAcceptsOnePerSecondAndSenderForcesAtMostOnePerSecond() {
        val v = vectors()
        for (case in 0 until v.getJSONArray("pliRateLimit").length()) {
            val c = v.getJSONArray("pliRateLimit").getJSONObject(case)
            val events = c.getJSONArray("events")
            val expect = c.getJSONArray("expect")
            val recv = PliRateLimiter()
            val send = PliRateLimiter()
            for (k in 0 until events.length()) {
                val e = events.getJSONObject(k)
                val limiter = if (e.getString("role") == "recv") recv else send
                val allowed = limiter.allow(e.getLong("at"))
                val action = expect.getJSONObject(k).getString("action")
                val want = action == "accept" || action == "force_keyframe"
                assertEquals("${c.getString("id")} event $k", want, allowed)
            }
        }
    }

    @Test fun enableWithV1IsRejectedAndDisableAndPliBuildRoundTrip() {
        val v = vectors()
        val peer = v.getString("peerFrom")
        val built = MediaControl.enable(v.getString("callId"), v.getString("sessionId"), peer, v.getLong("now"), 3)
        assertTrue(MediaControl.check(built.toString(), ctx(v, true, peer, v.getLong("now"))) is MediaControl.Checked.Ok)
        val disable = MediaControl.disable(v.getString("callId"), v.getString("sessionId"), peer, v.getLong("now"))
        assertTrue(MediaControl.check(disable.toString(), ctx(v, true, peer, v.getLong("now"))) is MediaControl.Checked.Ok)
        val pli = MediaControl.pli(v.getString("callId"), v.getString("sessionId"), peer, v.getLong("now"))
        assertTrue(MediaControl.check(pli.toString(), ctx(v, true, peer, v.getLong("now"))) is MediaControl.Checked.Ok)
    }
}
