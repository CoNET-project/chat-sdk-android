package network.conet.chat.media

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class MediaCapsNegotiationVectorTest {
    private fun cases(): JSONArray =
        JSONObject(javaClass.classLoader!!.getResource("voice-v4/vectors/media/media-caps-negotiation.json")!!.readText())
            .getJSONArray("cases")

    private fun codecs(arr: JSONArray?): List<String> {
        if (arr == null) return emptyList()
        return (0 until arr.length()).map { arr.getJSONObject(it).getString("codec") }
    }

    private fun localOf(o: JSONObject): MediaCaps.Local = MediaCaps.Local.androidDefault().copy(
        audio = codecs(o.optJSONArray("audioCodecs")),
        video = codecs(o.optJSONArray("videoCodecs")),
        videoVersion = o.optInt("video", 3),
        videoMaxFrag = o.optInt("videoMaxFrag", 4),
        videoMaxEdge = o.optInt("videoMaxEdge", 480),
    )

    private fun nullableString(o: JSONObject, key: String): String? = if (o.isNull(key)) null else o.getString(key)

    @Test fun everyDirectNegotiationCaseMatchesTheLockedResult() {
        val all = cases()
        var checked = 0
        for (i in 0 until all.length()) {
            val c = all.getJSONObject(i)
            if (!c.has("local") || c.has("steps")) continue
            val expected = c.optJSONObject("expect") ?: continue
            val remote = c.optJSONObject("remote")
            val got = MediaCaps.negotiate(localOf(c.getJSONObject("local")), remote)
            assertTrue("${c.getString("id")} returned null", got != null)
            got!!
            val id = c.getString("id")
            if (expected.has("audioSend")) assertEquals(id, nullableString(expected, "audioSend"), got.audioSend)
            if (expected.has("videoSend")) assertEquals(id, nullableString(expected, "videoSend"), got.videoSend)
            if (expected.has("videoMaxFrag")) assertEquals(id, expected.getInt("videoMaxFrag"), got.videoMaxFrag)
            if (expected.has("videoMaxEdge")) assertEquals(id, expected.getInt("videoMaxEdge"), got.videoMaxEdge)
            if (expected.has("transitional")) assertEquals(id, expected.getBoolean("transitional"), got.transitional)
            checked++
        }
        assertTrue("checked $checked", checked >= 10)
    }
}
