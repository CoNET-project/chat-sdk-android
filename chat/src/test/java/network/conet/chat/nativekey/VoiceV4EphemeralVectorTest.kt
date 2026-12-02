package network.conet.chat.nativekey

import java.security.SecureRandom
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test

/** Executes the frozen ephemeral mutations against the Android implementation. */
class VoiceV4EphemeralVectorTest {
    private val sid = "11111111111111111111111111111111"

    @Test fun frozenVectorDuplicateAndForgetCases() {
        val vector = JSONObject(javaClass.classLoader!!.getResource("voice-v4/vectors/ephemeral/api.json")!!.readText())
        assertEquals(11, vector.getJSONArray("cases").length())
        VoiceEphemeral.forget(sid)
        val first = VoiceEphemeral.prepare("caller", sid, false, SecureRandom())
        assertTrue(first.toString(), first.getBoolean("ok"))
        assertEquals("", first.getJSONObject("channel").getString("tempPgpFpr"))
        assertFalse(first.getJSONObject("channel").has("tempPgpArmor"))
        val original = VoiceChannelKeys.lookup(sid)!!
        assertEquals("bad_request", VoiceEphemeral.prepare("caller", sid, false).getString("error"))
        assertArrayEquals(original, VoiceChannelKeys.lookup(sid))
        original.fill(0)
        assertTrue(VoiceEphemeral.forget(sid).getBoolean("ok"))
        assertTrue(VoiceEphemeral.forget(sid).getBoolean("ok"))
        assertEquals("unknown_sid", VoiceEphemeral.tempSig(sid, "test").getString("error"))
        assertEquals("unknown_sid", VoiceEphemeral.decryptInner(sid, "test").getString("error"))
    }

    @Test fun sameSidConcurrentPrepareHasOneWinner() {
        VoiceEphemeral.forget(sid)
        val start = CountDownLatch(1)
        val pool = Executors.newFixedThreadPool(2)
        try {
            val futures = (0..1).map { pool.submit<JSONObject> { start.await(); VoiceEphemeral.prepare("caller", sid, false) } }
            start.countDown()
            val results = futures.map { it.get() }
            assertEquals(1, results.count { it.getBoolean("ok") })
            assertEquals(1, results.count { !it.getBoolean("ok") && it.getString("error") == "bad_request" })
        } finally {
            pool.shutdownNow()
            VoiceEphemeral.forget(sid)
        }
    }

    @Test fun invalidSidAndPgpFailureNeverHoldPartialMaterial() {
        assertEquals("bad_request", VoiceEphemeral.prepare("caller", "SID-1", false).getString("error"))
        assertEquals("bad_request", VoiceEphemeral.prepare("caller", "A".repeat(32), false).getString("error"))
        VoiceEphemeral.forget(sid)
        val failed = VoiceEphemeral.prepare("caller", sid, true, SecureRandom()) { _, _ -> throw IllegalStateException("fault") }
        assertEquals("keygen_failed", failed.getString("error"))
        assertNull(VoiceChannelKeys.lookup(sid))
        assertFalse(VoiceEphemeral.holdsPgpFor(sid))
    }

    @Test fun forgetFromAnotherAccountDoesNotEraseTheCurrentSidsKey() {
        val a = "0x" + "1".repeat(40)
        val b = "0x" + "2".repeat(40)
        VoiceEphemeral.clearAll()
        assertTrue(VoiceEphemeral.prepareForAccount(a, "caller", sid, false).getBoolean("ok"))
        assertTrue(VoiceEphemeral.forgetForAccount(b, sid).getBoolean("ok"))
        assertNotNull(VoiceChannelKeys.lookup(sid))
        assertTrue(VoiceEphemeral.forgetForAccount(a, sid).getBoolean("ok"))
        assertNull(VoiceChannelKeys.lookup(sid))
    }
}
