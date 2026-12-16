package network.conet.chat.media

import org.json.JSONObject
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class Bv01VectorTest {
    private fun vectors(): JSONObject =
        JSONObject(javaClass.classLoader!!.getResource("voice-v4/vectors/media/bv01-frames.json")!!.readText())

    private fun bytes(hex: String): ByteArray = ByteArray(hex.length / 2) { hex.substring(2 * it, 2 * it + 2).toInt(16).toByte() }

    private fun hex(b: ByteArray): String = b.joinToString("") { "%02x".format(it) }

    private fun okFrame(hex: String): Bv01.Frame = when (val p = Bv01.parse(bytes(hex))) {
        is Bv01.Parsed.Ok -> p.frame
        is Bv01.Parsed.Reject -> throw AssertionError("expected accept, got ${p.reason}")
    }

    @Test fun validSinglePacketsParse() {
        val v = vectors().getJSONArray("valid")
        var checked = 0
        for (i in 0 until v.length()) {
            val c = v.getJSONObject(i)
            if (!c.has("hex")) continue
            assertTrue(c.getString("id"), okFrame(c.getString("hex")).fragData.isNotEmpty())
            checked++
        }
        assertEquals(4, checked)
    }

    @Test fun fragmentLengthAtTheLimitIsAccepted() {
        val c = vectors().getJSONArray("valid").let { arr -> (0 until arr.length()).map { arr.getJSONObject(it) }.first { it.getString("id") == "bv01-frag-over-1500-ok" } }
        val f = okFrame(c.getString("hex"))
        assertEquals(2000, f.fragData.size)
        assertEquals(Bv01.CODEC_H264, f.codec)
    }

    @Test fun everyInvalidVectorIsRejectedWithItsReason() {
        val v = vectors().getJSONArray("invalid")
        assertEquals(13, v.length())
        for (i in 0 until v.length()) {
            val c = v.getJSONObject(i)
            val p = Bv01.parse(bytes(c.getString("hex")))
            assertTrue(c.getString("id"), p is Bv01.Parsed.Reject)
            assertEquals(c.getString("id"), c.getString("reason"), (p as Bv01.Parsed.Reject).reason)
        }
    }

    @Test fun reassemblyVectorsMatchPayloadsGapsAndIncompleteIds() {
        val cases = vectors().getJSONArray("reassembly")
        for (i in 0 until cases.length()) {
            val c = cases.getJSONObject(i)
            val r = Bv01Reassembler()
            val completed = ArrayList<Bv01Reassembler.Completed>()
            val gaps = ArrayList<Bv01Reassembler.Gap>()
            val inputs = c.getJSONArray("input")
            for (j in 0 until inputs.length()) {
                val o = inputs.getJSONObject(j)
                val step = r.offer(o.getString("callId"), o.getString("direction"), o.getLong("at"), okFrame(o.getString("hex")))
                completed += step.completed
                gaps += step.gaps
            }
            val tick = r.tick(c.getLong("now"))
            completed += tick.completed
            gaps += tick.gaps

            val res = c.getJSONObject("result")
            val expCompleted = res.getJSONArray("completed")
            assertEquals(c.getString("id"), expCompleted.length(), completed.size)
            for (k in 0 until expCompleted.length()) {
                val e = expCompleted.getJSONObject(k)
                val a = completed[k]
                assertEquals(c.getString("id"), e.getLong("frameId"), a.frameId)
                assertEquals(c.getString("id"), e.getInt("codec"), a.codec)
                assertEquals(c.getString("id"), e.getInt("flags"), a.flags)
                assertEquals(c.getString("id"), e.getString("payloadHex"), hex(a.payload))
            }
            val expGaps = res.getJSONArray("gaps")
            assertEquals(c.getString("id"), expGaps.length(), gaps.size)
            for (k in 0 until expGaps.length()) {
                val e = expGaps.getJSONObject(k)
                assertEquals(c.getString("id"), e.getLong("frameId"), gaps[k].frameId)
                assertEquals(c.getString("id"), e.getString("reason"), gaps[k].reason)
                assertEquals(c.getString("id"), e.optString("detail", "").ifEmpty { null }, gaps[k].detail)
            }
            // Incomplete frames are still held: their second fragment completes each one, in order.
            val expIncomplete = res.getJSONArray("incomplete")
            val revived = ArrayList<Long>()
            for (k in 0 until expIncomplete.length()) {
                val id = expIncomplete.getLong(k)
                val own = (0 until inputs.length()).map { inputs.getJSONObject(it) }
                    .first { okFrame(it.getString("hex")).frameId == id }
                val hex = own.getString("hex").let { it.substring(0, 12) + "01" + it.substring(14) }
                val step = r.offer(own.getString("callId"), own.getString("direction"), c.getLong("now") + 1, okFrame(hex))
                revived += step.completed.map { it.frameId }
            }
            assertEquals(c.getString("id"), (0 until expIncomplete.length()).map { expIncomplete.getLong(it) }, revived)
        }
    }

    @Test fun threeFragmentKeyframeReassemblesAndPassesTheGate() {
        val keyCase = vectors().getJSONArray("valid").let { arr -> (0 until arr.length()).map { arr.getJSONObject(it) }.first { it.getString("id") == "bv01-key-3frag" } }
        val frags = keyCase.getJSONArray("fragments")
        val r = Bv01Reassembler()
        var done: Bv01Reassembler.Completed? = null
        for (i in 0 until frags.length()) {
            val step = r.offer("a".repeat(32), "caller-to-callee", 1000L + i, okFrame(frags.getJSONObject(i).getString("hex")))
            if (step.completed.isNotEmpty()) done = step.completed[0]
        }
        assertTrue(done != null)
        assertEquals(3, done!!.flags)
        assertTrue(Bv01DecodeGate().admit(done.flags))
    }

    @Test fun packetizeRoundTripsThroughParseAndReassembly() {
        val payload = ByteArray(20_000) { (it * 31 + 7).toByte() }
        val packets = Bv01.packetize(Bv01.CODEC_H264, Bv01.FLAG_KEYFRAME or Bv01.FLAG_CONFIG, 320, 240, 7L, 99L, payload, 4)!!
        assertEquals(3, packets.size)
        val r = Bv01Reassembler()
        var out: Bv01Reassembler.Completed? = null
        for ((i, p) in packets.withIndex()) {
            val step = r.offer("a".repeat(32), "caller-to-callee", 100L + i, okFrame(hex(p)))
            if (step.completed.isNotEmpty()) out = step.completed[0]
        }
        assertArrayEquals(payload, out!!.payload)
        assertEquals(Bv01.FLAG_KEYFRAME or Bv01.FLAG_CONFIG, out.flags)
    }

    @Test fun packetizeRefusesMoreThanMaxFragmentsAndNeverExceedsPacketLimit() {
        assertNull(Bv01.packetize(Bv01.CODEC_H264, 0, 640, 480, 1L, 0L, ByteArray(40_000), 4))
        val packets = Bv01.packetize(Bv01.CODEC_VP8, 0, 640, 480, 1L, 0L, ByteArray(8881), 4)!!
        assertEquals(2, packets.size)
        for (p in packets) assertTrue(p.size <= 8904)
    }

    @Test fun timeoutIsExactlyThreeHundredFiftyMillisecondsFromFirstFragment() {
        val r = Bv01Reassembler()
        val frag = okFrame(vectors().getJSONArray("reassembly").let { arr -> arr.getJSONObject(2).getJSONArray("input").getJSONObject(0).getString("hex") })
        r.offer("a".repeat(32), "caller-to-callee", 3000L, frag)
        assertTrue(r.tick(3349L).gaps.isEmpty())
        val at350 = r.tick(3350L).gaps
        assertEquals(1, at350.size)
        assertEquals("timeout_350ms", at350[0].reason)
    }

    @Test fun decodeGateRefusesKeyframeWithoutConfigAndNonKeyframeBeforeReference() {
        val gate = Bv01DecodeGate()
        assertFalse(gate.admit(0))
        assertFalse(gate.admit(Bv01.FLAG_KEYFRAME))
        assertTrue(gate.admit(Bv01.FLAG_KEYFRAME or Bv01.FLAG_CONFIG))
        assertTrue(gate.admit(0))
        gate.reset()
        assertFalse(gate.admit(0))
    }
}
