package network.conet.chat

import network.conet.chat.InboundPipelineFixtures.SENDER
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

/**
 * Runs the shared inbound-pipeline vectors through [InboundCallControl.decide]. Each case names its outcome: a refused frame, an ordinary line
 * (with its reason), or a delivered control (type, callId, sessionId, from).
 */
class InboundPipelineVectorTest {
    private val shared: JSONObject by lazy {
        JSONObject(javaClass.classLoader!!.getResource("voice-v4/vectors/wire/inbound-pipeline-shared.json")!!.readText())
    }

    @Before
    fun clearCallStage() {
        VoiceV4CallStage.clear()
    }

    @Test
    fun sharedInboundPipelineVectorsMatchTheirExpectedOutcome() {
        val bytes = javaClass.classLoader!!.getResource("voice-v4/vectors/wire/inbound-pipeline-shared.json")!!.readBytes()
        assertTrue("the vector file is ASCII only", bytes.all { it >= 0 })
        val cases = shared.getJSONArray("cases")
        assertEquals(18, cases.length())
        val mismatches = mutableListOf<String>()
        for (i in 0 until cases.length()) {
            val case = cases.getJSONObject(i)
            val id = case.getString("id")
            VoiceV4CallStage.clear()
            if (!case.isNull("retain")) {
                val r = case.getJSONObject("retain")
                VoiceV4CallStage.retain(r.getString("callId"), r.getString("sessionId"), r.getLong("expiresAt"), case.getString("localEoa"))
            }
            val outcome = InboundCallControl.decide(
                case.getString("plaintext"), case.getString("recoveredSigner"), "vector-$id", CallControlGate.ReplayGuard(),
                case.getString("localEoa"), case.getLong("nowMs"),
            )
            val expect = case.getJSONObject("expect")
            val admitted = outcome !is InboundCallControl.Outcome.Refused
            val diagnostic = when (outcome) {
                is InboundCallControl.Outcome.Refused -> outcome.code
                is InboundCallControl.Outcome.Ordinary -> outcome.reason
                is InboundCallControl.Outcome.Deliver -> "deliver"
            }
            try {
                assertEquals(id, expect.getBoolean("admitted"), admitted)
                assertEquals(id, expect.getString("diagnostic"), diagnostic)
                if (expect.isNull("deliver")) {
                    assertTrue("$id: $outcome", outcome !is InboundCallControl.Outcome.Deliver)
                } else {
                    val want = expect.getJSONObject("deliver")
                    assertTrue("$id: $outcome", outcome is InboundCallControl.Outcome.Deliver)
                    outcome as InboundCallControl.Outcome.Deliver
                    assertEquals(id, want.getString("type"), outcome.type)
                    assertEquals(id, want.getString("callId"), outcome.callId)
                    assertEquals(id, want.getString("sessionId"), outcome.sessionId)
                    assertEquals(id, SENDER, outcome.from)
                }
            } catch (e: AssertionError) {
                mismatches += e.message.orEmpty()
            }
        }
        assertTrue("vectors that do not match: ${mismatches.size}: ${mismatches.joinToString(" | ")}", mismatches.isEmpty())
    }
}
