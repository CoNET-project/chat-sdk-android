package network.conet.chat

import network.conet.chat.nativekey.CallKeyJudgeFlow
import network.conet.chat.nativekey.CallerKeyJudge
import network.conet.chat.nativekey.Eip191Signer
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Before
import org.junit.Test

class VoiceV4R4Test {
    private val vector by lazy { JSONObject(javaClass.classLoader!!.getResource("voice-v4/vectors/lifecycle/native-bridge-r4.json")!!.readText()) }
    private val now = 1796256001000L
    private val calleeKey = ByteArray(32) { 0x22 }
    private fun sign(text: String): String? = Eip191Signer.sign(calleeKey, text.toByteArray(Charsets.UTF_8))
    private fun prepared(sample: JSONObject, role: String) = JSONObject(sample.getJSONObject(role).toString()).also { it.remove("auth"); it.remove("relay"); it.remove("relayArmor") }

    /** The accept gate needs the caller key judgement of this call to have passed; the vector's own call is seeded as a pass. */
    @Before fun seedPassVerdict() {
        val offer = vector.getJSONObject("incoming").getJSONObject("payload").getJSONObject("offer")
        CallKeyJudgeFlow.shared.settleNow(offer.getString("to"), offer.getString("callId"), offer.getString("sessionId"),
            offer.getString("from"), now + 60_000L, CallerKeyJudge.Verdict.PASS_FIRST_CONTACT)
    }

    @Test fun calleeCreatesAndAuthenticatesCompleteAccept() {
        val offer = vector.getJSONObject("incoming").getJSONObject("payload").getJSONObject("offer")
        val sample = vector.getJSONObject("acceptReady").getJSONObject("payload").getJSONObject("accept")
        val result = VoiceV4RelayTestFixtures.createAccept(offer, prepared(sample, "ev"), prepared(sample, "eV"),
            sample.getJSONObject("ev").getString("relayArmor"), sample.getJSONObject("eV").getString("relayArmor"),
            offer.getString("to"), now, offer.getLong("expiresAt") / 1000, 0L, 0L, ::sign)
        assertTrue(result.toString(), result.optBoolean("ok"))
        val accept = result.getJSONObject("accept")
        assertNull(VoiceV4RelayTestFixtures.verifyAccept(offer, accept, offer.getString("from"), now))
        assertEquals(vector.getJSONObject("acceptReady").getJSONObject("payload").getString("offerSigSha256"),
            result.getString("offerSigSha256"))
        assertEquals(emptySet<String>(),
            accept.keys().asSequence().filter { it.endsWith("_pay") }.toSet())
        assertFalse(accept.has("payer"))
        assertFalse(accept.has("relay"))
    }

    @Test fun acceptSignerAndChannelFailuresAreExplicit() {
        val offer = vector.getJSONObject("incoming").getJSONObject("payload").getJSONObject("offer")
        val sample = vector.getJSONObject("acceptReady").getJSONObject("payload").getJSONObject("accept")
        fun create(ev: JSONObject = prepared(sample, "ev"), signer: (String) -> String? = ::sign) =
            VoiceV4RelayTestFixtures.createAccept(offer, ev, prepared(sample, "eV"),
                sample.getJSONObject("ev").getString("relayArmor"), sample.getJSONObject("eV").getString("relayArmor"),
                offer.getString("to"), now, offer.getLong("expiresAt") / 1000, 1000, 60, signer)
        assertEquals("sign_failed", create(signer = { null }).getString("error"))
        assertEquals("signature", create(signer = { Eip191Signer.sign(ByteArray(32) { 0x11 }, it.toByteArray()) }).getString("error"))
        assertEquals("channel_sid", create(ev = prepared(sample, "ev").put("sid", offer.getString("callId"))).getString("error"))
    }

    @Test fun r4BridgeWireNegativeMutationsDoNotAdmit() {
        val outgoing = vector.getJSONObject("outgoing").getJSONObject("payload")
        val offer = outgoing.getJSONObject("offer")
        val accept = vector.getJSONObject("acceptReady").getJSONObject("payload").getJSONObject("accept")
        assertEquals("offer_mismatch", VoiceV4RelayTestFixtures.verifyReceivedAccept(offer,
            JSONObject(offer.toString()).put("sig", "0x" + "0".repeat(130)), accept, offer.getString("from"), now))
        assertNull(VoiceV4RelayTestFixtures.verifyReceivedAccept(offer, JSONObject(offer.toString()), accept, offer.getString("from"), now))
        assertEquals("account", VoiceV4RelayTestFixtures.verifyReceivedAccept(offer, offer, accept, offer.getString("to"), now))
        assertNotNull(VoiceV4RelayTestFixtures.verifyAccept(offer, JSONObject(accept.toString()).apply { put("eV_pay", JSONObject().put("role", "eV")) }, offer.getString("from"), now))
        assertNotNull(VoiceV4RelayTestFixtures.verifyAccept(offer, JSONObject(accept.toString()).apply {
            getJSONObject("ev").put("relayArmor", offer.getJSONObject("cv").getString("relayArmor"))
        }, offer.getString("from"), now))
        assertFalse(VoiceV4RelayTestFixtures.matchesOutgoing(JSONObject(outgoing.toString()).apply { remove("offer") }, offer, offer.getString("from"), now))
        assertFalse(VoiceV4RelayTestFixtures.matchesOutgoing(JSONObject(outgoing.toString()).apply { remove("prepareId") }, offer, offer.getString("from"), now))
        assertFalse(VoiceV4RelayTestFixtures.matchesOutgoing(JSONObject(outgoing.toString()).put("peerAddress", offer.getString("from")), offer, offer.getString("from"), now))
        val incoming = vector.getJSONObject("incoming").getJSONObject("payload")
        assertFalse(VoiceV4RelayTestFixtures.matchesIncoming(JSONObject(incoming.toString()).put("proto", 3), offer, offer.getString("to"), now))
        assertTrue(VoiceV4RelayTestFixtures.matchesOutgoing(outgoing, offer, offer.getString("from"), now))
        assertTrue(VoiceV4RelayTestFixtures.matchesIncoming(incoming, offer, offer.getString("to"), now))
    }

    @Test fun generationGateBindsNativeIdentityCheck() {
        val payload = JSONObject(vector.getJSONObject("unlock").getJSONObject("payload").toString())
        val gate = VoiceV4GenerationGate(payload.getString("eoa"), payload.getString("callId"), payload.getString("sessionId"))
        assertTrue(gate.bindRequest(21, "nativeIdentityCheck"))
        assertTrue(gate.acceptAck(JSONObject().put("type", "ack").put("reqId", 21).put("generation", gate.generation).put("ok", true), "nativeIdentityCheck"))
    }

    @Test fun generationGateRefusesCommandsOutsideAllowSet() {
        val payload = JSONObject(vector.getJSONObject("unlock").getJSONObject("payload").toString())
        val gate = VoiceV4GenerationGate(payload.getString("eoa"), payload.getString("callId"), payload.getString("sessionId"))
        assertFalse(gate.bindRequest(31, "passcodeUnlock"))
        assertFalse(gate.bindRequest(32, "someUnknownCommand"))
        assertFalse(gate.bindRequest(33, ""))
    }

    @Test fun generationGateRejectsReusedRequestAndOldTerminal() {
        val payload = JSONObject(vector.getJSONObject("unlock").getJSONObject("payload").toString())
        val gate = VoiceV4GenerationGate(payload.getString("eoa"), payload.getString("callId"), payload.getString("sessionId"))
        val first = gate.generation
        payload.put("generation", first)
        assertTrue(gate.matches(payload))
        assertTrue(gate.matchesLiveUnlock(payload, now, now + 10_000))
        assertFalse(gate.matchesLiveUnlock(JSONObject(payload.toString()).put("remainingMs", 0), now, now + 10_000))
        assertFalse(gate.matchesLiveUnlock(payload, now + 10_000, now + 10_000))
        assertTrue(gate.bindRequest(11, "voiceV4ResumeAnswer"))
        assertFalse(gate.bindRequest(11, "voiceV4MarkAnswered"))
        assertFalse(gate.acceptAck(JSONObject().put("type", "ack").put("reqId", 11).put("generation", "0".repeat(32)).put("ok", true), "voiceV4ResumeAnswer"))
        assertEquals(first, gate.ack(11, JSONObject().put("unlocked", true)).getString("generation"))
        assertTrue(gate.acceptAck(JSONObject().put("type", "ack").put("reqId", 11).put("generation", first).put("ok", true), "voiceV4ResumeAnswer"))
        assertFalse(gate.acceptAck(JSONObject().put("type", "ack").put("reqId", 11).put("generation", first).put("ok", true), "voiceV4ResumeAnswer"))
        gate.rotate()
        assertNotEquals(first, gate.generation)
        assertFalse(gate.matches(JSONObject(payload.toString()).put("generation", first)))
        assertFalse(gate.terminalOnce(first))
        assertTrue(gate.terminalOnce(gate.generation))
        assertFalse(gate.terminalOnce(gate.generation))
    }
}
