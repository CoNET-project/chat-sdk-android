package network.conet.chat

import network.conet.chat.nativekey.CallKeyJudgeFlow
import network.conet.chat.nativekey.CallerKeyJudge
import network.conet.chat.nativekey.Eip191Signer
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Verifies r7 wire closed sets (relayArmor on offer cv/cV and accept ev/eV, removal of legacy
 * relay and accept *_pay fields), nine-line accept canonical, relayArmorSha256 channel digest,
 * local payCanonical retention, and voice_channel_ready_v3 relay keyID consistency.
 */
class VoiceV4R7ClosedSetCanonicalTest {

    private val loader = requireNotNull(javaClass.classLoader)

    private fun readJson(relPath: String): JSONObject =
        JSONObject(requireNotNull(loader.getResourceAsStream("voice-v4/$relPath")).use { it.readBytes().toString(Charsets.UTF_8) })

    private fun prepared(sampleAccept: JSONObject, role: String): JSONObject =
        JSONObject().apply {
            val c = sampleAccept.getJSONObject(role)
            for (k in listOf("sid", "key", "wk", "temp", "tempPgpFpr", "tempPgpArmor")) {
                if (c.has(k)) put(k, c.get(k))
            }
        }

    private fun signWithCallee(text: String): String? =
        Eip191Signer.sign(ByteArray(32) { 0x22 }, text.toByteArray(Charsets.UTF_8))

    @Test
    fun offerAndAcceptEnforceR7ClosedSetsAndCanonical() {
        val wire = readJson("vectors/wire/offer-accept.json")
        val canonical = readJson("vectors/crypto/canonical.json")
        val offer = wire.getJSONObject("offer")
        val accept = wire.getJSONObject("accept")
        val callee = offer.getString("to")
        val caller = offer.getString("from")
        val now = offer.getLong("createdAt") + 1_000L

        assertNull(VoiceV4RelayTestFixtures.verifyOffer(offer, callee, now))
        assertTrue(VoiceV4Wire.acceptShape(accept, caller, now))
        assertNull(VoiceV4RelayTestFixtures.verifyAccept(offer, accept, caller, now))

        assertEquals(canonical.getJSONObject("offer").getString("chansDigest"),
            VoiceV4Wire.channelsDigest(listOf("cv" to offer.getJSONObject("cv"), "cV" to offer.getJSONObject("cV"))))
        assertEquals(canonical.getJSONObject("offer").getString("canonical"), VoiceV4Wire.offerCanonical(offer))

        val acceptCanon = VoiceV4Wire.acceptCanonical(offer, accept)
        assertEquals(canonical.getJSONObject("accept").getString("canonical"), acceptCanon)
        assertEquals(9, acceptCanon.lines().size)
        assertTrue(acceptCanon.startsWith("CoNET voice_call_accept_v4\n"))
        assertFalse(acceptCanon.contains("payDigest:"))
        assertEquals(canonical.getJSONObject("accept").getString("chansDigest"),
            VoiceV4Wire.channelsDigest(listOf("ev" to accept.getJSONObject("ev"), "eV" to accept.getJSONObject("eV"))))

        // Missing relayArmor or extra legacy relay key must fail closed-set validation before signature check.
        for (role in listOf("cv", "cV")) {
            val missing = JSONObject(offer.toString()).apply { getJSONObject(role).remove("relayArmor") }
            assertEquals("channel", VoiceV4RelayTestFixtures.verifyOffer(missing, callee, now))
            val legacy = JSONObject(offer.toString()).apply { getJSONObject(role).put("relay", "TESTNODE1") }
            assertEquals("channel", VoiceV4RelayTestFixtures.verifyOffer(legacy, callee, now))
        }
        for (role in listOf("ev", "eV")) {
            val missing = JSONObject(accept.toString()).apply { getJSONObject(role).remove("relayArmor") }
            assertFalse(VoiceV4Wire.acceptShape(missing, caller, now))
            assertNotNull(VoiceV4RelayTestFixtures.verifyAccept(offer, missing, caller, now))
            val legacy = JSONObject(accept.toString()).apply { getJSONObject(role).put("relay", "TESTNODE1") }
            assertFalse(VoiceV4Wire.acceptShape(legacy, caller, now))
            assertNotNull(VoiceV4RelayTestFixtures.verifyAccept(offer, legacy, caller, now))
        }

        // Top-level *_pay keys in accept must be refused.
        val listenPay = readJson("vectors/wire/listen-pay.json").getJSONObject("listen")
        for (role in listOf("cv", "cV", "ev", "eV")) {
            val pay = listenPay.getJSONObject(role).getJSONObject("command").getJSONObject("pay")
            val withPay = JSONObject(accept.toString()).put("${role}_pay", pay)
            assertFalse(VoiceV4Wire.acceptShape(withPay, caller, now))
            assertNotNull(VoiceV4RelayTestFixtures.verifyAccept(offer, withPay, caller, now))
        }

        // Pre-r7 ten-line accept canonical signature (with payDigest) must not recover callee under 9-line canonical.
        val negs = wire.getJSONArray("negative")
        val oldCanonCase = (0 until negs.length()).map { negs.getJSONObject(it) }
            .first { it.getString("id") == "accept-canonical-with-paydigest-line" }
        assertNotEquals(
            callee,
            VoiceV4Wire.recover(acceptCanon, oldCanonCase.getString("sig")),
        )
    }

    @Test
    fun acceptFactoryProducesPayFreeAcceptWithRelayArmor() {
        val wire = readJson("vectors/wire/offer-accept.json")
        val relayFixtures = readJson("fixtures/test-only-relay-pgp.json").getJSONArray("keys")
        val armorByRole = (0 until relayFixtures.length()).associate {
            val obj = relayFixtures.getJSONObject(it)
            obj.getString("role") to obj.getString("publicKey")
        }
        val offer = wire.getJSONObject("offer")
        val sampleAccept = wire.getJSONObject("accept")
        val now = offer.getLong("createdAt") + 1_000L
        CallKeyJudgeFlow.shared.settleNow(
            offer.getString("to"),
            offer.getString("callId"),
            offer.getString("sessionId"),
            offer.getString("from"),
            offer.getLong("expiresAt"),
            CallerKeyJudge.Verdict.PASS_SAME,
        )

        val res = VoiceV4RelayTestFixtures.createAccept(
            offer,
            prepared(sampleAccept, "ev"),
            prepared(sampleAccept, "eV"),
            armorByRole.getValue("ev"),
            armorByRole.getValue("eV"),
            offer.getString("to"),
            now,
            0L,
            0L,
            0L,
            ::signWithCallee,
        )
        assertTrue("create failed: $res", res.optBoolean("ok", false))
        val created = res.getJSONObject("accept")
        for (role in listOf("cv", "cV", "ev", "eV")) {
            assertFalse("${role}_pay must be absent", created.has("${role}_pay"))
        }
        for (role in listOf("ev", "eV")) {
            val ch = created.getJSONObject(role)
            assertFalse("$role.relay must be absent", ch.has("relay"))
            assertEquals(armorByRole.getValue(role), ch.getString("relayArmor"))
        }
        assertTrue(VoiceV4Wire.acceptShape(created, offer.getString("from"), now))
        assertNull(VoiceV4RelayTestFixtures.verifyAccept(offer, created, offer.getString("from"), now))
    }

    @Test
    fun listenPayCanonicalAndReadyRelayConsistencyMatchVectors() {
        val listenPay = readJson("vectors/wire/listen-pay.json").getJSONObject("listen")
        for (role in listOf("cv", "cV", "ev", "eV")) {
            val entry = listenPay.getJSONObject(role)
            val pay = entry.getJSONObject("command").getJSONObject("pay")
            assertEquals(entry.getString("payCanonical"), VoiceV4Wire.payCanonical(pay))
            assertEquals(entry.getString("payer"), VoiceV4Wire.recover(VoiceV4Wire.payCanonical(pay), pay.getString("sig")))
        }

        val wire = readJson("vectors/wire/offer-accept.json")
        val offer = wire.getJSONObject("offer")
        val accept = wire.getJSONObject("accept")
        val announce = readJson("vectors/wire/relay-announce.json")
        val ready = announce.getJSONObject("ready")
        val callerReady = ready.getJSONObject("caller").getJSONObject("body")
        val calleeReady = ready.getJSONObject("callee").getJSONObject("body")
        val callerVoiceId = BeamioGuardianNodeWatch.keyIdOfArmor(offer.getJSONObject("cv").getString("relayArmor"))
        val callerVideoId = BeamioGuardianNodeWatch.keyIdOfArmor(offer.getJSONObject("cV").getString("relayArmor"))
        assertTrue(VoiceV4Wire.relayIdOk(callerReady.getString("voiceRelay")))
        assertTrue(VoiceV4Wire.relayIdOk(callerReady.getString("videoRelay")))
        assertEquals(callerVoiceId, callerReady.getString("voiceRelay"))
        assertEquals(callerVideoId, callerReady.getString("videoRelay"))

        val calleeVoiceId = BeamioGuardianNodeWatch.keyIdOfArmor(accept.getJSONObject("ev").getString("relayArmor"))
        val calleeVideoId = BeamioGuardianNodeWatch.keyIdOfArmor(accept.getJSONObject("eV").getString("relayArmor"))
        assertTrue(VoiceV4Wire.relayIdOk(calleeReady.getString("voiceRelay")))
        assertTrue(VoiceV4Wire.relayIdOk(calleeReady.getString("videoRelay")))
        assertEquals(calleeVoiceId, calleeReady.getString("voiceRelay"))
        assertEquals(calleeVideoId, calleeReady.getString("videoRelay"))

        val negatives = announce.getJSONArray("negative")
        val mismatch = (0 until negatives.length()).map { negatives.getJSONObject(it) }
            .first { it.getString("id") == "ready-relay-mismatch-announced" }
            .getJSONObject("frame").getJSONObject("body")
        assertNotEquals(callerVoiceId, mismatch.getString("voiceRelay"))
    }
}
