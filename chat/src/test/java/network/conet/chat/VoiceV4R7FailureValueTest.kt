package network.conet.chat

import network.conet.chat.nativekey.Eip191Signer
import network.conet.chat.nativekey.VoiceOfferDecrypt
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test

/**
 * Verifies the unified relay public key failure value ("relay_key_check_failed") across offer and accept
 * public verification results, the silent-drop boundary for closed-set/signature errors,
 * storage-root refusal on empty eth_getProof, and listen-pay re-sign canonical vectors.
 */
class VoiceV4R7FailureValueTest {
    @get:Rule

    private val loader = requireNotNull(javaClass.classLoader)

    private fun readJson(relPath: String): JSONObject =
        JSONObject(requireNotNull(loader.getResourceAsStream("voice-v4/$relPath")).use { it.readBytes().toString(Charsets.UTF_8) })

    private val offerAccept by lazy { readJson("vectors/wire/offer-accept.json") }
    private val relayAnnounce by lazy { readJson("vectors/wire/relay-announce.json") }
    private val infraTable by lazy { readJson("vectors/wire/infra-node-table.json") }
    private val listenPay by lazy { readJson("vectors/wire/listen-pay.json") }

    private fun wrapOk(offer: JSONObject, outerSignerKey: ByteArray = ByteArray(32) { 0x11 }, outerFrom: String = offer.getString("from")): VoiceOfferDecrypt.Result.Ok {
        val text = offer.toString()
        val sig = Eip191Signer.sign(outerSignerKey, text.toByteArray(Charsets.UTF_8))!!
        return VoiceOfferDecrypt.Result.Ok(
            payload = text,
            callId = offer.getString("callId"),
            sessionId = offer.getString("sessionId"),
            signalJson = text,
            envelopeFrom = outerFrom,
            envelopeSignMessage = sig,
            envelopeText = text,
        )
    }

    @Test
    fun offerAndDecryptReturnUnifiedRelayKeyCheckFailedValue() {
        val offer = offerAccept.getJSONObject("offer")
        val callee = offer.getString("to")
        val now = offer.getLong("createdAt") + 1_000L
        val negs = relayAnnounce.getJSONArray("negative")

        val expectedIds = listOf(
            "relayArmor-not-pgp",
            "relayArmor-private-key-block",
            "relayArmor-two-keys",
            "relayArmor-no-encryption-subkey",
            "relayArmor-oversize",
            "relayArmor-equals-own-mailbox",
            "relayArmor-equals-peer-mailbox",
        )
        for (id in expectedIds) {
            val neg = (0 until negs.length()).map { negs.getJSONObject(it) }.first { it.getString("id") == id }
            val mutated = JSONObject(offer.toString()).apply {
                getJSONObject("cv").put("relayArmor", neg.getString("mutatedRelayArmor"))
                put("sig", neg.getString("resignedSig"))
            }
            assertEquals("$id wire offer", "relay_key_check_failed", VoiceV4RelayTestFixtures.verifyOffer(mutated, callee, now))
            val vr = network.conet.chat.VoiceV4RelayTestFixtures.verifyOfferDecrypt(wrapOk(mutated), callee, now)
            assertTrue("$id decrypt result", vr is VoiceOfferDecrypt.V4Result.Fail)
            assertEquals("$id decrypt code", "relay_key_check_failed", (vr as VoiceOfferDecrypt.V4Result.Fail).code)
        }

        val notInfra = (0 until negs.length()).map { negs.getJSONObject(it) }.first { it.getString("id") == "relayArmor-not-in-node-table" }
        val offerNotInfra = JSONObject(offer.toString()).apply {
            getJSONObject("cv").put("relayArmor", notInfra.getString("mutatedRelayArmor"))
            put("sig", notInfra.getJSONObject("offer").getString("resignedSig"))
        }
        assertEquals("relay_key_check_failed", VoiceV4RelayTestFixtures.verifyOffer(offerNotInfra, callee, now))
        val vrNotInfra = network.conet.chat.VoiceV4RelayTestFixtures.verifyOfferDecrypt(wrapOk(offerNotInfra), callee, now) as VoiceOfferDecrypt.V4Result.Fail
        assertEquals("relay_key_check_failed", vrNotInfra.code)

        // Video channel cV symmetry when re-signed with an unregistered key.
        val cVNotInfra = JSONObject(offer.toString()).apply {
            getJSONObject("cV").put("relayArmor", notInfra.getString("mutatedRelayArmor"))
            put("sig", Eip191Signer.sign(ByteArray(32) { 0x11 }, VoiceV4Wire.offerCanonical(this).toByteArray(Charsets.UTF_8))!!)
        }
        assertEquals("relay_key_check_failed", VoiceV4RelayTestFixtures.verifyOffer(cVNotInfra, callee, now))

        // Closed-set / signature failures keep INVALID_V4_OFFER on decryptVerifiedV4Offer (never relay_key_check_failed).
        val legacy = JSONObject(offer.toString()).apply { getJSONObject("cv").put("relay", "TESTNODE1") }
        assertNotEquals("relay_key_check_failed", VoiceV4RelayTestFixtures.verifyOffer(legacy, callee, now))
        val vrLegacy = network.conet.chat.VoiceV4RelayTestFixtures.verifyOfferDecrypt(wrapOk(legacy), callee, now) as VoiceOfferDecrypt.V4Result.Fail
        assertEquals(VoiceOfferDecrypt.INVALID_V4_OFFER, vrLegacy.code)

        val forgedOuter = network.conet.chat.VoiceV4RelayTestFixtures.verifyOfferDecrypt(wrapOk(offer, ByteArray(32) { 0x33 }, callee), callee, now) as VoiceOfferDecrypt.V4Result.Fail
        assertEquals(VoiceOfferDecrypt.INVALID_V4_OFFER, forgedOuter.code)
    }

    @Test
    fun acceptAndVerifyReceivedReturnUnifiedRelayKeyCheckFailedValue() {
        val offer = offerAccept.getJSONObject("offer")
        val accept = offerAccept.getJSONObject("accept")
        val caller = offer.getString("from")
        val now = offer.getLong("createdAt") + 1_000L
        val negs = relayAnnounce.getJSONArray("negative")

        val acceptIds = listOf(
            "accept-relayArmor-not-pgp",
            "accept-relayArmor-private-key-block",
            "accept-relayArmor-two-keys",
            "accept-relayArmor-no-encryption-subkey",
            "accept-relayArmor-oversize",
            "accept-relayArmor-equals-own-mailbox",
            "accept-relayArmor-equals-peer-mailbox",
            "accept-eV-relayArmor-not-pgp",
        )
        for (id in acceptIds) {
            val neg = (0 until negs.length()).map { negs.getJSONObject(it) }.first { it.getString("id") == id }
            val targetRole = if (id == "accept-eV-relayArmor-not-pgp") "eV" else "ev"
            val mutated = JSONObject(accept.toString()).apply {
                getJSONObject(targetRole).put("relayArmor", neg.getString("mutatedRelayArmor"))
                put("sig", neg.getString("resignedSig"))
            }
            assertEquals("$id verifyAccept", "relay_key_check_failed", VoiceV4RelayTestFixtures.verifyAccept(offer, mutated, caller, now))
            assertEquals(
                "$id verifyReceived",
                "relay_key_check_failed",
                VoiceV4AcceptFactory.verifyReceived(offer, JSONObject(offer.toString()), mutated, caller, now),
            )
        }

        val notInfra = (0 until negs.length()).map { negs.getJSONObject(it) }.first { it.getString("id") == "relayArmor-not-in-node-table" }
        val acceptNotInfra = JSONObject(accept.toString()).apply {
            getJSONObject("ev").put("relayArmor", notInfra.getString("mutatedRelayArmor"))
            put("sig", notInfra.getJSONObject("accept").getString("resignedSig"))
        }
        assertEquals("relay_key_check_failed", VoiceV4RelayTestFixtures.verifyAccept(offer, acceptNotInfra, caller, now))
        assertEquals("relay_key_check_failed", VoiceV4AcceptFactory.verifyReceived(offer, JSONObject(offer.toString()), acceptNotInfra, caller, now))

        // Closed-set / signature / old canonical accept errors remain distinct from relay_key_check_failed.
        val missingEv = JSONObject(accept.toString()).apply { getJSONObject("ev").remove("relayArmor") }
        val errMissing = VoiceV4RelayTestFixtures.verifyAccept(offer, missingEv, caller, now)
        assertNotNull(errMissing)
        assertNotEquals("relay_key_check_failed", errMissing)

        val tamperedSig = JSONObject(accept.toString()).apply {
            getJSONObject("ev").put("relayArmor", accept.getJSONObject("eV").getString("relayArmor"))
        }
        assertEquals("signature", VoiceV4RelayTestFixtures.verifyAccept(offer, tamperedSig, caller, now))
    }

    @Test
    fun storageRootEmptyIsRefusedAndListenPayResignCanonicalMatches() {
        assertFalse(BeamioGuardianNodeWatch.rootsAgree(1234L, ""))

        val relistenPos = listenPay.getJSONObject("longCallRelisten").getJSONObject("positive")
        for (role in listOf("cv", "cV", "ev", "eV")) {
            val entry = relistenPos.getJSONObject(role)
            val pay = entry.getJSONObject("command").getJSONObject("pay")
            assertTrue(entry.getBoolean("notAfterLaterThanOfferExpiry"))
            val text = VoiceV4Wire.payCanonical(pay)
            assertEquals(entry.getString("payer"), VoiceV4Wire.recover(text, pay.getString("sig")))
        }
        val boundary = listenPay.getJSONObject("longCallRelisten").getJSONObject("boundary48h")
        val boundaryPay = boundary.getJSONObject("command").getJSONObject("pay")
        assertEquals(boundaryPay.getString("payer"), VoiceV4Wire.recover(VoiceV4Wire.payCanonical(boundaryPay), boundaryPay.getString("sig")))
    }
}
