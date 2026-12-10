package network.conet.chat

import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.util.Base64

/**
 * Verifies relay public key format checks, mailbox exclusion, and infrastructure node-table
 * verification wired into offer and accept verification.
 */
class VoiceV4R7RelayCheckTest {
    private val loader = requireNotNull(javaClass.classLoader)

    private fun readJson(relPath: String): JSONObject =
        JSONObject(requireNotNull(loader.getResourceAsStream("voice-v4/$relPath")).use { it.readBytes().toString(Charsets.UTF_8) })

    private val offerAccept by lazy { readJson("vectors/wire/offer-accept.json") }
    private val relayAnnounce by lazy { readJson("vectors/wire/relay-announce.json") }
    private val infraTable by lazy { readJson("vectors/wire/infra-node-table.json") }
    private val relayPgp by lazy { readJson("fixtures/test-only-relay-pgp.json") }

    private fun infraNodes(): List<BeamioChatPgpStore.SiNode> {
        val rows = infraTable.getJSONArray("rows")
        return (0 until rows.length()).map { i ->
            val r = rows.getJSONObject(i).getJSONObject("row")
            val armor = String(Base64.getDecoder().decode(r.getString("PGP")), Charsets.UTF_8)
            BeamioChatPgpStore.SiNode(
                ip = r.getString("ip_addr"),
                domain = r.getString("PGPKey"),
                region = r.getString("region"),
                armoredPublicKey = armor,
            )
        }
    }

    private fun mailboxKeyIds(): Set<String> {
        val mb = relayPgp.getJSONArray("mailbox")
        return (0 until mb.length()).map { mb.getJSONObject(it).getString("keyID").uppercase() }.toSet()
    }

    @Before
    fun installFixtures() {
        BeamioGuardianNodeWatch.relayNodeLoader = { infraNodes() }
        BeamioGuardianNodeWatch.relayRefreshOnce = {}
        BeamioGuardianNodeWatch.mailboxKeyLoader = { _, _ -> mailboxKeyIds() }
    }

    @After
    fun clearFixtures() {
        BeamioGuardianNodeWatch.relayNodeLoader = null
        BeamioGuardianNodeWatch.relayRefreshOnce = null
        BeamioGuardianNodeWatch.mailboxKeyLoader = null
    }

    @Test
    fun keyIdOfArmorRejectsMalformedPrivateMultiNoEncAndOversizeBlocks() {
        val keys = relayPgp.getJSONArray("keys")
        for (i in 0 until keys.length()) {
            val k = keys.getJSONObject(i)
            assertEquals(k.getString("role"), k.getString("keyID"), BeamioGuardianNodeWatch.keyIdOfArmor(k.getString("publicKey")))
        }
        val negs = relayAnnounce.getJSONArray("negative")
        for (id in listOf(
                "relayArmor-not-pgp",
                "relayArmor-private-key-block",
                "relayArmor-two-keys",
                "relayArmor-no-encryption-subkey",
                "relayArmor-oversize",
            )) {
            val neg = (0 until negs.length()).map { negs.getJSONObject(it) }.first { it.getString("id") == id }
            assertNull("$id must be rejected by keyIdOfArmor", BeamioGuardianNodeWatch.keyIdOfArmor(neg.getString("mutatedRelayArmor")))
        }
    }

    @Test
    fun failClosedWhenNoContextOrNodesConfigured() {
        clearFixtures()
        val offer = offerAccept.getJSONObject("offer")
        val accept = offerAccept.getJSONObject("accept")
        val now = offer.getLong("createdAt") + 1_000L
        assertFalse(BeamioGuardianNodeWatch.verifyRelayArmorForCall(offer.getJSONObject("cv").getString("relayArmor"), offer.getString("to"), offer.getString("from")))
        assertNotNull(VoiceV4Wire.verifyOffer(offer, offer.getString("to"), now))
        assertNotNull(VoiceV4Wire.verifyAccept(offer, accept, offer.getString("from"), now))
    }

    @Test
    fun offerVerificationEnforcesRelayFormatMailboxExclusionAndInfraTable() {
        val offer = offerAccept.getJSONObject("offer")
        val callee = offer.getString("to")
        val now = offer.getLong("createdAt") + 1_000L
        assertNull(VoiceV4Wire.verifyOffer(offer, callee, now))

        val silentErrors = setOf("shape", "channel", "signature")
        val negs = relayAnnounce.getJSONArray("negative")
        for (i in 0 until negs.length()) {
            val neg = negs.getJSONObject(i)
            val id = neg.getString("id")
            if (id in listOf(
                    "relayArmor-not-pgp",
                    "relayArmor-private-key-block",
                    "relayArmor-two-keys",
                    "relayArmor-no-encryption-subkey",
                    "relayArmor-oversize",
                    "relayArmor-equals-own-mailbox",
                    "relayArmor-equals-peer-mailbox",
                )) {
                val mutated = JSONObject(offer.toString()).apply {
                    getJSONObject("cv").put("relayArmor", neg.getString("mutatedRelayArmor"))
                    put("sig", neg.getString("resignedSig"))
                }
                val err = VoiceV4Wire.verifyOffer(mutated, callee, now)
                assertNotNull("$id must fail offer verification", err)
                assertFalse("$id must not fall into silent drop error ($err)", err in silentErrors)
            } else if (id == "relayArmor-not-in-node-table") {
                val offerMeta = neg.getJSONObject("offer")
                val mutated = JSONObject(offer.toString()).apply {
                    getJSONObject("cv").put("relayArmor", neg.getString("mutatedRelayArmor"))
                    put("sig", offerMeta.getString("resignedSig"))
                }
                val err = VoiceV4Wire.verifyOffer(mutated, callee, now)
                assertNotNull("$id must fail offer verification", err)
                assertFalse("$id must not fall into silent drop error ($err)", err in silentErrors)
            }
        }

        // Infrastructure user-key check (temp PGP key absent from infra table) triggers refresh once on miss and still fails.
        var refreshes = 0
        BeamioGuardianNodeWatch.relayRefreshOnce = { refreshes++ }
        val userKeyNeg = (0 until infraTable.getJSONArray("checks").length())
            .map { infraTable.getJSONArray("checks").getJSONObject(it) }
            .first { it.getString("id") == "relay-key-is-user-key" }
        val userArmor = userKeyNeg.getString("relayArmor")
        assertFalse(BeamioGuardianNodeWatch.verifyRelayArmorForCall(userArmor, callee, offer.getString("from")))
        assertEquals(1, refreshes)
    }

    @Test
    fun acceptVerificationEnforcesRelayFormatMailboxExclusionAndInfraTable() {
        val offer = offerAccept.getJSONObject("offer")
        val accept = offerAccept.getJSONObject("accept")
        val caller = offer.getString("from")
        val now = offer.getLong("createdAt") + 1_000L
        assertNull(VoiceV4Wire.verifyAccept(offer, accept, caller, now))

        val silentErrors = setOf("shape", "channel", "signature")
        val negs = relayAnnounce.getJSONArray("negative")
        for (i in 0 until negs.length()) {
            val neg = negs.getJSONObject(i)
            val id = neg.getString("id")
            if (id in listOf(
                    "accept-relayArmor-not-pgp",
                    "accept-relayArmor-private-key-block",
                    "accept-relayArmor-two-keys",
                    "accept-relayArmor-no-encryption-subkey",
                    "accept-relayArmor-oversize",
                    "accept-relayArmor-equals-own-mailbox",
                    "accept-relayArmor-equals-peer-mailbox",
                    "accept-eV-relayArmor-not-pgp",
                )) {
                val targetRole = if (id == "accept-eV-relayArmor-not-pgp") "eV" else "ev"
                val mutated = JSONObject(accept.toString()).apply {
                    getJSONObject(targetRole).put("relayArmor", neg.getString("mutatedRelayArmor"))
                    put("sig", neg.getString("resignedSig"))
                }
                val err = VoiceV4Wire.verifyAccept(offer, mutated, caller, now)
                assertNotNull("$id must fail accept verification", err)
                assertFalse("$id must not fall into silent drop error ($err)", err in silentErrors)
            } else if (id == "relayArmor-not-in-node-table") {
                val acceptMeta = neg.getJSONObject("accept")
                val mutated = JSONObject(accept.toString()).apply {
                    getJSONObject("ev").put("relayArmor", neg.getString("mutatedRelayArmor"))
                    put("sig", acceptMeta.getString("resignedSig"))
                }
                val err = VoiceV4Wire.verifyAccept(offer, mutated, caller, now)
                assertNotNull("$id must fail accept verification", err)
                assertFalse("$id must not fall into silent drop error ($err)", err in silentErrors)
            }
        }
    }
}
