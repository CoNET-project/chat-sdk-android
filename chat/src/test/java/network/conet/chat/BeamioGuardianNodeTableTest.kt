package network.conet.chat

import network.conet.chat.BeamioChatPgpStore.SiNode
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.util.Base64

/**
 * Node table trust (B6 §3 ③④) and relay public-key checks. Chain calls go to a stub transport; nothing reaches the network.
 * The armor is a real public key from the voice V4 wire vectors (offer-accept.json, accept.ev). gpg reports its encryption
 * subkey 8FDE6A7CEEDB4623 and its primary key A6C80F466636E6AB.
 */
class BeamioGuardianNodeTableTest {
    private val armor = """-----BEGIN PGP PUBLIC KEY BLOCK-----

xjMEaxCSKhYJKwYBBAHaRw8BAQdAtGHS6o99to0wZ51p9sBfL4lSIpsSRa8d
gH0ujmwyNiXND1Y0IGV2IFRFU1QgT05MWcLAEwQTFgoAhQWCaxCSKgMLCQcJ
EKbID0ZmNuarRRQAAAAAABwAIHNhbHRAbm90YXRpb25zLm9wZW5wZ3Bqcy5v
cmeD266J724Tu+u24YVpgksA9l9nHR4VtL2hYaoseZpyYAUVCggODAQWAAIB
AhkBApsDAh4BFiEEHRGaPid+IepN0sYDpsgPRmY25qsAAHgfAQC8Fx1pERyi
gnrW6PDCBnsZZLbTP3QGaD6cR4hsNHg3IgEA1StYEyrABUQ7THeuHx0moSM9
dTYveknyK0dJudFVggrOOARrEJIqEgorBgEEAZdVAQUBAQdALKNo1syUxL4W
nP+SlWavAfMStfeXQje6ONx9/4Ao4QsDAQgHwr4EGBYKAHAFgmsQkioJEKbI
D0ZmNuarRRQAAAAAABwAIHNhbHRAbm90YXRpb25zLm9wZW5wZ3Bqcy5vcmfE
GTwlgsRRXHcCrOaBupzixEN0wSb6im6AiWQDxLHr5wKbDBYhBB0Rmj4nfiHq
TdLGA6bID0ZmNuarAABUXAEA1gS4FoWf96R+1EcmyZo+8EehEmwP1lzXP8HP
fUPhBsYBAMLtp2VLC94reByOwYIIz7VE0qQZdhO10GqZjkp/6bIJ
=74Mr
-----END PGP PUBLIC KEY BLOCK-----"""
    private val subkeyId = "8FDE6A7CEEDB4623"
    private val primaryId = "A6C80F466636E6AB"
    private val rpc1 = "https://rpc1.conet.network"
    private val publicRpc = "https://publicrpc.conet.network"
    private val rootA = "0x" + "a".repeat(64)
    private val rootB = "0x" + "b".repeat(64)
    private val block = 254L // head 256 − 2 confirmations
    private val min = 60_000L
    private lateinit var io: BeamioGuardianNodeWatchIo

    @Before
    fun setUp() {
        BeamioGuardianNodeWatch.resetForTests()
    }

    @After
    fun tearDown() {
        BeamioGuardianNodeWatch.resetForTests()
    }

    // ---- stub chain: getAllNodes pages (ABI), storage roots per endpoint ------------------------

    private class Row(val domain: String, val ip: String)

    private class Chain(val pages: Map<Int, ByteArray>, val roots: Map<String, String>) {
        /** The block parameter of every eth_call, in order. */
        val calls = mutableListOf<String>()
    }

    private fun base64(s: String) = Base64.getEncoder().encodeToString(s.toByteArray(Charsets.UTF_8))

    private fun word(v: Long) = ByteArray(32).also { w -> for (i in 0 until 8) w[31 - i] = (v ushr (8 * i)).toByte() }

    private fun str(s: String): ByteArray {
        val b = s.toByteArray(Charsets.UTF_8)
        val out = ByteArray(32 + (b.size + 31) / 32 * 32)
        System.arraycopy(word(b.size.toLong()), 0, out, 0, 32)
        System.arraycopy(b, 0, out, 32, b.size)
        return out
    }

    /** One tuple (id, pgp, pgpKey, ip_addr, region): five head words, then the four strings. */
    private fun tuple(r: Row): ByteArray {
        val parts = listOf(base64(armor), r.domain, r.ip, "r1").map { str(it) }
        val out = ByteArrayOutputStream()
        out.write(word(1))
        var off = 32L * 5
        for (p in parts) {
            out.write(word(off))
            off += p.size
        }
        for (p in parts) out.write(p)
        return out.toByteArray()
    }

    /** `getAllNodes` return data for one page. */
    private fun page(rows: List<Row>): ByteArray {
        val tuples = rows.map { tuple(it) }
        val out = ByteArrayOutputStream()
        out.write(word(32))
        out.write(word(rows.size.toLong()))
        var off = 32L * rows.size
        for (t in tuples) {
            out.write(word(off))
            off += t.size
        }
        for (t in tuples) out.write(t)
        return out.toByteArray()
    }

    private fun ByteArray.hex() = "0x" + joinToString("") { "%02x".format(it) }

    private fun reply(result: Any): Pair<Int, String> =
        Pair(200, JSONObject().put("jsonrpc", "2.0").put("id", 1).put("result", result).toString())

    private fun serve(chain: Chain) {
        io = BeamioGuardianNodeWatchIo(
            transport = { endpoint, body ->
                val req = JSONObject(body)
                val params = req.getJSONArray("params")
                when (req.getString("method")) {
                    "eth_call" -> {
                        chain.calls += params.getString(1)
                        val start = params.getJSONObject(0).getString("data").substring(10, 74).toInt(16)
                        chain.pages[start]?.let { reply(it.hex()) } ?: Pair(500, "")
                    }
                    "eth_getProof" -> chain.roots[endpoint]?.let { reply(JSONObject().put("storageHash", it)) } ?: Pair(500, "")
                    else -> Pair(500, "")
                }
            },
            pause = {},
        )
    }

    private fun good(ip: String) = SiNode(ip, subkeyId, "r1", armor)

    // ---- per row: the key proves the domain --------------------------------------------------

    @Test
    fun keyIdIsTheEncryptionSubkeyNotThePrimary() {
        assertEquals(subkeyId, BeamioGuardianNodeWatch.keyIdOfArmor(armor))
        assertNull(BeamioGuardianNodeWatch.keyIdOfArmor("not a key"))
    }

    @Test
    fun aRowIsQualifiedOnlyWhenItsDomainIsTheEncryptionSubkeyId() {
        assertTrue(BeamioGuardianNodeWatch.rowQualified(good("203.0.113.10")))
        assertTrue(BeamioGuardianNodeWatch.rowQualified(SiNode("203.0.113.10", subkeyId.lowercase(), "r1", armor)))
        assertFalse(BeamioGuardianNodeWatch.rowQualified(SiNode("203.0.113.10", primaryId, "r1", armor)))
        assertFalse(BeamioGuardianNodeWatch.rowQualified(SiNode("203.0.113.10", subkeyId, "r1", "")))
    }

    // ---- every page at one block; every page or nothing; a dropped row does not end paging -------

    @Test
    fun readAllPinsEveryPageToTheSameBlock() {
        val first = (0 until 100).map { Row(subkeyId, "198.18.0.${it + 1}") }
        val second = listOf(Row(subkeyId, "198.18.1.1"))
        val chain = Chain(mapOf(0 to page(first), 100 to page(second)), emptyMap())
        serve(chain)
        val got = BeamioGuardianNodeWatch.readAll(block, io)
        assertNotNull(got)
        assertEquals(101, got!!.size)
        assertEquals(listOf("0xfe", "0xfe"), chain.calls)
    }

    @Test
    fun aFailedPageRefusesTheWholeTable() {
        val first = (0 until 100).map { Row(subkeyId, "198.18.0.${it + 1}") }
        serve(Chain(mapOf(0 to page(first)), emptyMap()))
        assertNull(BeamioGuardianNodeWatch.readAll(block, io))
    }

    @Test
    fun aRowWhoseKeyIsNotItsDomainIsDroppedAndTheRestIsKeptWithItsKey() {
        // Page one holds 100 raw rows, 99 of them foreign. Paging counts the raw rows, so page two is still read.
        val first = (0 until 100).map { i -> if (i == 0) Row(subkeyId, "198.18.0.1") else Row(primaryId, "198.18.0.${i + 1}") }
        val second = listOf(Row(subkeyId, "198.18.1.1"))
        val chain = Chain(mapOf(0 to page(first), 100 to page(second)), emptyMap())
        serve(chain)
        val got = BeamioGuardianNodeWatch.readAll(block, io)
        assertEquals(listOf("198.18.0.1", "198.18.1.1"), got?.map { it.ip })
        assertEquals(armor, got!![0].armoredPublicKey)
        assertEquals(2, chain.calls.size)
    }

    // ---- whole-table gate: empty refused; a halving of a 20+ table needs a second read 20 min later

    @Test
    fun anEmptyReadIsNeverWritten() {
        assertNotNull(BeamioGuardianNodeWatch.shrinkRefusal(5, 0, 0L))
    }

    @Test
    fun aTableThatHalvesIsWrittenOnlyAfterASecondReadTwentyMinutesLater() {
        assertNotNull(BeamioGuardianNodeWatch.shrinkRefusal(40, 19, 0L))
        assertNotNull(BeamioGuardianNodeWatch.shrinkRefusal(40, 19, 19 * min))
        assertNull(BeamioGuardianNodeWatch.shrinkRefusal(40, 19, 20 * min))
    }

    @Test
    fun aShrinkFromBelowTwentyOrAMildShrinkIsNotGated() {
        assertNull(BeamioGuardianNodeWatch.shrinkRefusal(10, 4, 0L))
        assertNull(BeamioGuardianNodeWatch.shrinkRefusal(40, 21, 0L))
    }

    // ---- storage root: both official RPCs at the same block must agree before a change is written

    @Test
    fun theStorageRootMustAgreeOnBothOfficialRpcs() {
        serve(Chain(emptyMap(), mapOf(rpc1 to rootA, publicRpc to rootA)))
        assertTrue(BeamioGuardianNodeWatch.rootsAgree(block, rootA, io))
        serve(Chain(emptyMap(), mapOf(rpc1 to rootA, publicRpc to rootB)))
        assertFalse(BeamioGuardianNodeWatch.rootsAgree(block, rootA, io))
        serve(Chain(emptyMap(), mapOf(rpc1 to rootA)))
        assertFalse(BeamioGuardianNodeWatch.rootsAgree(block, rootA, io))
    }

    // ---- Relay public-key check: a miss refreshes once on demand, then judges again -----------

    @Test
    fun aKeyNotInTheTableIsNotAMatchUntilARefreshListsIt() {
        var nodes: List<SiNode> = emptyList()
        var refreshes = 0
        val ok = BeamioGuardianNodeWatch.relayKeyCheck(
            armor,
            loadNodes = { nodes },
            refreshOnce = {
                refreshes++
                nodes = listOf(good("203.0.113.10"))
            },
        )
        assertTrue(ok)
        assertEquals(1, refreshes)
    }

    @Test
    fun aKeyAlreadyListedIsAHitWithoutARefresh() {
        val nodes = listOf(good("203.0.113.10"))
        var refreshes = 0
        assertTrue(BeamioGuardianNodeWatch.relayKeyCheck(armor, { nodes }, { refreshes++ }))
        assertEquals(0, refreshes)
    }

    @Test
    fun aLegacyRowWithoutItsKeyIsNotAHitAndAFailedRefreshFails() {
        val nodes = listOf(SiNode("203.0.113.10", subkeyId, "r1", ""))
        var refreshes = 0
        assertFalse(BeamioGuardianNodeWatch.relayKeyCheck(armor, { nodes }, { refreshes++ }))
        assertEquals(1, refreshes)
    }

    @Test
    fun anArmorWithoutAnEncryptionSubkeyFailsWithoutARefresh() {
        var refreshes = 0
        assertFalse(BeamioGuardianNodeWatch.relayKeyCheck("not a key", { emptyList() }, { refreshes++ }))
        assertEquals(0, refreshes)
    }

    /** Same key id with a different public armor is not a table hit (fingerprint mismatch). */
    @Test
    fun listedRequiresMatchingFingerprintNotOnlyKeyId() {
        val json = JSONObject(
            javaClass.classLoader!!.getResource("voice-v4/vectors/wire/offer-accept.json")!!.readText(),
        )
        val peerArmor = json.getJSONObject("accept").getJSONObject("eV").getString("relayArmor")
        assertNotEquals(armor.trim(), peerArmor.trim())
        val peerId = requireNotNull(BeamioGuardianNodeWatch.keyIdOfArmor(peerArmor))
        // Force a keyId collision: row claims our subkeyId but carries a different armor.
        val colliding = SiNode("203.0.113.99", subkeyId, "r1", peerArmor)
        assertFalse(
            "keyId alone must not list a different fingerprint",
            BeamioGuardianNodeWatch.relayKeyCheck(armor, { listOf(colliding) }, {}),
        )
        assertTrue(BeamioGuardianNodeWatch.relayKeyCheck(armor, { listOf(good("203.0.113.10")) }, {}))
        assertTrue(
            BeamioGuardianNodeWatch.relayKeyCheck(
                peerArmor,
                { listOf(SiNode("203.0.113.99", peerId, "r1", peerArmor)) },
                {},
            ),
        )
    }
}

internal fun BeamioGuardianNodeWatch.resetForTests() {
    pendingShrink = null
    lastFullRead = 0L
    lastOnDemand = 0L
    failures = 0
    notBefore = 0L
    proofUnsupported = false
}
