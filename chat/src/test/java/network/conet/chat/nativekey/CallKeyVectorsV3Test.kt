package network.conet.chat.nativekey

import org.bouncycastle.openpgp.PGPPublicKey
import org.bouncycastle.openpgp.PGPPublicKeyRing
import org.bouncycastle.openpgp.PGPUtil
import org.bouncycastle.openpgp.operator.bc.BcKeyFingerprintCalculator
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.File
import java.nio.file.Files
import java.security.MessageDigest

/**
 * The shared call-key verdict vectors, v3, run on the Android side.
 *
 * Source: CoNET-project/beamio-UI, branch main, commit 0fe3e4aa1ef5a1cbcf8493e46cea01463f5b1cea, for callKeyVectorKeys.v3.json. The chain vector
 * firstContactChainTrust.v3.json is taken from beamio-UI branch fix/fc74-deny-vector, commit b32685d0c39251fd3691941b836c0ad9dc3e4c41 (not pushed; a
 * local full-run basis only; repin it to the beamio-UI main push head before any formal build). The test file callKeyVectors.v3.test.ts is the
 * 0fe3e4aa copy with its FC-74 expectation changed to deny_mismatch (lines 161 to 163, as in beamio-UI commit 1e70cc9f), so it is no longer
 * byte-identical to an upstream commit (see SOURCE.md there). The three files in `src/test/callkey-v3/`:
 *   firstContactChainTrust.v3.json  0ffa356662c2c37e69347eed620d12633a0fec11efed58a3e282f8f9927841fe
 *   callKeyVectorKeys.v3.json       d95e4d4a6517b80db115b7bcce4d9b34959446d99078bbc94230ff43fe03b5c3
 *   callKeyVectors.v3.test.ts       15ed6f4b38210263da9047b555f637cb079b88c534d101faf79ab7e050753208
 *
 * The expectations are the shared ones and are not changed here. Each case runs through the Android read and judgement: the chain record is
 * encoded from the case's own `read` values (armor, key id), and the pin from `storedVerifiedFingerprint`. The route of an ok read is served by the
 * chain's `searchKey` answer (see [searchKeyOf]), which the judgement reads itself. The `source` of an ok read is passed as the read's source (chain id, contract, queried address):
 * a chain id that is not a JSON number is passed as absent, and a null source as null. The judgement checks the source.
 *
 * Every case is asserted on its verdict and its primary fingerprint. The encryption fingerprint is asserted for every case except those in
 * [ENCRYPTION_NOT_ASSERTED] (FC-62, FC-63, FC-74): those are asserted on the verdict only, since the encryption field is not used under a deny.
 */
class CallKeyVectorsV3Test {
    private val now = System.currentTimeMillis()
    private val local = "0x" + "11".repeat(20)
    private val conetChain = "0x36ca6"

    /** A real route armor for the non-empty routes of the vectors: the vector's route is a marker, and the judgement needs an armor to decode. */
    private val routeArmor: String by lazy { SubkeyFixture.build(listOf(SubSpec(1 * 86_400_000L)), now).armor }

    /** The module folder holds the copies; the unit test task runs in the module directory. */
    private fun bytesOf(name: String): ByteArray = File(System.getProperty("user.dir"), "src/test/callkey-v3/$name").readBytes()

    private fun sha256(b: ByteArray): String = MessageDigest.getInstance("SHA-256").digest(b).joinToString("") { "%02x".format(it) }

    private fun hex(b: ByteArray): String = b.joinToString("") { "%02x".format(it) }

    private fun cases(): List<JSONObject> {
        val arr = JSONObject(String(bytesOf(VECTORS), Charsets.UTF_8)).getJSONArray("cases")
        return (0 until arr.length()).map { arr.getJSONObject(it) }
    }

    /** The expected value of one `expect` field; null for JSON null and for the empty string (the vector's "no encryption key"). */
    private fun expected(c: JSONObject, field: String): String? {
        val exp = c.getJSONObject("expect")
        return if (exp.isNull(field)) null else exp.getString(field).takeIf { it.isNotEmpty() }
    }

    private fun primaryOf(armor: String): PGPPublicKey? = try {
        PGPPublicKeyRing(PGPUtil.getDecoderStream(ByteArrayInputStream(armor.toByteArray(Charsets.UTF_8))), BcKeyFingerprintCalculator())
            .publicKeys.asSequence().firstOrNull { it.isMasterKey }
    } catch (_: Exception) {
        null
    }

    /** The Android read of one case: the endpoint answers from the case's `read`, the store holds the case's pin, and the judgement gives the verdict. */
    private fun judged(c: JSONObject): String {
        val read = c.getJSONObject("read")
        val caller = c.getString("contactAddress").lowercase()
        val dir = Files.createTempDirectory("callkey-v3").toFile()
        try {
            val store = CallKeyStore(dir)
            if (!c.isNull("storedVerifiedFingerprint")) {
                val acc = CallKeyStore.Account(local.lowercase())
                acc.pin(
                    caller,
                    CallKeyStore.Pin(
                        "openpgp:" + c.getString("storedVerifiedFingerprint").lowercase(), "", "",
                        AddressPgpChain.CONET_CHAIN_ID, now - 1000, "first_contact", null,
                    ),
                )
                assertTrue(store.write(acc, now))
            }
            val rpc = endpointOf(read)
            val afterRead: (AddressPgpChain) -> AddressPgpChain = { chain ->
                if (read.getString("kind") == "ok") chain.withReadSource(sourceOf(read)) else chain
            }
            return CallerKeyJudge.judge(
                caller, local, now, store, rpcFor = { rpc }, epoch = CallKeyStore.epochOf(local), afterRead = afterRead,
            ).wire
        } finally {
            dir.deleteRecursively()
        }
    }

    /**
     * The source of an ok read as the vector gives it. The chain id is taken only as a JSON number: any other value (a string, for one) is passed
     * as null, which the judgement does not pass. A null `source` is null.
     */
    private fun sourceOf(read: JSONObject): ReadSource? {
        if (read.isNull("source")) return null
        val s = read.getJSONObject("source")
        return ReadSource(
            chainId = (s.opt("chainId") as? Number)?.toLong(),
            contract = s.stringOrNull("contract"),
            queriedAddress = s.stringOrNull("queriedAddress"),
        )
    }

    private fun JSONObject.stringOrNull(name: String): String? = if (has(name) && !isNull(name)) getString(name) else null

    /** The chain answer for one case. A `fail` read is the matching failure of the Android read: no record, or a failed call. */
    private fun endpointOf(read: JSONObject): AddressPgpRead.Rpc {
        if (read.getString("kind") == "ok") {
            return ChainFixture.Endpoint(
                chainId = conetChain,
                record = ChainFixture.recordHex(ChainFixture.base64Of(read.getString("publicArmored")), read.getString("userPgpKeyID")),
                backup = ChainFixture.backupHex(""),
                searchKey = searchKeyOf(read),
            )
        }
        return when {
            read.optString("code") == "recipient_no_record" ->
                ChainFixture.Endpoint(record = ChainFixture.recordHex(null), backup = ChainFixture.backupHex(""))
            read.optString("reason") == "chain_id_mismatch" ->
                ChainFixture.Endpoint(chainId = "0x1", record = "", backup = "", callFails = true)
            else -> ChainFixture.Endpoint(record = "", backup = "", callFails = true)
        }
    }

    /**
     * The chain's route for an ok case. The vector's `routersArmoreds` is a marker, not an armor: an empty marker is no route on the chain, and any
     * other is a fixed route armor, so the judgement reads a route exactly where the case has one.
     */
    private fun searchKeyOf(read: JSONObject): String =
        if (read.getString("routersArmoreds").isEmpty()) ChainFixture.searchKeyHex("", "")
        else ChainFixture.searchKeyHex(ROUTE_KEY_ID, routeArmor)

    /** Cases whose primary fingerprint differs from the vector (an unparseable armor is expected to have no fingerprint). */
    private fun primaryRows(): List<String> = cases().mapNotNull { c ->
        val id = c.getString("id")
        val read = c.getJSONObject("read")
        val expFp = expected(c, "fingerprint")
        if (read.getString("kind") != "ok") {
            return@mapNotNull if (expFp == null) null else "$id a failed read expects fingerprint $expFp"
        }
        val gotFp = primaryOf(read.getString("publicArmored"))?.let { hex(it.fingerprint) }
        if (gotFp == expFp) null else "$id primary=$gotFp expected=$expFp"
    }

    /** Cases whose encryption-subkey fingerprint differs from the vector, for the cases whose armor parses and whose field is asserted. */
    private fun encryptionRows(): List<String> = cases().mapNotNull { c ->
        val id = c.getString("id")
        val read = c.getJSONObject("read")
        if (id in ENCRYPTION_NOT_ASSERTED || read.getString("kind") != "ok" || expected(c, "fingerprint") == null) return@mapNotNull null
        val gotEnc = EncryptionSubkey.select(read.getString("publicArmored"), now)?.fingerprint
        val expEnc = expected(c, "encryptionFingerprint")
        if (gotEnc == expEnc) null else "$id actual=$gotEnc expected=$expEnc"
    }

    /** Cases whose Android verdict differs from the vector verdict: the case, the Android value, the vector value. */
    private fun verdictRows(): List<String> = cases().mapNotNull { c ->
        val id = c.getString("id")
        val expected = c.getJSONObject("expect").getString("verdict")
        val actual = judged(c)
        if (actual == expected) null else "$id actual=$actual expected=$expected"
    }

    @Test fun theCopiesAreTheSharedFiles() {
        assertEquals(SHA_VECTORS, sha256(bytesOf(VECTORS)))
        assertEquals(SHA_KEYS, sha256(bytesOf(KEYS)))
        assertEquals(SHA_TEST, sha256(bytesOf(TEST_TS)))
    }

    @Test fun hasFiftyFourCasesWithUniqueIdsAndTheFiveVerdicts() {
        val list = cases()
        assertEquals(54, list.size)
        assertEquals(54, list.map { it.getString("id") }.toSet().size)
        for (c in list) assertTrue(c.getString("id"), VERDICTS.contains(c.getJSONObject("expect").getString("verdict")))
        assertTrue(!String(bytesOf(VECTORS), Charsets.UTF_8).contains("\"sdkStricter\""))
    }

    @Test fun thePrimaryFingerprintsMatchTheVectors() {
        assertEquals(emptyList<String>(), primaryRows())
    }

    @Test fun theEncryptionFingerprintsMatchTheVectors() {
        assertEquals(emptyList<String>(), encryptionRows())
    }

    @Test fun theVerdictsMatchTheVectors() {
        assertEquals(emptyList<String>(), verdictRows())
    }

    /**
     * The case is found by its read's user key ID, the RSA primary with an RSA encryption subkey (FC-74). RSA is outside the verifiable set, so the
     * key is refused as deny_mismatch even though the record names the subkey (the b32685d0 vector).
     */
    @Test fun aRsaPrimaryAndRsaSubkeyIsDenied() {
        val rsaCase = cases().single { it.optJSONObject("read")?.optString("userPgpKeyID") == "95F4052C35B73480" }
        assertEquals("deny_mismatch", judged(rsaCase))
    }

    companion object {
        private const val VECTORS = "firstContactChainTrust.v3.json"
        private const val KEYS = "callKeyVectorKeys.v3.json"
        private const val TEST_TS = "callKeyVectors.v3.test.ts"
        private const val SHA_VECTORS = "0ffa356662c2c37e69347eed620d12633a0fec11efed58a3e282f8f9927841fe"
        private const val SHA_KEYS = "d95e4d4a6517b80db115b7bcce4d9b34959446d99078bbc94230ff43fe03b5c3"
        private const val SHA_TEST = "15ed6f4b38210263da9047b555f637cb079b88c534d101faf79ab7e050753208"
        private val VERDICTS = listOf("pass_same", "pass_first_contact", "pass_changed", "deny_mismatch", "unconfirmed")

        /**
         * FC-62 and FC-63: the two usable encryption subkeys tie on creation time, and the vector holds the subkey another implementation selects.
         * FC-68: the newest subkey is an EdDSA signing subkey, so the key is outside the verifiable set and no encryption subkey is selected, although
         * the record names the older encryption subkey. FC-74: an RSA primary with an RSA encryption subkey, refused as deny_mismatch. This side verifies
         * only the SDK's key form (EdDSA 22 primary, ECDH 18 subkey, SHA-2). The encryption field is not used under a deny, so these four are asserted
         * on the verdict only. The shared algorithm table records the field.
         */
        private val ENCRYPTION_NOT_ASSERTED = setOf("FC-62", "FC-63", "FC-68", "FC-74")

        private const val ROUTE_KEY_ID = "0A1F020087998A06"
    }
}
