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
 * Source: CoNET-project/beamio-UI, branch main, commit 0fe3e4aa1ef5a1cbcf8493e46cea01463f5b1cea. The three files in `src/test/callkey-v3/` are
 * byte-identical copies (see SOURCE.md there):
 *   firstContactChainTrust.v3.json  e0e8702a7a5fa1c45160fc522287cae0967570363e9d57f67fceccb83290c728
 *   callKeyVectorKeys.v3.json       d95e4d4a6517b80db115b7bcce4d9b34959446d99078bbc94230ff43fe03b5c3
 *   callKeyVectors.v3.test.ts       157b3089fb7102efcfb9b43e001f26b5244bbd9cea8f75a5ad4cdb9f4790d43e
 *
 * The expectations are the shared ones and are not changed here. Each case runs through the Android read and judgement: the chain record is
 * encoded from the case's own `read` values (armor, key id), and the pin from `storedVerifiedFingerprint`. Fields the Android read path does not
 * have (`source`, the route) are not mapped, so those cases are among the recorded differences.
 *
 * The recorded differences are pinned as a baseline, the way the PWA test pins its own. Each row is the case with the Android value and the vector
 * value. A row leaves the baseline only when the Android rule is brought to the vector.
 */
class CallKeyVectorsV3Test {
    private val now = System.currentTimeMillis()
    private val local = "0x" + "11".repeat(20)
    private val conetChain = "0x36ca6"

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
            return CallerKeyJudge.judge(caller, local, now, store, rpcFor = { rpc }, epoch = CallKeyStore.epochOf(local)).wire
        } finally {
            dir.deleteRecursively()
        }
    }

    /** The chain answer for one case. A `fail` read is the matching failure of the Android read: no record, or a failed call. */
    private fun endpointOf(read: JSONObject): AddressPgpRead.Rpc {
        if (read.getString("kind") == "ok") {
            return ChainFixture.Endpoint(
                chainId = conetChain,
                record = ChainFixture.recordHex(ChainFixture.base64Of(read.getString("publicArmored")), read.getString("userPgpKeyID")),
                backup = ChainFixture.backupHex(""),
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

    /** Cases whose encryption-subkey fingerprint differs from the vector, for the cases whose armor parses. */
    private fun encryptionRows(): List<String> = cases().mapNotNull { c ->
        val id = c.getString("id")
        val read = c.getJSONObject("read")
        if (read.getString("kind") != "ok" || expected(c, "fingerprint") == null) return@mapNotNull null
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

    @Test fun theEncryptionFingerprintsMatchTheVectorsExceptTheRecordedDifferences() {
        assertEquals(ENCRYPTION_BASELINE, encryptionRows())
    }

    @Test fun theVerdictsMatchTheVectorsExceptTheRecordedDifferences() {
        assertEquals(VERDICT_BASELINE, verdictRows())
    }

    @Test fun fc74RsaPrimaryAndRsaSubkeyIsFirstContact() {
        assertEquals("pass_first_contact", judged(cases().first { it.getString("id") == "FC-74" }))
    }

    companion object {
        private const val VECTORS = "firstContactChainTrust.v3.json"
        private const val KEYS = "callKeyVectorKeys.v3.json"
        private const val TEST_TS = "callKeyVectors.v3.test.ts"
        private const val SHA_VECTORS = "e0e8702a7a5fa1c45160fc522287cae0967570363e9d57f67fceccb83290c728"
        private const val SHA_KEYS = "d95e4d4a6517b80db115b7bcce4d9b34959446d99078bbc94230ff43fe03b5c3"
        private const val SHA_TEST = "157b3089fb7102efcfb9b43e001f26b5244bbd9cea8f75a5ad4cdb9f4790d43e"
        private val VERDICTS = listOf("pass_same", "pass_first_contact", "pass_changed", "deny_mismatch", "unconfirmed")

        /** Encryption-subkey rows that differ: ambiguous keys are null on Android, and the vector holds the subkey openpgp.js selects (FC-62, FC-63); FC-65 is the binding case below. */
        private val ENCRYPTION_BASELINE = listOf(
            "FC-62 actual=null expected=368123534e99faab98c09a2d67b44c8f83dc2ed1",
            "FC-63 actual=null expected=3dc656c034d3d29255b3115888a4a428fc113b5c",
            "FC-65 actual=9ca3102ee828e6582469f91be0f9e24bb3bbc0b0 expected=null",
        )

        /** Verdict rows that differ, in case order. See the reason classes in the receipt; none of them is an expectation change. */
        private val VERDICT_BASELINE = listOf(
            "FC-09 actual=unconfirmed expected=deny_mismatch",
            "FC-30 actual=pass_first_contact expected=deny_mismatch",
            "FC-31 actual=pass_first_contact expected=deny_mismatch",
            "FC-32 actual=pass_first_contact expected=deny_mismatch",
            "FC-33 actual=pass_first_contact expected=deny_mismatch",
            "FC-34 actual=pass_first_contact expected=deny_mismatch",
            "FC-35 actual=pass_first_contact expected=deny_mismatch",
            "FC-36 actual=pass_first_contact expected=deny_mismatch",
            "FC-37 actual=pass_first_contact expected=deny_mismatch",
            "FC-43 actual=unconfirmed expected=deny_mismatch",
            "FC-44 actual=pass_first_contact expected=unconfirmed",
            "FC-53 actual=pass_changed expected=deny_mismatch",
            "FC-55 actual=pass_changed expected=deny_mismatch",
            "FC-60 actual=pass_first_contact expected=deny_mismatch",
            "FC-65 actual=pass_first_contact expected=deny_mismatch",
            "FC-66 actual=pass_first_contact expected=deny_mismatch",
            "FC-67 actual=pass_first_contact expected=deny_mismatch",
            "FC-68 actual=pass_first_contact expected=deny_mismatch",
            "FC-70 actual=unconfirmed expected=deny_mismatch",
        )
    }
}
