package network.conet.chat.nativekey

import org.bouncycastle.asn1.x9.ECNamedCurveTable
import org.bouncycastle.bcpg.HashAlgorithmTags
import org.bouncycastle.bcpg.PublicKeyAlgorithmTags
import org.bouncycastle.bcpg.sig.KeyFlags
import org.bouncycastle.crypto.generators.ECKeyPairGenerator
import org.bouncycastle.crypto.generators.Ed25519KeyPairGenerator
import org.bouncycastle.crypto.params.ECKeyGenerationParameters
import org.bouncycastle.crypto.params.ECNamedDomainParameters
import org.bouncycastle.crypto.params.Ed25519KeyGenerationParameters
import org.bouncycastle.openpgp.PGPKeyRingGenerator
import org.bouncycastle.openpgp.PGPPublicKeyRing
import org.bouncycastle.openpgp.PGPSignature
import org.bouncycastle.openpgp.PGPSignatureSubpacketGenerator
import org.bouncycastle.openpgp.PGPUtil
import org.bouncycastle.openpgp.operator.bc.BcKeyFingerprintCalculator
import org.bouncycastle.openpgp.operator.bc.BcPGPContentSignerBuilder
import org.bouncycastle.openpgp.operator.bc.BcPGPDigestCalculatorProvider
import org.bouncycastle.openpgp.operator.bc.BcPGPKeyPair
import java.io.ByteArrayInputStream
import java.security.SecureRandom
import java.util.Date
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * S21 (J1073 A): the encryption subkey must be ECDH on Curve25519. ECDH (18) on any other curve is denied with reason subkey_curve, so the algorithm ID
 * alone never selects a key.
 *
 * FC-75 is the PWA chain vector (firstContactChainTrust.v3.json, id FC-75): an Ed25519 primary whose only encryption subkey is ECDH on NIST P-256
 * with a valid binding; the expected verdict is deny_mismatch. The armor below is copied from that vector (a public key, no account material).
 */
class Curve25519SubkeyTest {
    private val day = 86_400_000L
    private val now = System.currentTimeMillis()

    @Test fun fc75P256EncryptionSubkeyIsDenied() {
        // The transcription check: the armor is the vector's key, primary a342bc76..., ECDH subkey 17dc2e72... (the vector's encryptionFingerprint).
        val ring = PGPPublicKeyRing(PGPUtil.getDecoderStream(ByteArrayInputStream(FC75_ARMOR.toByteArray(Charsets.UTF_8))), BcKeyFingerprintCalculator())
        val keys = ring.publicKeys.asSequence().toList()
        assertEquals("a342bc767a6b0a9d3aff082aa827221295c0c677", hex(keys.first { it.isMasterKey }.fingerprint))
        assertEquals("17dc2e72f7a8055ef4330a6731f6a532a695d977", hex(keys.first { !it.isMasterKey }.fingerprint))

        assertEquals("denied:subkey_curve", reasonOf(EncryptionSubkey.sole(FC75_ARMOR, now)))
        assertEquals("denied:subkey_curve", reasonOf(EncryptionSubkey.selectable(FC75_ARMOR, now)))
        assertEquals("denied:subkey_curve", reasonOf(EncryptionSubkey.pinnedChoice(FC75_ARMOR, now)))
    }

    /** The control: the same fixture as the other tests, which carries the Curve25519 OID and is usable on all three paths. */
    @Test fun curve25519ControlIsUsable() {
        val k = SubkeyFixture.build(listOf(SubSpec(1 * day)), now)
        assertTrue("the control carries the Curve25519 OID", indexOf(k.binary, CURVE25519_OID) >= 0)
        assertEquals("usable", reasonOf(EncryptionSubkey.soleBytes(k.binary, now)))
        assertEquals("usable", reasonOf(EncryptionSubkey.selectableBytes(k.binary, now)))
        assertEquals("usable", reasonOf(EncryptionSubkey.pinnedChoiceBytes(k.binary, now)))
    }

    /**
     * The OID negative: a synthetic key whose subkey is ECDH (18) on NIST P-256 with a binding that verifies, so the curve is the only property that
     * differs from the control. Denied on all three paths.
     */
    @Test fun nistP256SyntheticSubkeyIsDenied() {
        val p = p256SubkeyRing(now)
        assertEquals("denied:subkey_curve", reasonOf(EncryptionSubkey.soleBytes(p, now)))
        assertEquals("denied:subkey_curve", reasonOf(EncryptionSubkey.selectableBytes(p, now)))
        assertEquals("denied:subkey_curve", reasonOf(EncryptionSubkey.pinnedChoiceBytes(p, now)))
    }

    /** A synthetic ring: Ed25519 primary (EdDSA legacy 22), one ECDH subkey on NIST P-256 with flags for encryption, and its binding. No account material. */
    private fun p256SubkeyRing(nowMs: Long): ByteArray {
        val random = SecureRandom()
        val ed = Ed25519KeyPairGenerator().apply { init(Ed25519KeyGenerationParameters(random)) }.generateKeyPair()
        val master = BcPGPKeyPair(PublicKeyAlgorithmTags.EDDSA_LEGACY, ed, Date(nowMs - 30 * day))
        val masterHashed = PGPSignatureSubpacketGenerator().apply { setKeyFlags(false, KeyFlags.CERTIFY_OTHER or KeyFlags.SIGN_DATA) }.generate()
        val gen = PGPKeyRingGenerator(
            PGPSignature.POSITIVE_CERTIFICATION, master, "synthetic-p256", BcPGPDigestCalculatorProvider().get(HashAlgorithmTags.SHA1),
            masterHashed, null, BcPGPContentSignerBuilder(master.publicKey.algorithm, HashAlgorithmTags.SHA256), null,
        )
        val curve = ECNamedCurveTable.getByName("P-256")
        val domain = ECNamedDomainParameters(ECNamedCurveTable.getOID("P-256"), curve.curve, curve.g, curve.n, curve.h, curve.seed)
        val pair = ECKeyPairGenerator().apply { init(ECKeyGenerationParameters(domain, random)) }.generateKeyPair()
        val sub = BcPGPKeyPair(PublicKeyAlgorithmTags.ECDH, pair, Date(nowMs - day))
        val hashed = PGPSignatureSubpacketGenerator().apply { setKeyFlags(false, KeyFlags.ENCRYPT_COMMS or KeyFlags.ENCRYPT_STORAGE) }.generate()
        gen.addSubKey(sub, hashed, null)
        return gen.generatePublicKeyRing().encoded
    }

    private fun reasonOf(r: EncryptionSubkey.Reading): String = when (r) {
        is EncryptionSubkey.Reading.Usable -> "usable"
        is EncryptionSubkey.Reading.Denied -> "denied:${r.reason}"
    }

    private fun indexOf(haystack: ByteArray, needle: ByteArray): Int {
        for (i in 0..haystack.size - needle.size) {
            if (haystack.copyOfRange(i, i + needle.size).contentEquals(needle)) return i
        }
        return -1
    }

    private fun hex(b: ByteArray): String = b.joinToString("") { "%02x".format(it) }

    private companion object {
        /** The OID bytes of Curve25519 (1.3.6.1.4.1.3029.1.5.1), as the test reads them from the control. */
        val CURVE25519_OID = byteArrayOf(0x2B, 0x06, 0x01, 0x04, 0x01, 0x97.toByte(), 0x55, 0x01, 0x05, 0x01)

        /** PWA vector FC-75, publicArmored (copied verbatim). */
        val FC75_ARMOR = """-----BEGIN PGP PUBLIC KEY BLOCK-----

xjMEahzLgBYJKwYBBAHaRw8BAQdAfjSm1gCQguENifOef5m8l9csTb8r84uj
yShEXHB2AHjNEnZlY3RvciBwMjU2IHN1YmtlecLAEwQTFgoAhQWCahzLgAML
CQcJEKgnIhKVwMZ3RRQAAAAAABwAIHNhbHRAbm90YXRpb25zLm9wZW5wZ3Bq
cy5vcme6MLuLfDYmRHTyCJWzGUnBU+Az5q/+LhHAgT4ZLLrtDAUVCggODAQW
AAIBAhkBApsDAh4BFiEEo0K8dnprCp06/wgqqCciEpXAxncAAAk2AP44z4OH
K3SIJk6tF9BZ3KDorI6LgYgYczqAoGgEJEYSlwEAqaxVrp2yl/AL9m5DRw2h
A5ffPUkXLjAQfrLosmu+oQLOVgRqHMuAEggqhkjOPQMBBwIDBC/P8zInKvz+
ZZ1u+gdlgRcUFw0olcofW73K0lrGGUJQ9FLaDn/seQ4xud+Gri7fH2FNt9rX
kjvmPef7MHty1gYDAQgHwr4EGBYKAHAFgmocy4AJEKgnIhKVwMZ3RRQAAAAA
ABwAIHNhbHRAbm90YXRpb25zLm9wZW5wZ3Bqcy5vcmdpYwcKXvEf1GBbsWOH
NuD5wZFsbqBeyCEZbJR9K3txYAKbDBYhBKNCvHZ6awqdOv8IKqgnIhKVwMZ3
AADQWAEA0jMuePMb2KNxOWoF1AAQTikZa2JmwRu7hLfWfaBrXnkBAOp98Go+
BTMuCL44bimqEB40SEjM0UCXIsZPYBSCF9sF
=DKiO
-----END PGP PUBLIC KEY BLOCK-----
"""
    }
}
