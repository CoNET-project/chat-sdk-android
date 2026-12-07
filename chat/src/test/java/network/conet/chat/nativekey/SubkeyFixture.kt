package network.conet.chat.nativekey

import org.bouncycastle.bcpg.ArmoredOutputStream
import org.bouncycastle.bcpg.HashAlgorithmTags
import org.bouncycastle.bcpg.PublicKeyAlgorithmTags
import org.bouncycastle.bcpg.sig.KeyFlags
import org.bouncycastle.crypto.generators.Ed25519KeyPairGenerator
import org.bouncycastle.crypto.generators.X25519KeyPairGenerator
import org.bouncycastle.crypto.params.Ed25519KeyGenerationParameters
import org.bouncycastle.crypto.params.X25519KeyGenerationParameters
import org.bouncycastle.openpgp.PGPKeyRingGenerator
import org.bouncycastle.openpgp.PGPPublicKey
import org.bouncycastle.openpgp.PGPPublicKeyRing
import org.bouncycastle.openpgp.PGPSignature
import org.bouncycastle.openpgp.PGPSignatureGenerator
import org.bouncycastle.openpgp.PGPSignatureSubpacketGenerator
import org.bouncycastle.openpgp.PGPUtil
import org.bouncycastle.openpgp.operator.bc.BcKeyFingerprintCalculator
import org.bouncycastle.openpgp.operator.bc.BcPGPContentSignerBuilder
import org.bouncycastle.openpgp.operator.bc.BcPGPDigestCalculatorProvider
import org.bouncycastle.openpgp.operator.bc.BcPGPKeyPair
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.security.SecureRandom
import java.util.Date

/**
 * One subkey of a synthetic key: created [ago] ms before the key clock, with [flags], and an expiry of [expireSec] seconds after its creation
 * (0: no expiry).
 */
internal class SubSpec(val ago: Long, val flags: Int = KeyFlags.ENCRYPT_COMMS or KeyFlags.ENCRYPT_STORAGE, val expireSec: Long = 0L)

/** A synthetic public armor and the identities OpenPGP gives it: the primary fingerprint, and per subkey (in order) its fingerprint and key ID. */
internal class SyntheticKey(
    val armor: String,
    val primaryFingerprint: String,
    val subFingerprints: List<String>,
    val subKeyIds: List<String>,
    /** The same public key ring as binary packets (no armor), for tests that alter a signature byte. */
    val binary: ByteArray,
)

/** Builds real OpenPGP public keys with BouncyCastle, each subkey with its own creation time, key flags and expiry. Synthetic; no account material. */
internal object SubkeyFixture {
    private const val DAY = 86_400_000L

    @Suppress("DEPRECATION")
    fun build(subs: List<SubSpec>, nowMs: Long, random: SecureRandom = SecureRandom()): SyntheticKey {
        val ed = Ed25519KeyPairGenerator().apply { init(Ed25519KeyGenerationParameters(random)) }.generateKeyPair()
        val master = BcPGPKeyPair(PublicKeyAlgorithmTags.EDDSA_LEGACY, ed, Date(nowMs - 30 * DAY))
        val masterHashed = PGPSignatureSubpacketGenerator().apply { setKeyFlags(false, KeyFlags.CERTIFY_OTHER or KeyFlags.SIGN_DATA) }.generate()
        val gen = PGPKeyRingGenerator(
            PGPSignature.POSITIVE_CERTIFICATION, master, "synthetic-subkeys", BcPGPDigestCalculatorProvider().get(HashAlgorithmTags.SHA1),
            masterHashed, null, BcPGPContentSignerBuilder(master.publicKey.algorithm, HashAlgorithmTags.SHA256), null,
        )
        for (s in subs) {
            val x = X25519KeyPairGenerator().apply { init(X25519KeyGenerationParameters(random)) }.generateKeyPair()
            val sub = BcPGPKeyPair(PublicKeyAlgorithmTags.ECDH, x, Date(nowMs - s.ago))
            val hashed = PGPSignatureSubpacketGenerator().apply {
                setKeyFlags(false, s.flags)
                if (s.expireSec > 0) setKeyExpirationTime(false, s.expireSec)
            }.generate()
            gen.addSubKey(sub, hashed, null)
        }
        val binary = gen.generatePublicKeyRing().encoded
        val out = ByteArrayOutputStream()
        ArmoredOutputStream.builder().clearHeaders().build(out).use { it.write(binary) }
        val armor = out.toString(Charsets.UTF_8.name())
        val ring = PGPPublicKeyRing(PGPUtil.getDecoderStream(ByteArrayInputStream(armor.toByteArray(Charsets.UTF_8))), BcKeyFingerprintCalculator())
        val keys = ring.publicKeys.asSequence().toList()
        val master0 = keys.first { it.isMasterKey }
        val rest = keys.filter { !it.isMasterKey }
        return SyntheticKey(
            armor = armor,
            primaryFingerprint = hex(master0.fingerprint),
            subFingerprints = rest.map { hex(it.fingerprint) },
            subKeyIds = rest.map { "%016X".format(it.keyID) },
            binary = binary,
        )
    }

    /**
     * The binary ring of [subs] with the subkey at [revokedIndex] revoked: a subkey revocation signature by the primary key is added to it. Synthetic.
     */
    fun revokedBinary(subs: List<SubSpec>, revokedIndex: Int, nowMs: Long, random: SecureRandom = SecureRandom()): ByteArray {
        val ed = Ed25519KeyPairGenerator().apply { init(Ed25519KeyGenerationParameters(random)) }.generateKeyPair()
        val master = BcPGPKeyPair(PublicKeyAlgorithmTags.EDDSA_LEGACY, ed, Date(nowMs - 30 * DAY))
        val masterHashed = PGPSignatureSubpacketGenerator().apply { setKeyFlags(false, KeyFlags.CERTIFY_OTHER or KeyFlags.SIGN_DATA) }.generate()
        val gen = PGPKeyRingGenerator(
            PGPSignature.POSITIVE_CERTIFICATION, master, "synthetic-revoked", BcPGPDigestCalculatorProvider().get(HashAlgorithmTags.SHA1),
            masterHashed, null, BcPGPContentSignerBuilder(master.publicKey.algorithm, HashAlgorithmTags.SHA256), null,
        )
        for (s in subs) {
            val x = X25519KeyPairGenerator().apply { init(X25519KeyGenerationParameters(random)) }.generateKeyPair()
            val hashed = PGPSignatureSubpacketGenerator().apply {
                setKeyFlags(false, s.flags)
                if (s.expireSec > 0) setKeyExpirationTime(false, s.expireSec)
            }.generate()
            gen.addSubKey(BcPGPKeyPair(PublicKeyAlgorithmTags.ECDH, x, Date(nowMs - s.ago)), hashed, null)
        }
        val ring = gen.generatePublicKeyRing()
        val target = ring.publicKeys.asSequence().filter { !it.isMasterKey }.toList()[revokedIndex]
        val sigGen = PGPSignatureGenerator(BcPGPContentSignerBuilder(master.publicKey.algorithm, HashAlgorithmTags.SHA256))
        sigGen.init(PGPSignature.SUBKEY_REVOCATION, master.privateKey)
        val revoked: PGPPublicKey = PGPPublicKey.addCertification(target, sigGen.generateCertification(master.publicKey, target))
        return PGPPublicKeyRing.insertPublicKey(ring, revoked).encoded
    }

    /**
     * The same fixture as the iOS side's sixteen-octet case: a primary key packet whose body is exactly sixteen octets (version 4, a creation time,
     * the EdDSA legacy ID, the Ed25519 OID, and no public point), then an encryption subkey, then a binding that does not verify. The primary is
     * read, not refused as a short body.
     */
    fun sixteenOctetPrimaryRing(): ByteArray {
        val oid = byteArrayOf(0x09, 0x2B, 0x06, 0x01, 0x04, 0x01, 0xDA.toByte(), 0x47, 0x0F, 0x01)
        val primary = byteArrayOf(4, 0x65, 0x53, 0xF1.toByte(), 0x00, 22) + oid
        val subkey = byteArrayOf(4, 0x65, 0x53, 0xF1.toByte(), 0x00, 18) + ByteArray(32) { 0x5A.toByte() }
        val binding = byteArrayOf(4, 0x18, 22, 8, 0, 0, 0, 0, 0, 0)
        return packet(6, primary) + packet(14, subkey) + packet(2, binding)
    }

    /** An old-format packet with a two-octet length. */
    private fun packet(tag: Int, body: ByteArray): ByteArray =
        byteArrayOf((0x80 or (tag shl 2) or 1).toByte(), (body.size shr 8).toByte(), body.size.toByte()) + body

    private fun hex(b: ByteArray): String = b.joinToString("") { "%02x".format(it) }
}
