package network.conet.chat.nativekey

import org.bouncycastle.bcpg.HashAlgorithmTags
import org.bouncycastle.bcpg.PublicKeyAlgorithmTags
import org.bouncycastle.bcpg.sig.KeyFlags
import org.bouncycastle.crypto.generators.RSAKeyPairGenerator
import org.bouncycastle.crypto.generators.X25519KeyPairGenerator
import org.bouncycastle.crypto.params.RSAKeyGenerationParameters
import org.bouncycastle.crypto.params.X25519KeyGenerationParameters
import org.bouncycastle.openpgp.PGPKeyRingGenerator
import org.bouncycastle.openpgp.PGPSignature
import org.bouncycastle.openpgp.PGPSignatureSubpacketGenerator
import org.bouncycastle.openpgp.operator.bc.BcPGPContentSignerBuilder
import org.bouncycastle.openpgp.operator.bc.BcPGPDigestCalculatorProvider
import org.bouncycastle.openpgp.operator.bc.BcPGPKeyPair
import org.junit.Test
import java.math.BigInteger
import java.security.SecureRandom
import java.util.Date

/**
 * D246 boundary probes (record only, no verdict change). Each case builds or alters a ring, then records what the Android reader actually returns on
 * the sole path and on the pinned path. The printed line `PROBE <case> sole=... pinned=...` is the evidence for the table in the receipt.
 */
class KeyBoundaryProbeTest {
    private val day = 86_400_000L
    private val now = System.currentTimeMillis()

    private fun reading(r: EncryptionSubkey.Reading): String = when (r) {
        is EncryptionSubkey.Reading.Usable -> "usable"
        is EncryptionSubkey.Reading.Denied -> "denied:${r.reason}"
        is EncryptionSubkey.Reading.Unverifiable -> "unverifiable:${r.reason}"
    }

    /** Records the actual reading on both paths and asserts it (the current behaviour, not a verdict change). */
    private fun probe(name: String, bytes: ByteArray, expectSole: String, expectPinned: String) {
        val sole = reading(EncryptionSubkey.soleBytes(bytes, now))
        val pinned = reading(EncryptionSubkey.pinnedChoiceBytes(bytes, now))
        println("PROBE $name sole=$sole pinned=$pinned")
        org.junit.Assert.assertEquals(name, expectSole, sole)
        org.junit.Assert.assertEquals(name, expectPinned, pinned)
    }

    /** An RSA primary (algorithm 1) of [bits] with one X25519 encryption subkey, binding signed by the RSA primary with SHA-256. */
    private fun rsaRing(bits: Int): ByteArray {
        val random = SecureRandom()
        val kg = RSAKeyPairGenerator()
        kg.init(RSAKeyGenerationParameters(BigInteger.valueOf(65537), random, bits, 80))
        val master = BcPGPKeyPair(PublicKeyAlgorithmTags.RSA_GENERAL, kg.generateKeyPair(), Date(now - 30 * day))
        val masterHashed = PGPSignatureSubpacketGenerator().apply { setKeyFlags(false, KeyFlags.CERTIFY_OTHER or KeyFlags.SIGN_DATA) }.generate()
        val gen = PGPKeyRingGenerator(
            PGPSignature.POSITIVE_CERTIFICATION, master, "synthetic-rsa", BcPGPDigestCalculatorProvider().get(HashAlgorithmTags.SHA1),
            masterHashed, null, BcPGPContentSignerBuilder(master.publicKey.algorithm, HashAlgorithmTags.SHA256), null,
        )
        val x = X25519KeyPairGenerator().apply { init(X25519KeyGenerationParameters(random)) }.generateKeyPair()
        val sub = BcPGPKeyPair(PublicKeyAlgorithmTags.ECDH, x, Date(now - day))
        val hashed = PGPSignatureSubpacketGenerator().apply { setKeyFlags(false, KeyFlags.ENCRYPT_COMMS or KeyFlags.ENCRYPT_STORAGE) }.generate()
        gen.addSubKey(sub, hashed, null)
        return gen.generatePublicKeyRing().encoded
    }

    /** Body length of the first (primary) packet, from its old or new format header; the header size is the body offset (primaryBodyStart). */
    private fun primaryBodyLen(b: ByteArray): Int {
        val h = b[0].toInt() and 0xff
        return if (h and 0x40 == 0) {
            when (h and 3) {
                0 -> b[1].toInt() and 0xff
                1 -> ((b[1].toInt() and 0xff) shl 8) or (b[2].toInt() and 0xff)
                else -> ((b[1].toInt() and 0xff) shl 24) or ((b[2].toInt() and 0xff) shl 16) or ((b[3].toInt() and 0xff) shl 8) or (b[4].toInt() and 0xff)
            }
        } else {
            val l = b[1].toInt() and 0xff
            when {
                l < 192 -> l
                l < 224 -> ((l - 192) shl 8) + (b[2].toInt() and 0xff) + 192
                else -> ((b[2].toInt() and 0xff) shl 24) or ((b[3].toInt() and 0xff) shl 16) or ((b[4].toInt() and 0xff) shl 8) or (b[5].toInt() and 0xff)
            }
        }
    }

    /** The primary packet re-headed with a new body length, new format (tag 6), with the rest of the ring after the old primary body. */
    private fun withPrimaryBody(b: ByteArray, body: ByteArray): ByteArray {
        val start = EncryptionSubkey.primaryBodyStart(b)
        val oldBodyLen = primaryBodyLen(b)
        val hdr = ArrayList<Byte>()
        hdr.add((0xC0 or 6).toByte())
        val n = body.size
        when {
            n < 192 -> hdr.add(n.toByte())
            n < 8384 -> { hdr.add((((n - 192) shr 8) + 192).toByte()); hdr.add(((n - 192) and 0xff).toByte()) }
            else -> { hdr.add(0xFF.toByte()); for (s in intArrayOf(24, 16, 8, 0)) hdr.add((n shr s).toByte()) }
        }
        return hdr.toByteArray() + body + b.copyOfRange(start + oldBodyLen, b.size)
    }

    @Test fun probeRow14RsaPrimaryWithEdDsaAlgorithmByte() {
        val b = rsaRing(2048)
        probe("row14-rsa-data-alg22", b.copyOf().also { it[EncryptionSubkey.primaryBodyStart(b) + 5] = 22 }, "denied:unparseable", "denied:unparseable")
    }

    @Test fun probeRow18EdDsaPrimaryWithOidFlipped() {
        val b = SubkeyFixture.build(listOf(SubSpec(1 * day)), now).binary
        val start = EncryptionSubkey.primaryBodyStart(b)
        check((b[start + 6].toInt() and 0xff) == 9) { "not the 9-octet EdDSA OID" }
        probe("row18-eddsa-oid-flipped", b.copyOf().also { it[start + 6 + 9] = (it[start + 6 + 9].toInt() xor 0x01).toByte() }, "denied:binding_prefix", "denied:binding_prefix")
    }

    @Test fun probeRow20RsaExponentTrailingByte() {
        val b = rsaRing(2048)
        val start = EncryptionSubkey.primaryBodyStart(b)
        val body = b.copyOfRange(start, start + primaryBodyLen(b))
        probe("row20-rsa-exponent-trailing-0x00", withPrimaryBody(b, body + byteArrayOf(0)), "denied:binding_prefix", "denied:binding_prefix")
    }

    @Test fun probeRow21RsaSmallModulus512() {
        probe("row21-rsa-512-untouched", rsaRing(512), "usable", "usable")
    }

    @Test fun probeControlRsa2048Untouched() {
        probe("control-rsa-2048-untouched", rsaRing(2048), "usable", "usable")
    }
}
