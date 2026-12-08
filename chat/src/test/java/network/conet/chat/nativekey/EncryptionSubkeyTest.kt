package network.conet.chat.nativekey

import org.bouncycastle.bcpg.HashAlgorithmTags
import org.bouncycastle.bcpg.PublicKeyAlgorithmTags
import org.bouncycastle.bcpg.sig.KeyFlags
import org.bouncycastle.crypto.generators.Ed25519KeyPairGenerator
import org.bouncycastle.crypto.generators.RSAKeyPairGenerator
import org.bouncycastle.crypto.generators.X25519KeyPairGenerator
import org.bouncycastle.crypto.params.Ed25519KeyGenerationParameters
import org.bouncycastle.crypto.params.RSAKeyGenerationParameters
import org.bouncycastle.crypto.params.X25519KeyGenerationParameters
import org.bouncycastle.openpgp.PGPKeyRingGenerator
import org.bouncycastle.openpgp.PGPSignature
import org.bouncycastle.openpgp.PGPSignatureSubpacketGenerator
import org.bouncycastle.openpgp.operator.bc.BcPGPContentSignerBuilder
import org.bouncycastle.openpgp.operator.bc.BcPGPDigestCalculatorProvider
import org.bouncycastle.openpgp.operator.bc.BcPGPKeyPair
import java.math.BigInteger
import java.security.SecureRandom
import java.util.Date
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** The encryption subkey OpenPGP selects (the PWA's getEncryptionKey): the newest valid encryption subkey; none or a tie is ambiguous (null). */
class EncryptionSubkeyTest {
    private val day = 86_400_000L
    private val now = System.currentTimeMillis()

    @Test fun newestValidEncryptionSubkeyIsSelected() {
        val k = SubkeyFixture.build(
            listOf(
                SubSpec(20 * day), // A: the first subkey, valid, old
                SubSpec(1 * day), // B: the newest VALID encryption subkey
                SubSpec(2 * day, expireSec = 86_400), // C: created before B, expired
                SubSpec(12 * 3_600_000L, expireSec = 3_600), // D: the newest created, but expired
            ),
            now,
        )
        val s = EncryptionSubkey.select(k.armor, now)
        assertNotNull(s)
        assertEquals(k.subFingerprints[1], s!!.fingerprint)
        assertEquals(k.subKeyIds[1], s.keyId)
    }

    @Test fun signOnlyNewestSubkeyIsNotChosen() {
        val k = SubkeyFixture.build(
            listOf(
                SubSpec(5 * day), // A: a valid encryption subkey
                SubSpec(1 * day, flags = KeyFlags.SIGN_DATA), // B: newest, but a signing key only
            ),
            now,
        )
        assertEquals(k.subFingerprints[0], EncryptionSubkey.select(k.armor, now)?.fingerprint)
    }

    @Test fun noEncryptionSubkeyIsNull() {
        val k = SubkeyFixture.build(listOf(SubSpec(1 * day, flags = KeyFlags.SIGN_DATA)), now)
        assertNull(EncryptionSubkey.select(k.armor, now))
    }

    @Test fun onlyExpiredSubkeysIsNull() {
        val k = SubkeyFixture.build(listOf(SubSpec(2 * day, expireSec = 86_400)), now)
        assertNull(EncryptionSubkey.select(k.armor, now))
    }

    @Test fun tiedNewestCreationIsAmbiguousNull() {
        val k = SubkeyFixture.build(listOf(SubSpec(1 * day), SubSpec(1 * day)), now)
        assertNull(EncryptionSubkey.select(k.armor, now))
    }

    @Test fun primaryOnlyKeyIsNullNotThePrimary() {
        val k = SubkeyFixture.build(emptyList(), now)
        assertNull(EncryptionSubkey.select(k.armor, now))
    }

    @Test fun garbageArmorIsNull() {
        assertNull(EncryptionSubkey.select("not an armor", now))
    }

    /**
     * The subkey binding signature is verified against the primary key (OpenPGP's rule; a subkey whose binding does not verify is not usable).
     * The control is the same single-subkey key untouched: it is selected. Flipping one bit of the last packet byte (the binding signature's
     * value) must not be trusted.
     */
    @Test fun subkeyWithTamperedBindingSignatureIsNotTrusted() {
        val k = SubkeyFixture.build(listOf(SubSpec(1 * day)), now)
        assertEquals(k.subFingerprints[0], EncryptionSubkey.selectBytes(k.binary, now)?.fingerprint)
        val bad = k.binary.copyOf()
        bad[bad.size - 1] = (bad[bad.size - 1].toInt() xor 0x01).toByte()
        assertNull(EncryptionSubkey.selectBytes(bad, now))
    }

    /** The control: an untouched binding signature is usable, so the changes in the tests below are the only difference. */
    @Test fun anUntouchedBindingSignatureIsUsable() {
        val k = SubkeyFixture.build(listOf(SubSpec(1 * day)), now)
        assertTrue(EncryptionSubkey.soleBytes(k.binary, now) is EncryptionSubkey.Reading.Usable)
    }

    /**
     * A one-byte flip in any segment of the binding signature (the signed part, the digest prefix, the MPIs) gives no usable key. The unhashed area
     * is not covered by the signature, so it is not in these segments.
     */
    @Test fun aOneByteFlipInAnySegmentOfTheBindingSignatureIsNotUsable() {
        val k = SubkeyFixture.build(listOf(SubSpec(1 * day)), now)
        val segments = EncryptionSubkey.bindingSegments(k.binary)
        assertEquals(1, segments.size)
        val s = segments[0]
        for (at in s.signed.toList() + s.prefix.toList() + s.mpi.toList()) {
            val bad = k.binary.copyOf()
            bad[at] = (bad[at].toInt() xor 0x01).toByte()
            assertFalse("byte $at", EncryptionSubkey.soleBytes(bad, now) is EncryptionSubkey.Reading.Usable)
        }
    }

    /** The digest prefix (the left 16 bits of the signed digest) is compared explicitly; a flipped prefix is a mismatch. */
    @Test fun aFlippedDigestPrefixIsDeniedAsBindingPrefix() {
        val k = SubkeyFixture.build(listOf(SubSpec(1 * day)), now)
        val bad = k.binary.copyOf()
        val at = EncryptionSubkey.bindingSegments(k.binary)[0].prefix.first
        bad[at] = (bad[at].toInt() xor 0x80).toByte()
        val reading = EncryptionSubkey.soleBytes(bad, now)
        assertTrue(reading is EncryptionSubkey.Reading.Denied)
        assertEquals("binding_prefix", (reading as EncryptionSubkey.Reading.Denied).reason)
    }

    /** The reading as one line, for a failure message: the kind and the reason. */
    private fun reasonOf(r: EncryptionSubkey.Reading): String = when (r) {
        is EncryptionSubkey.Reading.Usable -> "usable"
        is EncryptionSubkey.Reading.Denied -> "denied:${r.reason}"
    }

    /** A binding signature hashed with something other than SHA-256, 384 or 512 fails verification on this side: denied. */
    @Test fun anUnsupportedHashAlgorithmIsDenied() {
        val k = SubkeyFixture.build(listOf(SubSpec(1 * day)), now)
        val bad = k.binary.copyOf()
        bad[EncryptionSubkey.bindingSegments(k.binary)[0].signed.first + 3] = 2 // the hash algorithm byte: SHA-1
        assertEquals("denied:binding_hash", reasonOf(EncryptionSubkey.soleBytes(bad, now)))
    }

    /**
     * A binding signature by an algorithm the registry knows, which this side does not verify (ID 27), is a failed verification: denied.
     */
    @Test fun anUnsupportedSignatureAlgorithmIsDenied() {
        val k = SubkeyFixture.build(listOf(SubSpec(1 * day)), now)
        val bad = k.binary.copyOf()
        bad[EncryptionSubkey.bindingSegments(k.binary)[0].signed.first + 2] = 27 // the public-key algorithm byte: a known ID not verified here
        assertEquals("denied:sig_algorithm", reasonOf(EncryptionSubkey.soleBytes(bad, now)))
    }

    /** A binding signature by an ID that is neither registered nor experimental cannot be parsed: denied. */
    @Test fun anUnknownSignatureAlgorithmIdIsDenied() {
        val k = SubkeyFixture.build(listOf(SubSpec(1 * day)), now)
        val bad = k.binary.copyOf()
        bad[EncryptionSubkey.bindingSegments(k.binary)[0].signed.first + 2] = 99 // the public-key algorithm byte: not in the registry
        assertEquals("denied:unknown_algorithm", reasonOf(EncryptionSubkey.soleBytes(bad, now)))
    }

    /**
     * The experimental public-key algorithm IDs 100 to 110 are not verified here: a binding signature by one of them is a failed verification (denied, * never Usable). The ID just outside the range, 111, is not in the registry and is denied.
     */
    @Test fun anExperimentalPublicKeyAlgorithmIsDenied() {
        val k = SubkeyFixture.build(listOf(SubSpec(1 * day)), now)
        for (id in listOf(100, 105, 110)) {
            val bad = k.binary.copyOf()
            bad[EncryptionSubkey.bindingSegments(k.binary)[0].signed.first + 2] = id.toByte() // the public-key algorithm byte: an experimental ID
            assertEquals("id $id", "denied:sig_algorithm", reasonOf(EncryptionSubkey.soleBytes(bad, now)))
        }
        val above = k.binary.copyOf()
        above[EncryptionSubkey.bindingSegments(k.binary)[0].signed.first + 2] = 111.toByte() // just outside the range: not in the registry
        assertEquals("denied:unknown_algorithm", reasonOf(EncryptionSubkey.soleBytes(above, now)))
    }

    /** A pinned primary whose old encryption subkey has passed its expiry still chooses the new encryption subkey, which is valid (pass_same). */
    @Test fun aPinnedPrimaryWithAnExpiredOldSubkeyAndAValidNewSubkeyPassesSame() {
        val k = SubkeyFixture.build(listOf(SubSpec(2 * day, expireSec = 3_600), SubSpec(1 * day)), now)
        val r = EncryptionSubkey.pinnedChoiceBytes(k.binary, now)
        assertTrue(reasonOf(r), r is EncryptionSubkey.Reading.Usable)
        assertEquals(k.subFingerprints[1], (r as EncryptionSubkey.Reading.Usable).selected.fingerprint)
    }

    /** A pinned primary whose old encryption subkey is revoked still chooses the new encryption subkey, which is valid (pass_same). */
    @Test fun aPinnedPrimaryWithARevokedOldSubkeyAndAValidNewSubkeyPassesSame() {
        val bytes = SubkeyFixture.revokedBinary(listOf(SubSpec(2 * day), SubSpec(1 * day)), revokedIndex = 0, nowMs = now)
        assertTrue(reasonOf(EncryptionSubkey.pinnedChoiceBytes(bytes, now)), EncryptionSubkey.pinnedChoiceBytes(bytes, now) is EncryptionSubkey.Reading.Usable)
    }

    /** An expired subkey that is not for encryption does not count: the pinned primary is judged on its encryption subkey (pass_same). */
    @Test fun aPinnedPrimaryWithAnExpiredSignOnlySubkeyAndAValidEncryptionSubkeyPassesSame() {
        val k = SubkeyFixture.build(listOf(SubSpec(2 * day, flags = KeyFlags.SIGN_DATA, expireSec = 3_600), SubSpec(1 * day)), now)
        assertTrue(reasonOf(EncryptionSubkey.pinnedChoiceBytes(k.binary, now)), EncryptionSubkey.pinnedChoiceBytes(k.binary, now) is EncryptionSubkey.Reading.Usable)
    }

    /** A binding signature that does not verify on a sign-only subkey denies the pinned choice: a binding is checked on every subkey. */
    @Test fun aBindingThatFailsOnASignOnlySubkeyDeniesThePinnedChoice() {
        val k = SubkeyFixture.build(listOf(SubSpec(2 * day, flags = KeyFlags.SIGN_DATA), SubSpec(1 * day)), now)
        val bad = k.binary.copyOf()
        val at = EncryptionSubkey.bindingSegments(k.binary)[0].prefix.first
        bad[at] = (bad[at].toInt() xor 0x80).toByte()
        assertEquals("denied:binding_prefix", reasonOf(EncryptionSubkey.pinnedChoiceBytes(bad, now)))
    }

    /** A binding signature that does not verify on a sibling subkey denies the selection; the valid subkey is not chosen. */
    @Test fun aBindingThatFailsOnASiblingSubkeyDeniesTheSelection() {
        val k = SubkeyFixture.build(listOf(SubSpec(2 * day), SubSpec(1 * day)), now)
        val bad = k.binary.copyOf()
        val at = EncryptionSubkey.bindingSegments(k.binary)[1].prefix.first
        bad[at] = (bad[at].toInt() xor 0x80).toByte()
        assertEquals("denied:binding_prefix", reasonOf(EncryptionSubkey.pinnedChoiceBytes(bad, now)))
    }

    /**
     * Order does not decide the pinned choice: sub 0 uses an unsupported hash (SHA-1, denied) and sub 1 is invalid (flipped digest
     * prefix). Either failure denies the choice, whichever comes first.
     */
    @Test fun anUnsupportedBeforeAnInvalidBindingDeniesThePinnedChoice() {
        val k = SubkeyFixture.build(listOf(SubSpec(2 * day), SubSpec(1 * day)), now)
        val bad = k.binary.copyOf()
        bad[EncryptionSubkey.bindingSegments(k.binary)[0].signed.first + 3] = 2 // sub 0: hash SHA-1, not verified here
        val at = EncryptionSubkey.bindingSegments(k.binary)[1].prefix.first
        bad[at] = (bad[at].toInt() xor 0x80).toByte() // sub 1: invalid digest prefix
        assertTrue(EncryptionSubkey.pinnedChoiceBytes(bad, now) is EncryptionSubkey.Reading.Denied)
    }

    /** The same pair in the other order: an invalid binding first, an unsupported one second; still denied (aligned with iOS). */
    @Test fun anInvalidBeforeAnUnsupportedBindingDeniesThePinnedChoice() {
        val k = SubkeyFixture.build(listOf(SubSpec(2 * day), SubSpec(1 * day)), now)
        val bad = k.binary.copyOf()
        val at = EncryptionSubkey.bindingSegments(k.binary)[0].prefix.first
        bad[at] = (bad[at].toInt() xor 0x80).toByte() // sub 0: invalid digest prefix
        bad[EncryptionSubkey.bindingSegments(k.binary)[1].signed.first + 3] = 2 // sub 1: hash SHA-1, not verified here
        assertTrue(EncryptionSubkey.pinnedChoiceBytes(bad, now) is EncryptionSubkey.Reading.Denied)
    }

    /** Unsupported bindings on every subkey are a failed verification too: the pinned choice is denied, never unconfirmed. */
    @Test fun allUnsupportedBindingsAreDeniedOnThePinnedChoice() {
        val k = SubkeyFixture.build(listOf(SubSpec(2 * day), SubSpec(1 * day)), now)
        val bad = k.binary.copyOf()
        for (i in 0..1) bad[EncryptionSubkey.bindingSegments(k.binary)[i].signed.first + 3] = 2 // both: hash SHA-1
        assertEquals("denied:binding_hash", reasonOf(EncryptionSubkey.pinnedChoiceBytes(bad, now)))
    }

    /**
     * Each registered ID this side does not support (1 RSA, 2, 3, 16, 17, 19) is denied as sig_algorithm (only EdDSA 22 is verified). The label
     * pins the support set: under a supported ID (22) the same fixture would fail on binding_algorithm instead.
     */
    @Test fun eachUnsupportedRegisteredSignatureAlgorithmIsDenied() {
        val k = SubkeyFixture.build(listOf(SubSpec(1 * day)), now)
        for (id in listOf(1, 2, 3, 16, 17, 19)) {
            val bad = k.binary.copyOf()
            bad[EncryptionSubkey.bindingSegments(k.binary)[0].signed.first + 2] = id.toByte()
            assertEquals("id $id", "denied:sig_algorithm", reasonOf(EncryptionSubkey.soleBytes(bad, now)))
            assertEquals("id $id pinned", "denied:sig_algorithm", reasonOf(EncryptionSubkey.pinnedChoiceBytes(bad, now)))
        }
    }

    /** Each non-SHA-2 hash (MD5 1, SHA-1 2, SHA-224 11) is a failed verification on both paths: denied. */
    @Test fun eachNonSha2HashIsDenied() {
        val k = SubkeyFixture.build(listOf(SubSpec(1 * day)), now)
        for (h in listOf(1, 2, 11)) {
            val bad = k.binary.copyOf()
            bad[EncryptionSubkey.bindingSegments(k.binary)[0].signed.first + 3] = h.toByte()
            assertEquals("hash $h", "denied:binding_hash", reasonOf(EncryptionSubkey.soleBytes(bad, now)))
            assertEquals("hash $h pinned", "denied:binding_hash", reasonOf(EncryptionSubkey.pinnedChoiceBytes(bad, now)))
        }
    }

    /** A primary whose algorithm byte is one this side does not support is denied, not unconfirmed. */
    @Test fun eachUnsupportedPrimaryAlgorithmIsDenied() {
        val k = SubkeyFixture.build(listOf(SubSpec(1 * day)), now)
        val start = EncryptionSubkey.primaryBodyStart(k.binary)
        for (id in listOf(2, 3, 16, 17, 19, 100)) {
            val bad = k.binary.copyOf()
            bad[start + 5] = id.toByte() // primary body: version, 4 creation octets, then the algorithm
            assertTrue("id $id", EncryptionSubkey.soleBytes(bad, now) is EncryptionSubkey.Reading.Denied)
            assertTrue("id $id pinned", EncryptionSubkey.pinnedChoiceBytes(bad, now) is EncryptionSubkey.Reading.Denied)
        }
    }

    /** An EdDSA primary with one RSA encryption subkey, its binding signed by the primary: the subkey is not the SDK's ECDH (18) subkey. */
    private fun rsaSubkeyRing(): ByteArray {
        val random = SecureRandom()
        val ed = Ed25519KeyPairGenerator().apply { init(Ed25519KeyGenerationParameters(random)) }.generateKeyPair()
        val master = BcPGPKeyPair(PublicKeyAlgorithmTags.EDDSA_LEGACY, ed, Date(now - 30 * day))
        val masterHashed = PGPSignatureSubpacketGenerator().apply { setKeyFlags(false, KeyFlags.CERTIFY_OTHER or KeyFlags.SIGN_DATA) }.generate()
        val gen = PGPKeyRingGenerator(
            PGPSignature.POSITIVE_CERTIFICATION, master, "synthetic-rsa-subkey", BcPGPDigestCalculatorProvider().get(HashAlgorithmTags.SHA1),
            masterHashed, null, BcPGPContentSignerBuilder(master.publicKey.algorithm, HashAlgorithmTags.SHA256), null,
        )
        val kg = RSAKeyPairGenerator()
        kg.init(RSAKeyGenerationParameters(BigInteger.valueOf(65537), random, 2048, 80))
        val sub = BcPGPKeyPair(PublicKeyAlgorithmTags.RSA_GENERAL, kg.generateKeyPair(), Date(now - day))
        val hashed = PGPSignatureSubpacketGenerator().apply { setKeyFlags(false, KeyFlags.ENCRYPT_COMMS or KeyFlags.ENCRYPT_STORAGE) }.generate()
        gen.addSubKey(sub, hashed, null)
        return gen.generatePublicKeyRing().encoded
    }

    /** A valid EdDSA primary whose encryption subkey is not ECDH (18) is denied on the sole and the pinned path, whatever the binding signature says. */
    @Test fun aNonEcdhEncryptionSubkeyIsDeniedOnTheSoleAndPinnedPaths() {
        val b = rsaSubkeyRing()
        assertEquals("denied:subkey_algorithm", reasonOf(EncryptionSubkey.soleBytes(b, now)))
        assertEquals("denied:subkey_algorithm", reasonOf(EncryptionSubkey.pinnedChoiceBytes(b, now)))
    }

    /**
     * An EdDSA primary with an ECDH (18) encryption subkey and a newer EdDSA signing subkey, bound by the primary. The signing subkey is not the SDK's
     * ECDH (18) subkey, so the key is outside the verifiable set.
     */
    private fun eddsaSigningSubkeyRing(): ByteArray {
        val random = SecureRandom()
        val ed = Ed25519KeyPairGenerator().apply { init(Ed25519KeyGenerationParameters(random)) }.generateKeyPair()
        val master = BcPGPKeyPair(PublicKeyAlgorithmTags.EDDSA_LEGACY, ed, Date(now - 30 * day))
        val masterHashed = PGPSignatureSubpacketGenerator().apply { setKeyFlags(false, KeyFlags.CERTIFY_OTHER or KeyFlags.SIGN_DATA) }.generate()
        val gen = PGPKeyRingGenerator(
            PGPSignature.POSITIVE_CERTIFICATION, master, "synthetic-eddsa-signing-subkey", BcPGPDigestCalculatorProvider().get(HashAlgorithmTags.SHA1),
            masterHashed, null, BcPGPContentSignerBuilder(master.publicKey.algorithm, HashAlgorithmTags.SHA256), null,
        )
        val x = X25519KeyPairGenerator().apply { init(X25519KeyGenerationParameters(random)) }.generateKeyPair()
        val encHashed = PGPSignatureSubpacketGenerator().apply { setKeyFlags(false, KeyFlags.ENCRYPT_COMMS or KeyFlags.ENCRYPT_STORAGE) }.generate()
        gen.addSubKey(BcPGPKeyPair(PublicKeyAlgorithmTags.ECDH, x, Date(now - 2 * day)), encHashed, null)
        val signing = Ed25519KeyPairGenerator().apply { init(Ed25519KeyGenerationParameters(random)) }.generateKeyPair()
        val signHashed = PGPSignatureSubpacketGenerator().apply { setKeyFlags(false, KeyFlags.SIGN_DATA) }.generate()
        gen.addSubKey(BcPGPKeyPair(PublicKeyAlgorithmTags.EDDSA_LEGACY, signing, Date(now - day)), signHashed, null)
        return gen.generatePublicKeyRing().encoded
    }

    /**
     * The negative control: a newer EdDSA signing subkey must not be skipped on the selection path. Any subkey that is not ECDH (18) denies the
     * selection, as it already does on the sole and the pinned path.
     */
    @Test fun anEdDsaSigningSubkeyDeniesTheEncryptionSelection() {
        val b = eddsaSigningSubkeyRing()
        assertEquals("denied:subkey_algorithm", reasonOf(EncryptionSubkey.selectableBytes(b, now)))
        assertEquals("denied:subkey_algorithm", reasonOf(EncryptionSubkey.pinnedChoiceBytes(b, now)))
        assertEquals("denied:multiple_subkeys", reasonOf(EncryptionSubkey.soleBytes(b, now)))
    }

    /**
     * The positive control: the SDK's form (EdDSA 22 primary, one ECDH 18 encryption subkey, SHA-2) is usable on every path, so the deny above is the
     * subkey algorithm and not the fixture.
     */
    @Test fun theSdkKeyFormIsUsableOnEverySelectionPath() {
        val k = SubkeyFixture.build(listOf(SubSpec(1 * day)), now)
        assertEquals(k.subFingerprints[0], EncryptionSubkey.selectBytes(k.binary, now)?.fingerprint)
        assertTrue(reasonOf(EncryptionSubkey.soleBytes(k.binary, now)), EncryptionSubkey.soleBytes(k.binary, now) is EncryptionSubkey.Reading.Usable)
        assertTrue(reasonOf(EncryptionSubkey.pinnedChoiceBytes(k.binary, now)), EncryptionSubkey.pinnedChoiceBytes(k.binary, now) is EncryptionSubkey.Reading.Usable)
    }

    /** The only subkey expired is denied on first contact. */
    @Test fun anExpiredOnlySubkeyIsDeniedOnFirstContact() {
        val k = SubkeyFixture.build(listOf(SubSpec(2 * day, expireSec = 3_600)), now)
        assertEquals("denied:expired", reasonOf(EncryptionSubkey.soleBytes(k.binary, now)))
    }

    /** The only subkey revoked is denied on first contact. */
    @Test fun aRevokedOnlySubkeyIsDeniedOnFirstContact() {
        val bytes = SubkeyFixture.revokedBinary(listOf(SubSpec(2 * day)), revokedIndex = 0, nowMs = now)
        assertEquals("denied:revoked", reasonOf(EncryptionSubkey.soleBytes(bytes, now)))
    }

    /** A primary key packet whose body is under 16 bytes is denied before the parser reads the keys. */
    @Test fun aPrimaryBodyUnder16BytesIsDenied() {
        assertEquals("denied:primary_body", reasonOf(EncryptionSubkey.soleBytes(primaryOnlyRing(15), now)))
        assertEquals("denied:primary_body", reasonOf(EncryptionSubkey.selectableBytes(primaryOnlyRing(15), now)))
    }

    /** A primary key body of exactly 16 bytes is not the short-body deny; it is denied, if at all, for some other reason. */
    @Test fun aPrimaryBodyOf16BytesIsNotTheShortBodyDeny() {
        assertFalse("denied:primary_body" == reasonOf(EncryptionSubkey.soleBytes(primaryOnlyRing(16), now)))
    }

    /**
     * The sixteen-octet primary is read, not refused as short (the same fixture as the iOS side). Its binding does not verify, so the key is denied on
     * every path: the sole path, the selection of a pin, and the pinned choice.
     */
    @Test fun aPrimaryBodyOfExactlySixteenOctetsIsReadAndDenied() {
        val bytes = SubkeyFixture.sixteenOctetPrimaryRing()
        for (reading in listOf(EncryptionSubkey.soleBytes(bytes, now), EncryptionSubkey.selectableBytes(bytes, now), EncryptionSubkey.pinnedChoiceBytes(bytes, now))) {
            val r = reasonOf(reading)
            assertTrue(r, r.startsWith("denied:") && r != "denied:primary_body")
        }
    }

    /** A bare primary key packet (old format, two-octet length) whose body is [size] bytes: version 4, a creation time, the EdDSA legacy ID, filler. */
    private fun primaryOnlyRing(size: Int): ByteArray {
        val body = ByteArray(size)
        body[0] = 4
        body[5] = 22
        return byteArrayOf(0x99.toByte(), (size shr 8).toByte(), size.toByte()) + body
    }

    /** A version 6 primary key is not read here: denied by the version check (the parser reads it, the version is not 4). */
    @Test fun aV6KeyIsDenied() {
        val k = SubkeyFixture.build(listOf(SubSpec(1 * day)), now)
        val bad = k.binary.copyOf()
        bad[EncryptionSubkey.primaryBodyStart(k.binary)] = 6
        val reading = reasonOf(EncryptionSubkey.soleBytes(bad, now))
        assertEquals("denied:primary_version", reading)
    }

    /**
     * An MPI bit count must be the bit length of its value. One count off within the same byte count reads the same value to a parser that takes
     * bytes, so BouncyCastle accepts it; it is denied here.
     */
    @Test fun aNonCanonicalMpiBitCountIsDenied() {
        val k = SubkeyFixture.build(listOf(SubSpec(1 * day)), now)
        val at = EncryptionSubkey.bindingSegments(k.binary)[0].mpi.first
        val bad = k.binary.copyOf()
        val bits = ((bad[at].toInt() and 0xff) shl 8) or (bad[at + 1].toInt() and 0xff)
        val declared = if (bits % 8 == 0) bits - 1 else bits + 1
        bad[at] = (declared shr 8).toByte()
        bad[at + 1] = declared.toByte()
        val reading = EncryptionSubkey.soleBytes(bad, now)
        assertTrue(reading is EncryptionSubkey.Reading.Denied)
        assertEquals("binding_mpi", (reading as EncryptionSubkey.Reading.Denied).reason)
    }
}
