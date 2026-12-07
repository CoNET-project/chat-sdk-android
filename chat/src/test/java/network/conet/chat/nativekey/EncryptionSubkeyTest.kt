package network.conet.chat.nativekey

import org.bouncycastle.bcpg.sig.KeyFlags
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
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
}
