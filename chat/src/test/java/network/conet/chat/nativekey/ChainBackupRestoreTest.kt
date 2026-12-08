package network.conet.chat.nativekey

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * The chain-backup candidate of the recovery. It only yields a candidate or a reason: whether the key is the registered one is the gate's decision
 * ([RecoveryChallengeGate], tested in `RecoveryChallengeGateTest`), and nothing here writes.
 */
class ChainBackupRestoreTest {
    private class FakeChain(
        private val readable: Boolean = true,
        private val record: PgpIdentity? = null,
        private val backup: String = "",
    ) : PgpRestoreChain {
        override fun chainReadable(): Boolean = readable
        override fun backupReadable(): Boolean = readable
        override fun version(): Long = 0L
        override fun identity(): PgpIdentity? = record
        override fun backupText(): String = backup
        override fun write(identity: PgpIdentity, backupText: String) = throw IllegalStateException("not in this test")
    }

    private val id = PgpIdentity("0011AABB", "0000000000000001")
    private val forms: () -> List<String>? = { listOf("0x" + "11".repeat(32)) }

    @Test
    fun noBackupIsNoBackup() {
        assertEquals(ChainBackupRestore.Candidate.NoBackup, ChainBackupRestore.candidate(FakeChain(record = id, backup = ""), forms))
    }

    @Test
    fun unreadableChainIsUnreadableNotNoBackup() {
        assertEquals(ChainBackupRestore.Candidate.Unreadable, ChainBackupRestore.candidate(FakeChain(readable = false, record = id, backup = "AAAA"), forms))
    }

    @Test
    fun lockedWalletIsUnreadable() {
        assertEquals(ChainBackupRestore.Candidate.Unreadable, ChainBackupRestore.candidate(FakeChain(record = id, backup = "AAAA")) { null })
    }

    @Test
    fun undecryptableBackupIsUndecryptable() {
        // Invalid encoding is not evidence of a wrong account password.
        assertEquals(ChainBackupRestore.Candidate.InvalidFormat, ChainBackupRestore.candidate(FakeChain(record = id, backup = "not-a-backup!"), forms))
    }

    @Test
    fun aBackupThatOpensWithoutAPrivateKeyBlockIsInvalidPrivateNotUndecryptable() {
        // J751 A2: it decrypts with the account key but holds no private key block: iOS invalid_private (a rotation class), not a wrong password.
        val sealed = NativePgpBackup.encryptArmor(forms()!!.single(), "not a private key".toByteArray(), ByteArray(12))
        assertEquals(ChainBackupRestore.Candidate.InvalidPrivate, ChainBackupRestore.candidate(FakeChain(record = id, backup = sealed), forms))
    }

    @Test
    fun historicalAsciiWhitespaceIsAcceptedButUnicodeWhitespaceIsNot() {
        val sealed = NativePgpBackup.encryptArmor(forms()!!.single(),
            "-----BEGIN PGP PRIVATE KEY BLOCK-----".toByteArray(), ByteArray(12))
        val spaced = sealed.chunked(16).joinToString(" \n\t")
        assertTrue(ChainBackupRestore.candidate(FakeChain(record = id, backup = spaced), forms) is ChainBackupRestore.Candidate.Present)
        assertEquals(ChainBackupRestore.Candidate.InvalidFormat,
            ChainBackupRestore.candidate(FakeChain(record = id, backup = sealed.take(8) + '\u00a0' + sealed.drop(8)), forms))
    }

    @Test
    fun aBackupThatOpensToBytesThatAreNotUtf8IsInvalidFormatNotInvalidPrivate() {
        // J751 D304 p4 (J832 condition 1): iOS String(data:encoding:.utf8) is nil for these bytes, so iOS retries; here it is InvalidFormat (retry).
        val notUtf8 = NativePgpBackup.encryptArmor(forms()!!.single(), byteArrayOf(0xFF.toByte(), 0xFE.toByte(), 0x41), ByteArray(12))
        assertEquals(ChainBackupRestore.Candidate.InvalidFormat, ChainBackupRestore.candidate(FakeChain(record = id, backup = notUtf8), forms))
        // The same key with well-formed UTF-8 text that holds no private key block stays invalid_private.
        val utf8 = NativePgpBackup.encryptArmor(forms()!!.single(), "not a private key".toByteArray(Charsets.UTF_8), ByteArray(12))
        assertEquals(ChainBackupRestore.Candidate.InvalidPrivate, ChainBackupRestore.candidate(FakeChain(record = id, backup = utf8), forms))
    }

    @Test
    fun theGlobalOpenPgpFlagStaysFalse() {
        // The recovery gate does not read it; the migration and the first-run import still do.
        assertTrue(!PgpMigrationPolicy.OPENPGP_APPROVED)
        assertTrue(!NativeMigrationCrypto().approved())
    }
}
