package network.conet.chat.nativekey

import network.conet.chat.BeamioChatPgpStore
import org.bouncycastle.bcpg.ArmoredOutputStream
import org.bouncycastle.bcpg.HashAlgorithmTags
import org.bouncycastle.bcpg.PublicKeyAlgorithmTags
import org.bouncycastle.bcpg.sig.KeyFlags
import org.bouncycastle.crypto.generators.Ed25519KeyPairGenerator
import org.bouncycastle.crypto.params.Ed25519KeyGenerationParameters
import org.bouncycastle.openpgp.PGPKeyRingGenerator
import org.bouncycastle.openpgp.PGPSignature
import org.bouncycastle.openpgp.PGPSignatureSubpacketGenerator
import org.bouncycastle.openpgp.operator.bc.BcPGPContentSignerBuilder
import org.bouncycastle.openpgp.operator.bc.BcPGPDigestCalculatorProvider
import org.bouncycastle.openpgp.operator.bc.BcPGPKeyPair
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.security.SecureRandom
import java.util.Date

/**
 * J751 A2 (Peter 2026-12-08, iOS ca41b50 recoverOrRotate): the four rotation classes of the chain backup, each on its own, and the negatives that
 * never rotate or write: a registration or IPFS backup that cannot be read, a local source that cannot be read, a key with no subkey, a foreign
 * account's local copy (which does not block), and a registration that moved after the rotation permit. Each case runs the real [AutoRecovery]
 * with a real key and counted vault and K_pgp stores.
 */
class RotationFourClassesTest {
    @Before
    fun reset() = FirstIdentityCoordinator.resetAttemptsForTests()

    private val password = "pw"

    private val classes = listOf("backup_missing", "backup_undecryptable", "invalid_private", "fingerprint_mismatch")

    /** The chain-backup state each class must produce in AutoRecovery (ROTATE_CHAIN_STATES). */
    private val sourceOf = mapOf(
        "backup_missing" to "absent",
        "backup_undecryptable" to "auth_failed",
        "invalid_private" to "invalid_private",
        "fingerprint_mismatch" to "identity_mismatch",
    )

    /** The backup text of one class. [foreign] is another key of the same account (the registration is the key [own] of the test). */
    private fun backupFor(name: String, foreign: RecPgp): String = when (name) {
        "backup_missing" -> ""
        "backup_undecryptable" -> NativePgpBackup.encryptArmor("different", "not a key".toByteArray(), ByteArray(12))
        "invalid_private" -> NativePgpBackup.encryptArmor(password, "not a private key".toByteArray(), ByteArray(12))
        "fingerprint_mismatch" -> NativePgpBackup.encryptArmor(password, foreign.privateArmor.toByteArray(Charsets.UTF_8), ByteArray(12))
        else -> error("no backup for $name")
    }

    /** A chain whose registration is [registered]. [chainOk] false: the registration is unreadable. [backupOk] false: the backup (IPFS) is unreadable. */
    private fun chainOf(w: FiWorld, registered: RecPgp, backup: String, chainOk: Boolean = true, backupOk: Boolean = true): AddressPgpChain {
        val record = if (chainOk) AddressPgpRead.Record("", registered.publicArmor, "", exists = true) else null
        return AddressPgpChain(chainOk, backupOk = backupOk, record = record, backup = backup, block = 1L,
            account = w.account.lowercase(), contract = AddressPgpConfig.default.contract.lowercase(), source = RegisteredPgpKey.Source.SINGLE)
    }

    private fun recover(
        w: FiWorld,
        chain: PgpRestoreChain,
        k: AccountPgpK = w.k,
        legacy: BeamioChatPgpStore.LegacyCopy? = null,
        signer: RecoveryChallengeGate.ChallengeSigner? = null,
    ): AutoRecovery.Outcome = AutoRecovery.recover(w.account, w.dev.active, k, chain, legacy, { listOf(password) }, 1L, w.random, signer) { LockState.UNLOCKED }

    /** The chain backup of [key] (the registered identity of the test) sealed with the account key, as a legacy backup is. */
    private fun sealedOf(key: RecPgp): String = NativePgpBackup.encryptArmor(password, key.privateArmor.toByteArray(Charsets.UTF_8), ByteArray(12))

    /** Nothing reached the vault or K_pgp: no write, delete or rename. */
    private fun assertNothingWritten(w: FiWorld) {
        assertTrue("no vault write", w.files.map.isEmpty())
        assertNull("no K_pgp write", w.k.read(w.account, PgpMigrationPolicy.WORKSPACE))
    }

    /** A private key with the master key only (no subkey), armored: the shape a backup holds after a broken export. */
    @Suppress("DEPRECATION")
    private fun primaryOnlyArmor(account: String, random: SecureRandom): String {
        val ed = Ed25519KeyPairGenerator().apply { init(Ed25519KeyGenerationParameters(random)) }.generateKeyPair()
        val master = BcPGPKeyPair(PublicKeyAlgorithmTags.EDDSA_LEGACY, ed, Date())
        val masterHashed = PGPSignatureSubpacketGenerator().apply { setKeyFlags(false, KeyFlags.CERTIFY_OTHER or KeyFlags.SIGN_DATA) }.generate()
        val gen = PGPKeyRingGenerator(
            PGPSignature.POSITIVE_CERTIFICATION, master, account, BcPGPDigestCalculatorProvider().get(HashAlgorithmTags.SHA1),
            masterHashed, null, BcPGPContentSignerBuilder(master.publicKey.algorithm, HashAlgorithmTags.SHA256), null,
        )
        val priv = ByteArrayOutputStream().also { out -> ArmoredOutputStream.builder().clearHeaders().build(out).use { gen.generateSecretKeyRing().encode(it) } }
        return priv.toString(Charsets.UTF_8.name())
    }

    // ---- the four classes are decided, and the decision writes nothing here --------------------------------------------------------------

    @Test
    fun eachOfTheFourClassesIsDecidedAndNamesItsChainSourceWithoutWriting() {
        for (name in classes) {
            val w = FiWorld()
            val own = RecKeys.generate(w.account, w.random)
            val foreign = RecKeys.generate(w.account, w.random)
            val out = recover(w, chainOf(w, own, backupFor(name, foreign)))
            assertTrue("$name: decided for a replacement", out.definitive)
            assertEquals(name, sourceOf[name], out.sources["chain_backup"])
            assertNothingWritten(w)
        }
    }

    @Test
    fun aForeignAccountsLocalCopyDoesNotBlockAFourClassRotation() {
        val w = FiWorld()
        val own = RecKeys.generate(w.account, w.random)
        val foreign = RecKeys.generate(w.account, w.random)
        val copy = BeamioChatPgpStore.LegacyCopy("0x" + "cd".repeat(20), foreign.privateArmor, foreign.publicArmor)
        val out = recover(w, chainOf(w, own, ""), legacy = copy)
        assertEquals("account_mismatch", out.sources["legacy_store"])
        assertTrue("the foreign copy is decided; backup_missing still rotates", out.definitive)
        assertNothingWritten(w)
    }

    // ---- read failures and undecided sources never rotate and never write ---------------------------------------------------------------

    @Test
    fun aRegistrationThatCannotBeReadDecidesNothingForAnyClass() {
        for (name in classes) {
            val w = FiWorld()
            val own = RecKeys.generate(w.account, w.random)
            val foreign = RecKeys.generate(w.account, w.random)
            val out = recover(w, chainOf(w, own, backupFor(name, foreign), chainOk = false, backupOk = false))
            assertFalse("$name: a chain read that fails is retried, never rotated", out.definitive)
            assertEquals("pgp_migration_retry", out.expect.action)
            assertNothingWritten(w)
        }
    }

    @Test
    fun anIpfsOrBackupReadThatFailsDecidesNothingForAnyClass() {
        for (name in classes) {
            val w = FiWorld()
            val own = RecKeys.generate(w.account, w.random)
            val foreign = RecKeys.generate(w.account, w.random)
            val out = recover(w, chainOf(w, own, backupFor(name, foreign), backupOk = false))
            assertFalse("$name: an undetermined backup read is never rotated", out.definitive)
            assertEquals("unreadable", out.sources["chain_backup"])
            assertNothingWritten(w)
        }
    }

    @Test
    fun anUnreadableLocalSourceBlocksEveryClass() {
        val unreadable = AccountPgpK(object : AccountPgpKBackend {
            override fun get(name: String): String? = throw IOException("temporary")
            override fun put(name: String, value: String) = false
            override fun names(): Set<String> = throw IOException("temporary")
            override fun remove(name: String) = false
        })
        for (name in classes) {
            val w = FiWorld()
            val own = RecKeys.generate(w.account, w.random)
            val foreign = RecKeys.generate(w.account, w.random)
            val out = recover(w, chainOf(w, own, backupFor(name, foreign)), k = unreadable)
            assertFalse("$name: an unreadable K_pgp is undecided, never rotated", out.definitive)
            assertEquals("unreadable", out.sources["k_pgp"])
            assertNothingWritten(w)
        }
    }

    @Test
    fun aBackupKeyWithoutASubkeyIsUnparseableAndNeverAFingerprintMismatch() {
        val w = FiWorld()
        val own = RecKeys.generate(w.account, w.random)
        val primaryOnly = primaryOnlyArmor(w.account, w.random)
        assertNotNull("the armor parses, so the refusal comes from the subkey step", NativePgp.parseSecret(primaryOnly))
        val out = recover(w, chainOf(w, own, NativePgpBackup.encryptArmor(password, primaryOnly.toByteArray(Charsets.UTF_8), ByteArray(12))))
        assertFalse("iOS keyIdentity is nil here: retry, never a rotation", out.definitive)
        assertEquals("parse_unsupported", out.sources["chain_backup"])
        assertNothingWritten(w)
    }

    // ---- a rotation whose registration moved after the permit aborts before any write ------------------------------------------------

    @Test
    fun aRotationWhoseRegistrationMovedAfterThePermitAbortsBeforeAnyWrite() {
        val w = FiWorld()
        val other = w.otherKey()
        val moved = w.otherKey()
        w.keyRead = w.registeredKeyOf(other)
        w.rotationPermit = RotationPermit(other.identity, "empty")
        w.rotationProbe = { RotationPermit(moved.identity, "empty") }
        w.failOnGenerate = true
        assertEquals("recovery_recheck", w.coordinator(FirstIdentityCoordinator.Mode.ROTATE).run().code)
        assertTrue("nothing submitted", w.posts.isEmpty())
        assertNull("nothing pending", w.pendingIdentity())
        assertNull("nothing activated", w.activeIdentity())
    }

    @Test
    fun aRotationWhoseRecheckNoLongerDecidesAbortsBeforeAnyWrite() {
        val w = FiWorld()
        val other = w.otherKey()
        w.keyRead = w.registeredKeyOf(other)
        w.rotationPermit = RotationPermit(other.identity, "empty")
        w.recoveryStillDefinitive = { false }
        w.failOnGenerate = true
        assertEquals("recovery_recheck", w.coordinator(FirstIdentityCoordinator.Mode.ROTATE).run().code)
        assertTrue("nothing submitted", w.posts.isEmpty())
        assertNull("nothing pending", w.pendingIdentity())
    }

    // ---- J751 D304 p4 (J832 condition 1, and the chain-backup negatives of J832 problem 5) ----------------------------------------------

    @Test
    fun aBackupThatDecryptsToBytesThatAreNotUtf8NeverRotatesAndWritesNothing() {
        val w = FiWorld()
        val own = RecKeys.generate(w.account, w.random)
        val notUtf8 = NativePgpBackup.encryptArmor(password, byteArrayOf(0xFF.toByte(), 0xFE.toByte(), 0x00, 0x41), ByteArray(12))
        val out = recover(w, chainOf(w, own, notUtf8))
        assertEquals("invalid_format", out.sources["chain_backup"])
        assertFalse("iOS retries on this plaintext: not a rotation class", out.definitive)
        assertEquals("pgp_migration_retry", out.expect.action)
        assertNothingWritten(w)
        // The same account key and well-formed UTF-8 text without a private key block is still a rotation class.
        val w2 = FiWorld()
        val own2 = RecKeys.generate(w2.account, w2.random)
        val utf8 = NativePgpBackup.encryptArmor(password, "not a private key".toByteArray(Charsets.UTF_8), ByteArray(12))
        val rotates = recover(w2, chainOf(w2, own2, utf8))
        assertEquals("invalid_private", rotates.sources["chain_backup"])
        assertTrue("well-formed UTF-8 without a private key block is invalid_private", rotates.definitive)
    }

    @Test
    fun aChainBackupThatFailsTheSignatureCheckIsUndecidedAndNeverRotates() {
        // The backup holds the registered key, but the challenge is signed by another key: the registered ring cannot verify it.
        val w = FiWorld()
        val own = RecKeys.generate(w.account, w.random)
        val foreign = RecKeys.generate(w.account, w.random)
        val foreignSecret = NativePgp.parseSecret(foreign.privateArmor)!!
        val signedByAnother = RecoveryChallengeGate.ChallengeSigner { _, label, message ->
            NativePgp.signDocument(foreignSecret, "", label, message, NativePgp.SIG_CANONICAL_TEXT)
        }
        val out = recover(w, chainOf(w, own, sealedOf(own)), signer = signedByAnother)
        assertEquals("verify_failed", out.sources["chain_backup"])
        assertFalse("verify_failed is retried, never a rotation", out.definitive)
        assertNothingWritten(w)
    }

    @Test
    fun aChainBackupThatCannotBeSignedIsUndecidedAndNeverRotates() {
        val w = FiWorld()
        val own = RecKeys.generate(w.account, w.random)
        val failing = RecoveryChallengeGate.ChallengeSigner { _, _, _ -> throw IllegalStateException("signing unavailable") }
        val out = recover(w, chainOf(w, own, sealedOf(own)), signer = failing)
        assertEquals("sign_failed", out.sources["chain_backup"])
        assertFalse("sign_failed is retried, never a rotation", out.definitive)
        assertNothingWritten(w)
    }

    @Test
    fun aLockedActiveVaultDecidesNothingEvenWhenTheChainBackupWouldRotateAndWritesNothing() {
        val w = FiWorld()
        val own = RecKeys.generate(w.account, w.random)
        // A record with no marker: the active slot is Locked("marker_missing"), which is not NoKey, so nothing may be decided over it.
        w.files.map[NativePgpVault.recName(w.account)] = ByteArray(16) { 1.toByte() }
        val before = w.files.map.mapValues { it.value.copyOf() }
        // On an empty vault a missing backup on a readable registration is a rotation class; on the locked slot it must not be decided.
        val out = recover(w, chainOf(w, own, ""))
        assertEquals("vault_locked", out.logCode)
        assertFalse("a locked vault is retried, never decided", out.definitive)
        assertEquals("no file added, removed or renamed", before.keys, w.files.map.keys)
        for ((name, bytes) in before) assertTrue("unchanged: $name", bytes.contentEquals(w.files.map[name]))
        assertNull("no K_pgp write", w.k.read(w.account, PgpMigrationPolicy.WORKSPACE))
    }
}
