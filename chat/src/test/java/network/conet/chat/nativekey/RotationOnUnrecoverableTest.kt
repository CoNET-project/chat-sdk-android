package network.conet.chat.nativekey

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

/**
 * Rotation (0.2.34, decision of 2026-12-02): when the chain holds a registration whose key this device cannot get (no local key, and the chain
 * backup is missing, cannot be decrypted, or does not verify), a new key replaces the registration through the existing registration path, signed
 * by the account's own key, and is read back before it becomes the active identity. The old messages become unreadable; that is accepted.
 */
class RotationOnUnrecoverableTest {
    @Before
    fun reset() = FirstIdentityCoordinator.resetAttemptsForTests()

    @Test fun orphanedPendingRotationRebindsToCurrentChainAndConvergesAfterRestart() {
        val w = FiWorld()
        val old = w.otherKey()
        val pending = w.otherKey()
        w.keyRead = w.registeredKeyOf(old)
        w.rotationPermit = RotationPermit(old.identity, "empty")
        w.files.failWrite = NativePgpVault.pendingMetaName(w.account)
        w.identity = { if (w.posts.isEmpty()) w.registeredOn(old.identity) else w.registeredOn(pending.identity) }
        w.injectedKey = pending
        assertEquals("retry_later:pending_meta_write_failed", w.coordinator(FirstIdentityCoordinator.Mode.ROTATE).run().code)
        assertEquals(pending.identity.subkeyKeyId, w.pendingIdentity()!!.subkeyKeyId)
        assertTrue(w.posts.isEmpty())
        w.files.failWrite = null
        w.dev = PgpRestoreDevice("d", w.account, w.wrap, w.files)
        w.failOnGenerate = true
        assertEquals("registered", w.coordinator().run().code)
        assertEquals(pending.identity.subkeyKeyId, w.pendingIdentity()!!.subkeyKeyId)
        assertEquals("registered", w.coordinator(FirstIdentityCoordinator.Mode.ROTATE).run().code)
        assertEquals(pending.identity.subkeyKeyId, w.activeIdentity()!!.subkeyKeyId)
        assertEquals(1, w.posts.size)
    }

    @Test
    fun aRegistrationWeCannotRecoverIsReplacedByANewKeyAndReadBack() {
        val w = FiWorld()
        val other = w.otherKey()
        w.keyRead = w.registeredKeyOf(other)
        w.rotationPermit = RotationPermit(other.identity, "empty")
        w.identity = { if (w.posts.isEmpty()) w.registeredOn(other.identity) else w.registeredOn(w.pendingIdentity()) }
        val r = w.coordinator(FirstIdentityCoordinator.Mode.ROTATE).run()
        assertEquals("registered", r.code)
        assertEquals("one new key", 1, w.generated)
        assertEquals("one submission, signed by the account", 1, w.posts.size)
        val active = w.activeIdentity()!!
        assertNotEquals("the active key is the new one, not the registered one", other.identity.fingerprint, active.fingerprint)
        assertEquals("the submitted key id is the new key's", active.subkeyKeyId, w.posts.single().getString("keyID"))
        assertTrue("the rotation is reported as registered with reason rotated", w.statuses.any { it.state == "registered" && it.reason == "rotated" })
        assertTrue("the registering status comes first", w.statuses.first().state == "registering")
        assertTrue("the rotation is logged without key material", w.logs.any { it.startsWith("rotate") } && w.logs.none { it.contains("PRIVATE KEY") })
    }

    @Test
    fun aRotationThatIsNotConfirmedResumesWithTheSameKeyAndIsNotGeneratedAgain() {
        val w = FiWorld()
        val other = w.otherKey()
        w.keyRead = w.registeredKeyOf(other)
        w.rotationPermit = RotationPermit(other.identity, "empty")
        var chainShowsNew = false
        w.identity = { if (chainShowsNew) w.registeredOn(w.pendingIdentity()) else w.registeredOn(other.identity) }
        // The first submission is accepted, but the chain does not show the new key in the window: retry, and the rotate kind is kept.
        val first = w.coordinator(FirstIdentityCoordinator.Mode.ROTATE).run()
        assertEquals("retry_later:not_confirmed_in_window", first.code)
        assertEquals(1, w.posts.size)
        assertEquals("rotate", w.dev.pendingMeta()!!.kind)
        // The next run (a later process start): the chain still shows the old key, so the same new key is submitted again, then confirmed.
        w.postAnswer = { chainShowsNew = true; ChatRouteSubmit.Transport.Answer(200, "{\"ok\":true}") }
        val second = w.coordinator(FirstIdentityCoordinator.Mode.FULL).run()
        assertEquals("registered", second.code)
        assertEquals("the same pending key is never regenerated", 1, w.generated)
        assertEquals("both submissions carry the same key id", w.posts[0].getString("keyID"), w.posts[1].getString("keyID"))
        assertTrue("the resumed rotation is reported as rotated", w.statuses.last().state == "registered" && w.statuses.last().reason == "rotated")
    }

    @Test
    fun aRotationWithAnUnknownChainWritesNothing() {
        val w = FiWorld().also { it.keyRead = RegisteredKeyRead.Unknown; it.failOnGenerate = true }
        assertEquals("retry_later:chain_unreadable", w.coordinator(FirstIdentityCoordinator.Mode.ROTATE).run().code)
        assertTrue("nothing submitted", w.posts.isEmpty())
    }

    @Test
    fun aRotationWhileLockedWritesNothingAndSubmitsNothing() {
        val w = FiWorld()
        val other = w.otherKey()
        w.keyRead = w.registeredKeyOf(other)
        w.rotationPermit = RotationPermit(other.identity, "empty")
        w.lock = { LockState.LOCKED }
        w.failOnGenerate = true
        assertEquals("retry_later:passcode_not_provided", w.coordinator(FirstIdentityCoordinator.Mode.ROTATE).run().code)
        assertTrue(w.posts.isEmpty())
    }

    @Test
    fun aLockThatTurnsUnknownAfterTheNewKeyIsGeneratedSubmitsNothing() {
        val w = FiWorld()
        val other = w.otherKey()
        w.keyRead = w.registeredKeyOf(other)
        w.rotationPermit = RotationPermit(other.identity, "empty")
        // Unlocked until the key is generated; then the lock cannot be told (UNKNOWN) before the submission.
        w.lock = { if (w.generated == 0) LockState.UNLOCKED else LockState.UNKNOWN }
        assertEquals("retry_later:not_ready", w.coordinator(FirstIdentityCoordinator.Mode.ROTATE).run().code)
        assertEquals("the key was generated", 1, w.generated)
        assertTrue("nothing submitted once the lock turned unknown", w.posts.isEmpty())
    }

    @Test
    fun aPendingKeyOfAnInterruptedRotationThatNoLongerMatchesTheChainIsDecidedLocallyAndResumesTheSameKey() {
        val w = FiWorld()
        val old = w.otherKey()
        val pending = w.otherKey()
        w.keyRead = w.registeredKeyOf(old)
        w.rotationPermit = RotationPermit(old.identity, "empty")
        w.injectedKey = pending
        // The first run generates the new key, submits it, and the chain keeps showing the old key: the rotation is not confirmed.
        w.identity = { w.registeredOn(old.identity) }
        assertEquals("retry_later:not_confirmed_in_window", w.coordinator(FirstIdentityCoordinator.Mode.ROTATE).run().code)
        assertEquals(1, w.generated)
        assertEquals(1, w.posts.size)
        // A later start: the local pending key does not match the registration (identity_mismatch), and the chain backup is missing. Both are decided.
        val chain = AddressPgpChain(true, backupOk = true, record = AddressPgpRead.Record("", old.publicArmor, "", exists = true), backup = "",
            block = 1L, account = w.account.lowercase(), contract = AddressPgpConfig.default.contract.lowercase(), source = RegisteredPgpKey.Source.SINGLE)
        val out = AutoRecovery.recover(w.account, w.dev.active, w.k, chain, null, { listOf("pw") }, 1L, w.random, null,
            pendingArmor = { pending.privateArmor }) { LockState.UNLOCKED }
        assertEquals("identity_mismatch", out.sources["pending"])
        assertEquals("absent", out.sources["chain_backup"])
        assertTrue("a pending key that no longer matches the chain is a decided source, not a retry", out.definitive)
        assertNull("the decision itself activates nothing", w.activeIdentity())
        // The rotation resumes with the same pending key: nothing is generated again and the same key id is submitted again.
        w.failOnGenerate = true
        assertEquals("retry_later:not_confirmed_in_window", w.coordinator().run().code)
        assertEquals("the pending key is not generated again", 1, w.generated)
        assertEquals(2, w.posts.size)
        assertEquals("both submissions carry the same key id", pending.identity.subkeyKeyId, w.posts[1].getString("keyID"))
    }

    // ---- the definitive refusals of the recovery (AutoRecovery.Outcome.definitive) ---------------------------------------------------------

    private fun recoveryWith(w: FiWorld, chain: PgpRestoreChain, forms: List<String>?): AutoRecovery.Outcome {
        val lockedForms: () -> List<String>? = { forms }
        return AutoRecovery.recover(w.account, w.dev.active, w.k, chain, null, lockedForms, 1L, w.random, null) { LockState.UNLOCKED }
    }

    private fun registeredChain(w: FiWorld, backup: String, chainOk: Boolean = true): AddressPgpChain {
        val mine = RecKeys.generate(w.account, w.random)
        val record = if (chainOk) AddressPgpRead.Record("", mine.publicArmor, "", exists = true) else null
        return AddressPgpChain(chainOk, backupOk = chainOk, record = record, backup = backup, block = 1L,
            account = w.account.lowercase(), contract = AddressPgpConfig.default.contract.lowercase(), source = RegisteredPgpKey.Source.SINGLE)
    }

    @Test
    fun aMissingChainBackupIsDefinitive() {
        val w = FiWorld()
        val out = recoveryWith(w, registeredChain(w, backup = ""), listOf("pw"))
        assertEquals("backup_missing", out.logCode)
        assertTrue("no backup on a readable registration: rotate", out.definitive)
    }

    @Test
    fun aBackupThatDoesNotOpenIsDefinitive() {
        val w = FiWorld()
        val backup = NativePgpBackup.encryptArmor("different", "not a key".toByteArray(), ByteArray(12))
        val out = recoveryWith(w, registeredChain(w, backup = backup), listOf("pw"))
        assertEquals("backup_undecryptable", out.logCode)
        assertTrue(out.definitive)
    }

    @Test
    fun aBackupThatCannotBeTriedIsNotDefinitive() {
        val w = FiWorld()
        // No password form: the wallet key is not available now (a lock or a read fault), so nothing is decided about the backup.
        val out = recoveryWith(w, registeredChain(w, backup = "not-a-backup!!"), null)
        assertEquals("backup_unreadable", out.logCode)
        assertFalse(out.definitive)
    }

    @Test
    fun anUnreadableRegistrationIsNotDefinitive() {
        val w = FiWorld()
        val out = recoveryWith(w, registeredChain(w, backup = "", chainOk = false), listOf("pw"))
        assertFalse("a chain that cannot be read is retried, never rotated", out.definitive)
        assertEquals("pgp_migration_retry", out.expect.action)
    }
}
