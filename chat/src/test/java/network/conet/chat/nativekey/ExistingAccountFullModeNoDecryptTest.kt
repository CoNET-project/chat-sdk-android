package network.conet.chat.nativekey

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

/**
 * 0.2.34 performance: an existing account (an active key, no pending record, pending metadata or registering marker) is reconciled from the
 * public identity snapshot in the full mode too. The StrongBox decrypt (the wrap's open) is not run for it on every start. The snapshot is filled by
 * one read, as before; a pending or registering artifact sends the run down the full path.
 */
class ExistingAccountFullModeNoDecryptTest {
    @Before
    fun reset() {
        FirstIdentityCoordinator.resetAttemptsForTests()
        PublicIdentitySnapshot.resetForTests()
    }

    private fun settled(): Pair<FiWorld, RecPgp> {
        val w = FiWorld()
        val key = RecKeys.generate(w.account, w.random)
        check(w.dev.active.put(w.account, key.privateArmor, "") == NativePgpVault.Put.OK)
        // One read fills the snapshot (as the page's first start does).
        PublicIdentitySnapshot.store(w.dev.active.account, w.dev.active.readOnce(wantArmor = false))
        return w to key
    }

    @Test
    fun aSettledAccountWithAValidSnapshotIsReconciledWithNoDecrypt() {
        val (w, key) = settled()
        w.identity = { w.registeredOn(key.identity) }
        w.wrap.opens = 0
        assertEquals("registered", w.coordinator(FirstIdentityCoordinator.Mode.FULL).run().code)
        assertEquals("no StrongBox decrypt on a settled start", 0, w.wrap.opens)
        assertTrue(w.posts.isEmpty())
    }

    @Test
    fun aSettledAccountWithoutASnapshotIsReadOnceAndThenFilled() {
        val (w, key) = settled()
        PublicIdentitySnapshot.resetForTests()
        w.identity = { w.registeredOn(key.identity) }
        w.wrap.opens = 0
        assertEquals("registered", w.coordinator(FirstIdentityCoordinator.Mode.FULL).run().code)
        assertEquals("one read when there is no snapshot", 1, w.wrap.opens)
        w.wrap.opens = 0
        assertEquals("registered", w.coordinator(FirstIdentityCoordinator.Mode.FULL).run().code)
        assertEquals("the next start uses the snapshot", 0, w.wrap.opens)
    }

    @Test
    fun aPendingRecordSendsTheRunDownTheFullPath() {
        val (w, key) = settled()
        val pending = RecKeys.generate(w.account, w.random)
        check(w.dev.pending.put(w.account, pending.privateArmor, "") == NativePgpVault.Put.OK)
        w.identity = { w.registeredOn(key.identity) }
        w.wrap.opens = 0
        w.coordinator(FirstIdentityCoordinator.Mode.FULL).run()
        assertTrue("a pending record is judged by the full machine (it is opened)", w.wrap.opens > 0)
    }
}
