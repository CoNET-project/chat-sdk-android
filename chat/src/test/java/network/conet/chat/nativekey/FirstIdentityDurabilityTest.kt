package network.conet.chat.nativekey

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class FirstIdentityDurabilityTest {
    private fun world() = FiWorld().also { w ->
        w.identity = { if (w.posts.isEmpty()) ChainIdentityRead.Absent else w.registeredOn(w.pendingIdentity() ?: w.activeIdentity()) }
    }

    @Test fun metadataWriteFailureKeepsTheGeneratedKeyForAColdRetry() {
        val w = world()
        w.files.failWrite = NativePgpVault.pendingMetaName(w.account)
        assertEquals("retry_later:pending_meta_write_failed", w.coordinator().run().code)
        val original = w.pendingIdentity()!!
        assertTrue(w.posts.isEmpty())
        w.files.failWrite = null
        assertEquals("registered", w.coordinator().run().code)
        assertEquals(1, w.generated)
        assertEquals(original.subkeyKeyId, w.activeIdentity()!!.subkeyKeyId)
    }

    @Test fun markerAndIntentFailuresStopBeforePostAndRetainThePendingKey() {
        for (name in listOf("pgp.restore.registering.${FiWorld().account}", NativePgpVault.pendingMetaName(FiWorld().account))) {
            val w = world()
            val key = w.pendingWithMeta()
            if (name == NativePgpVault.pendingMetaName(w.account))
                w.dev.writePendingMeta(w.dev.pendingMeta()!!.copy(routeKeyId = w.route))
            w.files.failWrite = name
            val code = w.coordinator().run().code
            assertTrue(code, code == "retry_later:marker_write_failed" || code == "retry_later:submit_intent_write_failed")
            assertTrue(w.posts.isEmpty())
            assertEquals(key.identity.subkeyKeyId, w.pendingIdentity()!!.subkeyKeyId)
        }
    }

    @Test fun activeWriteFailureKeepsBothTheOldKAndThePendingPrivateKey() {
        val w = world()
        val old = w.otherKey()
        assertTrue(w.k.write(w.account, PgpMigrationPolicy.WORKSPACE, old.identity.subkeyKeyId, old.publicArmor, old.privateArmor, 1L))
        val pending = w.pendingWithMeta()
        w.files.failWrite = NativePgpVault.recName(w.account, NativePgpVault.Slot.ACTIVE)
        assertEquals("retry_later:activate_failed", w.coordinator().run().code)
        assertEquals(old.privateArmor, w.k.read(w.account, PgpMigrationPolicy.WORKSPACE)!!.getString("privateKeyArmor"))
        assertEquals(pending.identity.subkeyKeyId, w.pendingIdentity()!!.subkeyKeyId)
    }

    @Test fun cleanupFailureLeavesAUsableActiveAndRetainedOldK() {
        val w = world()
        val old = w.otherKey()
        assertTrue(w.k.write(w.account, PgpMigrationPolicy.WORKSPACE, old.identity.subkeyKeyId, old.publicArmor, old.privateArmor, 1L))
        val pending = w.pendingWithMeta()
        w.files.failDelete = NativePgpVault.pendingMetaName(w.account)
        assertEquals("retry_later:pending_clear_failed", w.coordinator().run().code)
        assertEquals(pending.identity.subkeyKeyId, w.activeIdentity()!!.subkeyKeyId)
        assertEquals(pending.identity.subkeyKeyId, w.k.read(w.account, PgpMigrationPolicy.WORKSPACE)!!.getString("keyId"))
    }
}
