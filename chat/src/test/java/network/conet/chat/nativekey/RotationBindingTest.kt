package network.conet.chat.nativekey

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class RotationBindingTest {
    private fun world(): Pair<FiWorld, RecPgp> {
        val w = FiWorld()
        val old = w.otherKey()
        val pending = w.otherKey()
        check(w.dev.pending.put(w.account, pending.privateArmor, "") == NativePgpVault.Put.OK)
        w.dev.writePendingMeta(PendingMeta("rotation-1", 0, PENDING_KIND_ROTATE, version = 2,
            oldFingerprint = old.identity.fingerprint, oldSubkeyKeyId = old.identity.subkeyKeyId,
            backupDigest = "empty", newFingerprint = pending.identity.fingerprint,
            newSubkeyKeyId = pending.identity.subkeyKeyId, routeKeyId = w.route))
        w.rotationPermit = RotationPermit(old.identity, "empty")
        w.identity = { if (w.posts.isEmpty()) w.registeredOn(old.identity) else w.registeredOn(pending.identity) }
        return w to old
    }

    @Test fun changedTargetCannotAuthorizeOverwrite() {
        val (w, _) = world()
        w.rotationProbe = { RotationPermit(w.otherKey().identity, "empty") }
        assertEquals("rotation_target_changed", w.coordinator().run().code)
        assertTrue(w.posts.isEmpty())
        assertTrue(w.dev.pending.state() is NativePgpVault.State.Ready)
    }

    @Test fun repairedBackupCancelsOldRotationDecision() {
        val (w, old) = world()
        w.rotationProbe = { RotationPermit(old.identity, "repaired") }
        assertEquals("rotation_target_changed", w.coordinator().run().code)
        assertTrue(w.posts.isEmpty())
    }

    @Test fun legacyRotationMetadataHasNoOverwriteAuthority() {
        val (w, _) = world()
        w.dev.writePendingMeta(PendingMeta("old", 0, PENDING_KIND_ROTATE))
        assertEquals("retry_later:rotation_unbound", w.coordinator().run().code)
        assertTrue(w.posts.isEmpty())
    }

    @Test fun routeReorderingKeepsTheRecordedRoute() {
        val (w, _) = world()
        w.routeId = "DIFFERENT"
        assertEquals("registered", w.coordinator().run().code)
        assertEquals(w.route, w.posts.single().getString("routeKeyID"))
    }
}
