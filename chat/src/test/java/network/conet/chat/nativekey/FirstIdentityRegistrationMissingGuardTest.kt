package network.conet.chat.nativekey

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * J782 guard (iOS ca41b50): a backup with no registration on the chain is a registration_missing. The coordinator's FULL run must not generate,
 * write or submit a key; it answers retry_later. Without a backup the first identity is unchanged (positive control).
 */
class FirstIdentityRegistrationMissingGuardTest {
    @Test
    fun aBackupWithNoRegistrationGeneratesNothingSubmitsNothingAndRetries() {
        val w = FiWorld()
        w.keyRead = RegisteredKeyRead.Absent
        w.backupPresent = { true }
        val r = w.coordinator().run()
        assertEquals("generation count", 0, w.generated)
        assertTrue("no submission, posts=${w.posts.size}", w.posts.isEmpty())
        assertEquals("result", "retry_later:registration_missing", r.code)
    }

    @Test
    fun withoutABackupTheFirstIdentityIsUnchangedPositiveControl() {
        val w = FiWorld()
        w.keyRead = RegisteredKeyRead.Absent
        w.backupPresent = { false }
        w.coordinator().run()
        assertEquals("first identity generates one key", 1, w.generated)
    }
}
