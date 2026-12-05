package network.conet.chat

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class HistoryRequestOwnershipTest {
    @Test
    fun delayedReplyBelongsOnlyToTheExactLiveSessionGeneration() {
        val owner = Any()
        val replacement = Any() // Same-account replacement still has a different session identity.
        assertTrue(HistoryRequestOwnership.isCurrent(owner, owner, destroyed = false))
        assertFalse(HistoryRequestOwnership.isCurrent(owner, replacement, destroyed = false))
        assertFalse(HistoryRequestOwnership.isCurrent(owner, owner, destroyed = true))
        assertFalse(HistoryRequestOwnership.isCurrent(null, null, destroyed = false))
    }
}
