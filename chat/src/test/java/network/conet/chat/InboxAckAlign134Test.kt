package network.conet.chat

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/** Red tests for the mailbox ACK on store (plan item S1, iOS 134 behaviour). */
class InboxAckAlign134Test {
    private val armor = "-----BEGIN PGP MESSAGE-----\nAAAA\n-----END PGP MESSAGE-----"

    private fun tempInbox(): File = File.createTempFile("inbox-align134", ".json").apply { delete() }

    @Test fun ackRetryBackoffStartsAt30sDoublesAndCapsAt600s() {
        val delays = (1..7).map { InboundAckBackoff.delayMs(it) }
        assertEquals(listOf(30_000L, 60_000L, 120_000L, 240_000L, 480_000L, 600_000L, 600_000L), delays)
    }

    @Test fun failedStoreReturnsFalseSoNoAckIsSent() {
        val f = tempInbox()
        val stored = BeamioConetChatInboxStore.putAt(f, "h1", armor, "v", replace = { _, _ -> false })
        assertFalse(stored)
        f.delete()
    }

    @Test fun successfulStoreReturnsTrueAndTheEntryStaysForALateHandover() {
        val f = tempInbox()
        assertTrue(BeamioConetChatInboxStore.putAt(f, "h2", armor, "v"))
        // The mailbox ACK does not remove the local copy: it stays until the page confirms it (late page still gets it).
        assertEquals(listOf("h2"), BeamioConetChatInboxStore.readEntries(f).map { it.armorHash })
        BeamioConetChatInboxStore.removeAt(f, listOf("h2"))
        assertTrue(BeamioConetChatInboxStore.readEntries(f).isEmpty())
        f.delete()
    }

    // K1: no time expiry; a page that never confirms keeps its copies; at the cap a new copy is refused, nothing is dropped.
    @Test fun entryThirtyDaysOldIsStillReadable() {
        val f = tempInbox()
        val old = System.currentTimeMillis() - 30L * 24 * 60 * 60 * 1000
        BeamioConetChatInboxStore.writeEntries(f, listOf(BeamioConetChatInboxStore.Entry("h-old", armor, "v", old)))
        assertEquals(listOf("h-old"), BeamioConetChatInboxStore.readEntries(f).map { it.armorHash })
        f.delete()
    }

    @Test fun fiveHundredOneCopiesAreAllKept() {
        val f = tempInbox()
        for (i in 0 until 501) assertTrue(BeamioConetChatInboxStore.putAt(f, "h$i", armor, "v"))
        val entries = BeamioConetChatInboxStore.readEntries(f)
        assertEquals(501, entries.size)
        assertEquals("h0", entries.first().armorHash)
        f.delete()
    }

    @Test fun atTheCapOldEntriesStayAndTheNewCopyIsRefused() {
        val f = tempInbox()
        for (i in 0 until 3) assertTrue(BeamioConetChatInboxStore.putAt(f, "h$i", armor, "v", limit = 3))
        val before = f.readText()
        assertFalse(BeamioConetChatInboxStore.putAt(f, "h3", armor, "v", limit = 3))
        assertEquals(before, f.readText())
        assertEquals(listOf("h0", "h1", "h2"), BeamioConetChatInboxStore.readEntries(f).map { it.armorHash })
        // A copy already stored is still answered as stored, even at the cap.
        assertTrue(BeamioConetChatInboxStore.putAt(f, "h1", armor, "v", limit = 3))
        f.delete()
    }
}
