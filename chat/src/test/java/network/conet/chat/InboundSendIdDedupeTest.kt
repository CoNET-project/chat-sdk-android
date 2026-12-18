package network.conet.chat

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File

/**
 * Inbound sendId dedupe without an Android Context. Keyed by (recipient account, verified sender lowercase, sendId): the same
 * ordinary message can arrive as several copies with other armor, so armorHash alone does not catch it.
 * Synthetic addresses and ids only.
 */
class InboundSendIdDedupeTest {

    @get:Rule
    val tmp = TemporaryFolder()

    private val me = "0x1111111111111111111111111111111111111111"
    private val alice = "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    private val bob = "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"

    private fun file(name: String): File = File(tmp.newFolder(name), "conet_chat_sendid_dedupe_v1.json")

    @Test
    fun sameSenderSameSendIdIsAdmittedOnce() {
        val d = InboundSendIdDedupe(file("once"))
        assertTrue(d.admit(me, alice, "send-1"))
        assertFalse(d.admit(me, alice, "send-1"))
    }

    @Test
    fun senderAddressIsCaseInsensitive() {
        val d = InboundSendIdDedupe(file("case"))
        assertTrue(d.admit(me, alice, "send-1"))
        assertFalse(d.admit(me, alice.uppercase().replaceFirst("0X", "0x"), "send-1"))
    }

    @Test
    fun duplicateStaysDedupedAfterRestartRebuildsTheStore() {
        val f = file("restart")
        assertTrue(InboundSendIdDedupe(f).admit(me, alice, "send-1"))
        assertFalse(InboundSendIdDedupe(f).admit(me, alice, "send-1"))
    }

    @Test
    fun differentSendersWithTheSameSendIdDoNotSwallowEachOther() {
        val d = InboundSendIdDedupe(file("senders"))
        assertTrue(d.admit(me, alice, "send-1"))
        assertTrue(d.admit(me, bob, "send-1"))
    }

    @Test
    fun sameSenderDifferentSendIdsAreBothAdmitted() {
        val d = InboundSendIdDedupe(file("ids"))
        assertTrue(d.admit(me, alice, "send-1"))
        assertTrue(d.admit(me, alice, "send-2"))
    }

    @Test
    fun sameSenderAndSendIdForAnotherRecipientAccountIsNotSwallowed() {
        val d = InboundSendIdDedupe(file("recipient"))
        assertTrue(d.admit(me, alice, "send-1"))
        assertTrue(d.admit("0x2222222222222222222222222222222222222222", alice, "send-1"))
    }

    @Test
    fun recordOlderThanTtlIsForgottenAndAdmittedAgain() {
        var clock = 1_000L
        val d = InboundSendIdDedupe(file("ttl"), limit = 4096, ttlMs = 100L, now = { clock })
        assertTrue(d.admit(me, alice, "send-1"))
        clock += 101L
        assertTrue(d.admit(me, alice, "send-1"))
    }

    @Test
    fun exceedingTheLimitEvictsTheOldestRecord() {
        val d = InboundSendIdDedupe(file("limit"), limit = 2)
        assertTrue(d.admit(me, alice, "s1"))
        assertTrue(d.admit(me, alice, "s2"))
        assertTrue(d.admit(me, alice, "s3"))
        assertFalse(d.admit(me, alice, "s3"))
        assertFalse(d.admit(me, alice, "s2"))
        assertTrue(d.admit(me, alice, "s1"))
    }

    @Test
    fun unreadableFileIsNeverOverwrittenAndDedupeStillHoldsInMemory() {
        val f = file("unreadable")
        val garbage = "{not a dedupe store"
        f.writeText(garbage)
        val d = InboundSendIdDedupe(f)
        assertTrue(d.admit(me, alice, "send-1"))
        assertFalse(d.admit(me, alice, "send-1"))
        assertEquals(garbage, f.readText())
    }

    @Test
    fun aFailedFirstCopyDoesNotBlockTheSecondCopy() {
        val d = InboundSendIdDedupe(file("failed-first"))
        assertEquals(InboundSendIdDedupe.Admit.START, d.begin(me, alice, "send-1"))
        d.abort(me, alice, "send-1")
        assertEquals(InboundSendIdDedupe.Admit.START, d.begin(me, alice, "send-1"))
    }

    @Test
    fun aSecondCopyWhileTheFirstIsInFlightIsNotDelivered() {
        val d = InboundSendIdDedupe(file("in-flight"))
        assertEquals(InboundSendIdDedupe.Admit.START, d.begin(me, alice, "send-1"))
        assertEquals(InboundSendIdDedupe.Admit.IN_FLIGHT, d.begin(me, alice, "send-1"))
    }

    @Test
    fun aSecondCopyAfterTheFirstIsCommittedIsADuplicate() {
        val d = InboundSendIdDedupe(file("committed"))
        assertEquals(InboundSendIdDedupe.Admit.START, d.begin(me, alice, "send-1"))
        d.commit(me, alice, "send-1")
        assertEquals(InboundSendIdDedupe.Admit.DUPLICATE, d.begin(me, alice, "send-1"))
    }

    @Test
    fun aCommittedRecordSurvivesARebuildButAnInFlightOneDoesNot() {
        val f = file("commit-restart")
        InboundSendIdDedupe(f).let {
            assertEquals(InboundSendIdDedupe.Admit.START, it.begin(me, alice, "done"))
            it.commit(me, alice, "done")
            assertEquals(InboundSendIdDedupe.Admit.START, it.begin(me, alice, "pending"))
        }
        val rebuilt = InboundSendIdDedupe(f)
        assertEquals(InboundSendIdDedupe.Admit.DUPLICATE, rebuilt.begin(me, alice, "done"))
        assertEquals(InboundSendIdDedupe.Admit.START, rebuilt.begin(me, alice, "pending"))
    }
}
