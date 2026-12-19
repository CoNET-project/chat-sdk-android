package network.conet.chat

import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/**
 * Source-level guard for the inbound sendId dedupe wiring: the store is consulted after the verified sender is known, a stored-inbox replay is
 * never judged by it, and a duplicate is still acked to the mailbox.
 */
class InboundSendIdWiringGuardTest {

    private val module: String by lazy {
        val candidates = listOf(
            File("src/main/java/network/conet/chat/BeamioConetChatModule.kt"),
            File("chat/src/main/java/network/conet/chat/BeamioConetChatModule.kt"),
        )
        candidates.first { it.exists() }.readText()
    }

    @Test
    fun theDedupeSitsAfterTheVerifiedSenderAndBeforeTheCallControl() {
        val at = module.indexOf("InboundSendIdDedupeStore.begin(ctx, s.eoa, from, dedupeSendId)")
        val verified = module.indexOf("if (from.isNullOrEmpty()) {")
        val control = module.indexOf("when (val d = InboundCallControl.decide(plaintext, from, armorHash, controlReplays")
        assertTrue(at > 0)
        assertTrue(verified in 1 until at)
        assertTrue(at < control)
    }

    @Test
    fun aReplayOfTheStoredInboxIsNeverJudgedByTheSendIdStore() {
        assertTrue(module.contains("private fun handleInbound(origin: Session, plaintext: String, armorHash: String, viaDomain: String, armor: String, replay: Boolean = false)"))
        assertTrue(module.contains("val dedupeSendId = if (replay) null else"))
        assertTrue(module.contains("handleInbound(s, line, hash, e.viaDomain, e.armor, replay = true)"))
    }

    @Test
    fun aDuplicateIsStillAckedToTheMailbox() {
        val start = module.indexOf("when (InboundSendIdDedupeStore.begin(ctx, s.eoa, from, dedupeSendId))")
        val end = module.indexOf("return@verifyEnvelope", start)
        assertTrue(start > 0 && end > start)
        // K8: the duplicate is still acked to the mailbox, through the stored-ack retry (no own send without retry).
        assertTrue(module.substring(start, end).contains("s.storedAck.confirm(armorHash)"))
    }

    @Test
    fun theRecordIsCommittedOnlyAfterTheInboxStoreOrDeliveryAndAbortedOnFailure() {
        val start = module.indexOf("private fun deliverFrame") .takeIf { it >= 0 } ?: module.indexOf("fun deliverFrame(silentBusy: Boolean = false)")
        val end = module.indexOf("when (val d = InboundCallControl.decide(plaintext, from, armorHash, controlReplays", start)
        assertTrue(start > 0 && end > start)
        val body = module.substring(start, end)
        val store = body.indexOf("BeamioConetChatInboxStore.put(ctx, armorHash, armor, viaDomain)")
        val commit = body.indexOf("InboundSendIdDedupeStore.commit(ctx, s.eoa, from, dedupeSendId)")
        val abort = body.indexOf("abortSendIdInFlight()")
        assertTrue(module.contains("InboundSendIdDedupeStore.abort(ctx, s.eoa, from, dedupeSendId)"))
        assertTrue(store > 0)
        assertTrue(commit > store)
        assertTrue(abort > 0 && abort < commit)
    }

    @Test
    fun everyExitAfterTheSendIdStartAbortsOrDelivers() {
        // Region: from deliverFrame to the end of handleInbound. The DUPLICATE and IN_FLIGHT returns sit before it and are not in scope.
        val start = module.indexOf("            fun deliverFrame(silentBusy: Boolean = false) {")
        val end = module.indexOf("private fun emitInboundMessage", start)
        assertTrue(start > 0 && end > start)
        val region = module.substring(start, end)
        val exits = Regex("return@(verifyEnvelope|request|post)").findAll(region).toList()
        assertTrue(exits.isNotEmpty())
        for (m in exits) {
            val before = region.substring(0, m.range.first)
            val prev = before.trimEnd().lines().last().trim()
            // Exits right after a delivery: deliverFrame commits or aborts on its own.
            if (prev.startsWith("deliverFrame(")) continue
            // Handed to the async judgement: its own exits abort.
            if (prev.startsWith("// handed to the async judgement")) continue
            val window = before.takeLast(240)
            assertTrue("exit at offset ${m.range.first} has no abortSendIdInFlight() before it", window.contains("abortSendIdInFlight()"))
        }
    }
}
