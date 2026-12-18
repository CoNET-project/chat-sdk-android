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
        val at = module.indexOf("InboundSendIdDedupeStore.admit(ctx, s.eoa, from, dedupeSendId)")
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
        val start = module.indexOf("if (dedupeSendId != null && !InboundSendIdDedupeStore.admit(")
        val end = module.indexOf("return@verifyEnvelope", start)
        assertTrue(start > 0 && end > start)
        assertTrue(module.substring(start, end).contains("\"gossip_delivery_ack\""))
    }
}
