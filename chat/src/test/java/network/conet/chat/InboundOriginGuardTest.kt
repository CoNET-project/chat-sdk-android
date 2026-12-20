package network.conet.chat

import network.conet.chat.nativekey.InboundOriginGate
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/**
 * The origin check of the mailbox listen callbacks (N61 ⑥) and the rejection exits that let a refused frame be judged again on its
 * redelivery (N61 ⑦). The gate is tested as a rule; the module wiring is guarded on its source with comments stripped.
 */
class InboundOriginGuardTest {
    private val module = stripComments(File("src/main/java/network/conet/chat/BeamioConetChatModule.kt").readText(Charsets.UTF_8))

    private fun stripComments(src: String): String =
        src.replace(Regex("/\\*[\\s\\S]*?\\*/"), "").lines().joinToString("\n") { it.replace(Regex("//.*$"), "") }

    /** The text of `private fun [name](` up to the next function at the same indentation. */
    private fun body(name: String): String {
        val start = module.indexOf("    private fun $name(")
        assertTrue("$name exists", start >= 0)
        val end = module.indexOf("\n    private fun ", start + 10).let { if (it < 0) module.length else it }
        return module.substring(start, end)
    }

    private fun count(text: String, needle: String): Int = Regex(Regex.escape(needle)).findAll(text).count()

    // ---- the gate rule ----------------------------------------------------------------

    @Test
    fun aFrameOfTheCurrentLiveSessionIsAdmitted() {
        val s = Any()
        assertTrue(InboundOriginGate.admits(s, current = s, originDestroyed = false, ownsWallet = true))
    }

    @Test
    fun aFrameWithNoCurrentSessionIsDropped() {
        // Session destroyed: the current session is null.
        assertFalse(InboundOriginGate.admits(Any(), current = null, originDestroyed = false, ownsWallet = true))
    }

    @Test
    fun aFrameOfAnotherAccountsSessionIsDropped() {
        // N1: the frame was listened by account A and the current session is account B.
        val a = Any()
        val b = Any()
        assertFalse(InboundOriginGate.admits(a, current = b, originDestroyed = false, ownsWallet = true))
    }

    @Test
    fun aFrameOfADestroyedSessionIsDropped() {
        val s = Any()
        assertFalse(InboundOriginGate.admits(s, current = s, originDestroyed = true, ownsWallet = true))
    }

    @Test
    fun aFrameWhoseWalletGenerationHasMovedOnIsDropped() {
        val s = Any()
        assertFalse(InboundOriginGate.admits(s, current = s, originDestroyed = false, ownsWallet = false))
    }

    // ---- the module wiring (N61 ⑥) ------------------------------------------------------

    @Test
    fun handleInboundTakesItsOriginAndChecksItBeforeAnythingElse() {
        val b = body("handleInbound")
        assertTrue("origin parameter", b.contains("private fun handleInbound(origin: Session, "))
        val guard = b.indexOf("InboundOriginGate.admits(origin, currentSession(), origin.destroyed, sessionOwnsWallet(origin))")
        assertTrue("origin guard present", guard >= 0)
        assertTrue("origin guard comes before the dedupe mark", guard < b.indexOf("markSeen(armorHash)"))
        assertFalse("no read of the current session in place of the origin", b.contains("val s = currentSession() ?: return"))
    }

    @Test
    fun everyListenCallbackPassesItsOwnCapturedSession() {
        // Five listen callbacks (startListen, reopenListen, resumeListen, the foreground resume, the attach resume) and the inbox replay.
        assertEquals("callbacks capturing s", 4, count(module, "onInbound = { p, h, v, a -> handleInbound(s, p, h, v, a) }"))
        assertEquals("callback capturing existing", 1, count(module, "onInbound = { p, h, v, a -> handleInbound(existing, p, h, v, a) }"))
        assertEquals("replay capturing s", 1, count(module, "handleInbound(s, line, hash, e.viaDomain, e.armor, replay = true)"))
        assertFalse("no callback without an origin", module.contains("handleInbound(p, h, v, a)"))
    }

    @Test
    fun resumeListenIsGuardedLikeTheOthers() {
        val b = body("resumeListen")
        assertTrue(b.contains("onInbound = { p, h, v, a -> handleInbound(s, p, h, v, a) }"))
    }

    // ---- the rejection exits (N61 ⑦) -----------------------------------------------------

    @Test
    fun eachRejectionExitForgetsTheArmorOnce() {
        val b = body("handleInbound")
        // 4 since 0.2.55 (S1): a copy that could not be stored is forgotten so the mailbox redelivers it.
        assertEquals("forget at verify failure, unknown voice type, refusal and store failure", 4, count(b, "seenArmor.forget(armorHash)"))
        assertTrue(
            "refusal forgets before it returns",
            refusedBranch().contains("abortSendIdInFlight(); seenArmor.forget(armorHash); return@verifyEnvelope"),
        )
    }

    /** The text of the refusal branch in handleInbound. */
    private fun refusedBranch(): String {
        val b = body("handleInbound")
        val start = b.indexOf("is InboundCallControl.Outcome.Refused -> {")
        val end = b.indexOf("is InboundCallControl.Outcome.Deliver ->", start)
        assertTrue("refusal branch found", start in 0 until end)
        return b.substring(start, end)
    }

    /** The refusal branch confirms only under the expiry rule, through the per-armorHash tracker, and it still delivers nothing. */
    @Test
    fun aRefusalConfirmsToTheMailboxOnlyUnderTheExpiryRule() {
        val r = refusedBranch()
        assertTrue(
            "the confirmation is guarded by the expiry rule",
            Regex(
                "if \\(InboundCallControl\\.confirmsExpired\\(plaintext, from, armorHash, replay, s\\.ownRouteArmoredPublicKey, s\\.eoa, now\\)\\) " +
                    "\\{\\s*s\\.storedAck\\.confirm\\(armorHash\\)\\s*\\}",
            ).containsMatchIn(r),
        )
        assertEquals("one confirmation", 1, count(r, "storedAck.confirm("))
        for (other in listOf("deliverFrame(", "emitInboundMessage(", "emitDualReceipts(", "InboxStore", "DedupeStore.commit", "callControlObserver", "pendingAcks", "CallKeyNotes")) {
            assertFalse("the refusal branch does not use $other", r.contains(other))
        }
    }

    @Test
    fun thePendingAckPathIsNotChanged() {
        // T15: a frame awaiting the app's confirmation is still handed over again as before.
        // K2: and its stored copy is confirmed to the mailbox again, through the per-armorHash tracker (no second send in flight).
        val b = body("handleInbound")
        assertTrue(b.contains("val pending = s.pendingAcks[armorHash]"))
        assertTrue(b.contains("emitInboundMessage(pending.plaintext, pending.from, armorHash, pending.viaDomain, pending.silentBusy)"))
        assertTrue(b.contains("s.storedAck.confirm(armorHash)"))
    }

    // K8: the DUPLICATE ack goes through the stored-ack retry (no own send without retry); a listen handshake and a page re-attach retry now.
    @Test fun duplicateAckHandshakeAndAttachUseTheStoredAckRetry() {
        val dup = body("handleInbound")
        assertFalse("the duplicate branch sends no ack of its own", dup.contains("gossip_delivery_ack"))
        assertTrue(dup.contains("s.storedAck.confirm(armorHash)"))
        assertTrue("a listen handshake retries now", body("listenStatus").contains("s.storedAck.retryNow()"))
        assertTrue("a page re-attach retries now", body("finishInit").contains("s.storedAck.retryNow()"))
    }
}
