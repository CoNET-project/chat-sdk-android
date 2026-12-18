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
        assertEquals("forget at verify failure, unknown voice type and refusal", 3, count(b, "seenArmor.forget(armorHash)"))
        assertTrue(
            "refusal forgets before it returns",
            b.contains("is InboundCallControl.Outcome.Refused -> { abortSendIdInFlight(); seenArmor.forget(armorHash); return@verifyEnvelope }"),
        )
    }

    @Test
    fun thePendingAckPathIsNotChanged() {
        // T15: a frame awaiting the app's confirmation is still handed over again as before.
        val b = body("handleInbound")
        assertTrue(b.contains("val pending = s.pendingAcks[armorHash] ?: return"))
        assertTrue(b.contains("emitInboundMessage(pending.plaintext, pending.from, armorHash, pending.viaDomain, pending.silentBusy)"))
    }
}
