package network.conet.chat

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.io.File

/**
 * Retained call stage across the UI lock (SDK layer). The lock keeps a ringing call's retained row; the row is admitted only for the account
 * it was retained for. Test names match the iOS SDK tests. Source guards read the module with comments stripped, so a comment cannot
 * satisfy them; they pin that the lock path never clears, and that identity clear and account switch still clear.
 */
class CallStageLockRetentionTest {
    private val fixture by lazy {
        JSONObject(javaClass.classLoader!!.getResource("voice-v4/vectors/wire/offer-accept.json")!!.readText())
    }
    private val offer by lazy { fixture.getJSONObject("offer") }
    private val caller by lazy { offer.getString("from") }
    private val callee by lazy { offer.getString("to") }
    private val callId by lazy { offer.getString("callId") }
    private val sessionId by lazy { offer.getString("sessionId") }
    private val now = 1796256001000L
    private val expiresAt = now + 60_000
    private val stranger = "0x" + "3".repeat(40)

    private val module = stripComments(File("src/main/java/network/conet/chat/BeamioConetChatModule.kt").readText(Charsets.UTF_8))

    @Before
    fun reset() {
        VoiceV4CallStage.clear()
    }

    private fun stripComments(src: String): String =
        src.replace(Regex("/\\*[\\s\\S]*?\\*/"), "").lines().joinToString("\n") { it.replace(Regex("//.*$"), "") }

    /** The text of the member function [name] at class-member indentation, from its declaration to the next member. */
    private fun fn(name: String): String {
        val start = Regex("\\n    (?:private |internal )?fun $name\\(").find(module)?.range?.first
            ?: error("$name is not declared")
        val next = Regex("\\n    [A-Za-z@/}]").find(module, start + 1)?.range?.first ?: module.length
        return module.substring(start, next)
    }

    /** The text after the first [marker], up to [length] characters. */
    private fun after(marker: String, length: Int): String {
        val at = module.indexOf(marker)
        assertTrue("$marker is present", at >= 0)
        return module.substring(at, minOf(module.length, at + length))
    }

    /** A cancel or control frame from [from] to [to] for the offered call (the frame the wire carries, not an inner copy). */
    private fun cancel(type: String, from: String, to: String): JSONObject = JSONObject()
        .put("type", type)
        .put("proto", 4)
        .put("callId", callId)
        .put("sessionId", sessionId)
        .put("from", from)
        .put("to", to)
        .put("createdAt", now)
        .put("expiresAt", now + 60_000)
        .put("timestamp", now)
        .also { if (type == "voice_call_reject_v1") it.put("reason", "declined") }

    /** the lock path keeps the retained row of the account it belongs to. */
    @Test
    fun destroyKeepsTheRetainedCallOfTheSameAccount() {
        VoiceV4CallStage.retain(callId, sessionId, expiresAt, callee)
        assertTrue(VoiceV4CallStage.hasRetainedFor(callee, callId, sessionId, now))
        assertFalse("the lock does not clear the call stage", fn("destroy").contains("VoiceV4CallStage.clear()"))
    }

    /** after the lock and a same-account unlock, the cancel frame is admitted. */
    @Test
    fun afterDestroyAndSameAccountInitTheCancelIsAdmitted() {
        VoiceV4CallStage.retain(callId, sessionId, expiresAt, callee)
        assertNull(VoiceV4InboundAdmission.admit(cancel("voice_end_v1", caller, callee), caller, callee, now))
        assertTrue(VoiceV4CallStage.isRetainedPreconnect(callId, sessionId, now))
    }

    /** an account switch clears the stage, so the retained call of the account switched away from is gone. */
    @Test
    fun afterDestroyAndOtherAccountInitTheRetainedCallIsGone() {
        VoiceV4CallStage.retain(callId, sessionId, expiresAt, callee)
        val switch = after("running.eoa != idEoa", 400)
        assertTrue("the account switch clears the call stage", switch.indexOf("VoiceV4CallStage.clear()") in 0 until 400)
        VoiceV4CallStage.clear()
        assertFalse(VoiceV4CallStage.hasRetainedFor(callee, callId, sessionId, now))
        assertFalse(VoiceV4CallStage.hasRetained(callId, sessionId, now))
    }

    /** a retained row of another account is not admitted. */
    @Test
    fun aRetainedCallOfAnotherAccountIsNotAdmitted() {
        VoiceV4CallStage.retain(callId, sessionId, expiresAt, callee)
        for (type in listOf("voice_end_v1", "voice_call_timeout_v1", "voice_call_ringing_v1", "voice_call_reject_v1")) {
            assertEquals(type, "session", VoiceV4InboundAdmission.admit(cancel(type, caller, stranger), caller, stranger, now))
        }
    }

    /** identity clear still clears the whole stage. */
    @Test
    fun identityClearStillClearsEverything() {
        assertTrue("endPageSession clears the call stage", fn("endPageSession").contains("VoiceV4CallStage.clear()"))
    }

    /** a stale-session clear under the lock still clears, and so does the account switch. */
    @Test
    fun accountSwitchStillClearsEverything() {
        assertTrue("the CLEAR verdict clears the call stage", fn("clearStaleSession").contains("VoiceV4CallStage.clear()"))
        assertTrue("the account switch clears the call stage", after("running.eoa != idEoa", 400).contains("VoiceV4CallStage.clear()"))
    }

    /** a row ended before the lock stays ended, and a redelivered offer is refused. */
    @Test
    fun endedBeforeDestroyStaysAfterIt() {
        VoiceV4CallStage.retain(callId, sessionId, expiresAt, callee)
        VoiceV4CallStage.markEnded(callId, sessionId)
        VoiceV4CallStage.retain(callId, sessionId, expiresAt, callee)
        assertFalse(VoiceV4CallStage.hasRetainedFor(callee, callId, sessionId, now))
    }

    /** a row ended after the lock is refused on a redelivered offer, with the lock keeping the stage. */
    @Test
    fun markEndedAfterDestroyStays() {
        VoiceV4CallStage.retain(callId, sessionId, expiresAt, callee)
        VoiceV4CallStage.markEnded(callId, sessionId)
        assertFalse(VoiceV4CallStage.hasRetainedFor(callee, callId, sessionId, now))
        assertFalse(VoiceV4CallStage.isRetainedPreconnect(callId, sessionId, now))
    }

    /** an outgoing call retained by the caller is admitted for the callee's cancel after a same-account unlock. */
    @Test
    fun destroyThenCancelWithRetainedOutgoingCall() {
        VoiceV4CallStage.retain(callId, sessionId, expiresAt, caller)
        assertNull(VoiceV4InboundAdmission.admit(cancel("voice_end_v1", callee, caller), callee, caller, now))
    }

    /** Owner matching ignores the case of the EOA, as the protocol's EOA comparison does. */
    @Test
    fun ownerMatchingIgnoresAddressCase() {
        VoiceV4CallStage.retain(callId, sessionId, expiresAt, callee.uppercase().replaceFirst("0X", "0x"))
        assertTrue(VoiceV4CallStage.hasRetainedFor(callee, callId, sessionId, now))
        assertFalse(VoiceV4CallStage.hasRetainedFor("", callId, sessionId, now))
    }

    /** an expired row is not admitted, whoever owns it. */
    @Test
    fun anExpiredRowIsNotAdmitted() {
        VoiceV4CallStage.retain(callId, sessionId, expiresAt, callee)
        assertEquals("session", VoiceV4InboundAdmission.admit(cancel("voice_end_v1", caller, callee), caller, callee, expiresAt + 1))
    }

    /**
     * a cancel for another call is refused. After the answer, the peer's end is admitted (protocol 5A F7) and a ringing is still refused.
     */
    @Test
    fun aCancelForAnotherCallIsRefusedAndAnAnsweredCallTakesOnlyThePeersEnd() {
        VoiceV4CallStage.retain(callId, sessionId, expiresAt, callee, caller)
        val other = cancel("voice_end_v1", caller, callee).put("callId", "%032x".format(7))
        assertEquals("session", VoiceV4InboundAdmission.admit(other, caller, callee, now))
        VoiceV4CallStage.markActive(callId, sessionId)
        assertNull(VoiceV4InboundAdmission.admit(cancel("voice_end_v1", caller, callee), caller, callee, now))
        assertEquals("not_preconnect", VoiceV4InboundAdmission.admit(cancel("voice_call_ringing_v1", caller, callee), caller, callee, now))
    }
}
