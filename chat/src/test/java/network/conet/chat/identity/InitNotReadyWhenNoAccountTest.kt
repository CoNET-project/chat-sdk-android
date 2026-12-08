package network.conet.chat.identity

import network.conet.chat.nativekey.NoKeyGate
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/**
 * Init with no account (the vault and the stored record both hold none) answers not_ready, the identity is not ready yet, and never
 * missing_identity. Source-level: handleInit is the only place that answers this case.
 */
class InitNotReadyWhenNoAccountTest {

    private val src = File("src/main/java/network/conet/chat/BeamioConetChatModule.kt").readText(Charsets.UTF_8)

    private fun handleInitBody(): String {
        val start = src.indexOf("    private fun handleInit(body: JSONObject) {")
        assertTrue("handleInit is found", start >= 0)
        val next = src.indexOf("\n    private fun ", start + 10)
        return src.substring(start, if (next > start) next else src.length)
    }

    @Test
    fun initWithNoAccountNeverAnswersMissingIdentity() {
        assertFalse("init never answers missing_identity", handleInitBody().contains("missing_identity"))
    }

    @Test
    fun initWithNoAccountAnswersNotReady() {
        val body = handleInitBody()
        // The branch after the G2 comment is the no-account answer; an earlier `if (s.eoa.isEmpty())` belongs to the store fallback.
        val anchor = body.indexOf("// The EOA is what G2 needs")
        assertTrue("the G2 comment anchor exists", anchor >= 0)
        val guard = body.indexOf("if (s.eoa.isEmpty()) {", anchor)
        assertTrue("the no-account branch exists", guard >= 0)
        assertTrue(
            "the branch answers not_ready",
            body.substring(guard, guard + 160).contains("error = NoKeyGate.NOT_READY"),
        )
    }

    @Test
    fun theNotReadyCodeIsTheSharedOne() {
        assertEquals("not_ready", NoKeyGate.NOT_READY)
    }
}
