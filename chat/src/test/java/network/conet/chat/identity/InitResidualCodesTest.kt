package network.conet.chat.identity

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/**
 * add4b residual check (add4 item 4): init never answers the request-EOA codes address_mismatch or eoa_mismatch (D116: the request's EOA is not
 * compared), and missing_identity is answered only by provisionIdentity (the init branch reads an empty identity when absent). Regression guards:
 * these already hold on this branch, so no production code changes for them.
 */
class InitResidualCodesTest {

    private val module = File("src/main/java/network/conet/chat/BeamioConetChatModule.kt").readText(Charsets.UTF_8)
    private val contract = File("src/main/java/network/conet/chat/identity/IdentityProvisionContract.kt").readText(Charsets.UTF_8)

    /** handleInit with its comment lines removed (a comment may name a code without answering it). */
    private fun handleInitCode(): String {
        val start = module.indexOf("    private fun handleInit(body: JSONObject) {")
        assertTrue("handleInit is found", start >= 0)
        val next = module.indexOf("\n    private fun ", start + 10)
        val body = module.substring(start, if (next > start) next else module.length)
        return body.lines().filterNot { it.trimStart().startsWith("//") }.joinToString("\n")
    }

    @Test
    fun initNeverAnswersTheRequestEoaMismatchCodes() {
        val code = handleInitCode()
        assertFalse("init never answers address_mismatch", code.contains("\"address_mismatch\""))
        assertFalse("init never answers eoa_mismatch", code.contains("\"eoa_mismatch\""))
    }

    @Test
    fun missingIdentityIsAnsweredOnlyByProvisionIdentity() {
        val occurrences = contract.split("\"missing_identity\"").size - 1
        assertEquals("missing_identity appears once in the contract", 1, occurrences)
        val provisionBranch = contract.indexOf("if (command == Command.PROVISION_IDENTITY) {")
        val at = contract.indexOf("\"missing_identity\"")
        assertTrue("the one missing_identity answer sits inside the provisionIdentity branch", provisionBranch in 0 until at)
    }
}
