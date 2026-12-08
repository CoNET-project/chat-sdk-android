package network.conet.chat.identity

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/**
 * The logout account is the wallet's account only. With no Ready wallet there is no account, and the legacy PGP record is neither read for
 * its owner nor used as a fallback. Source-level checks, as the other identity tests.
 */
class LegacyOwnerNotReadTest {
    private val module = File("src/main/java/network/conet/chat/BeamioConetChatModule.kt").readText(Charsets.UTF_8)
    private val store = File("src/main/java/network/conet/chat/BeamioChatPgpStore.kt").readText(Charsets.UTF_8)

    private fun code(text: String): String = text.lines().filterNot { it.trimStart().startsWith("//") }.joinToString("\n")

    /** The body of `recoveryAccountOf`, from its declaration to the closing brace at the function's indentation. */
    private fun recoveryAccountOfBody(): String {
        val text = code(module)
        val start = text.indexOf("private fun recoveryAccountOf(")
        assertTrue("recoveryAccountOf is declared", start >= 0)
        val end = text.indexOf("\n    }\n", start)
        assertTrue("recoveryAccountOf has a closing brace", end > start)
        return text.substring(start, end)
    }

    @Test fun aLegacyRecordAloneGivesNoAccount() {
        val body = recoveryAccountOfBody()
        assertFalse("the legacy record's owner is not read for the account", body.contains("legacyCopyOwner"))
        assertFalse("no store read in the account rule", body.contains("BeamioChatPgpStore"))
        assertTrue("no Ready wallet gives no account", body.contains("return null"))
    }

    @Test fun theStoreHasNoLegacyOwnerReader() {
        assertFalse("legacyCopyOwner is removed from the store", code(store).contains("legacyCopyOwner"))
    }
}
