package network.conet.chat.identity

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/**
 * add7 (identityClear option a): the production identity clear keeps the vault (native_wallet_v1, MNEM) and the backup flags with it, erases
 * the account's own page files only, and never answers through the unattributed flag eraser. legacyCopy reads the single legacy slot only for
 * a current account that equals its owner (J602, J753 ③). Source-level, comment lines removed.
 */
class IdentityClearWalletWiringTest {

    private val module = File("src/main/java/network/conet/chat/BeamioConetChatModule.kt").readText(Charsets.UTF_8)
    private val store = File("src/main/java/network/conet/chat/BeamioChatPgpStore.kt").readText(Charsets.UTF_8)

    private fun code(text: String): String = text.lines().filterNot { it.trimStart().startsWith("//") }.joinToString("\n")

    private fun identityClearBody(): String {
        val src = code(module)
        val start = src.indexOf("    private fun identityClear(ctx: Context, eoa: String?): IdentityClear {")
        assertTrue("identityClear is found", start >= 0)
        val next = src.indexOf("\n    private fun ", start + 10)
        return src.substring(start, if (next > start) next else src.length)
    }

    @Test
    fun identityClearDoesNotForgetTheVault() {
        assertFalse("no .forget() call in identityClear (the vault and MNEM are kept)", identityClearBody().contains(".forget()"))
    }

    @Test
    fun identityClearErasesOnlyTheAccountsOwnPages() {
        assertTrue("the page erase is limited to the account's own pages", identityClearBody().contains("pageOwnedBy(it, eoa)"))
    }

    @Test
    fun identityClearDoesNotEraseFlagsOfUnknownAccounts() {
        assertFalse("no unknown-account flag erase in identityClear", identityClearBody().contains("eraseBackupFlagsOfUnknownAccount("))
    }

    @Test
    fun legacyCopyReadsOnlyForTheCurrentAccountOwner() {
        val start = store.indexOf("fun legacyCopy(context: Context")
        assertTrue("legacyCopy takes the current account", start >= 0 && store.substring(start, start + 80).contains("currentEoa"))
    }
}
