package network.conet.chat.identity

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/**
 * add6 item 2 (J753 ②): the production read points no longer read the single legacy PGP slot (`BeamioChatPgpStore.load(ctx)` and
 * `loadRoutePublicArmor(ctx)`). Each point reads the current account's group (`loadForAccount`, `loadRouteForAccount`), and with no current
 * account it answers not_ready (unknown, no listen, no match, no route). Source-level: the reads are counted and the no-account answers are
 * matched in the files that hold them, with comment lines removed.
 */
class OldSlotReadsByAccountTest {

    private val module = File("src/main/java/network/conet/chat/BeamioConetChatModule.kt").readText(Charsets.UTF_8)
    private val guardian = File("src/main/java/network/conet/chat/BeamioGuardianNodeWatch.kt").readText(Charsets.UTF_8)
    private val store = File("src/main/java/network/conet/chat/BeamioChatPgpStore.kt").readText(Charsets.UTF_8)

    private fun code(text: String): String = text.lines().filterNot { it.trimStart().startsWith("//") }.joinToString("\n")

    private fun count(text: String, pattern: String): Int = Regex(pattern).findAll(code(text)).count()

    @Test
    fun theModuleReadsNoSingleSlotStore() {
        assertEquals("no BeamioChatPgpStore.load(ctx|app) in the module", 0, count(module, """BeamioChatPgpStore\.load\((ctx|app)\)"""))
    }

    @Test
    fun theModuleReadsNoSingleSlotRoute() {
        assertEquals("no loadRoutePublicArmor in the module", 0, count(module, """BeamioChatPgpStore\.loadRoutePublicArmor\("""))
    }

    @Test
    fun theGuardianWatchReadsNoSingleSlotRoute() {
        assertEquals("no loadRoutePublicArmor in the guardian watch", 0, count(guardian, """BeamioChatPgpStore\.loadRoutePublicArmor\("""))
    }

    @Test
    fun theModuleReadsTheAccountGroupAtEachPoint() {
        // 916 (existing, add2) plus the three points changed here: pgpStoreUnreadable, the listen gate, readPendingMaterials. The publish-point route uses loadRouteForAccount.
        assertEquals("four account-group reads in the module", 4, count(module, """BeamioChatPgpStore\.loadForAccount\("""))
        assertEquals("one group route read in the module", 1, count(module, """BeamioChatPgpStore\.loadRouteForAccount\("""))
    }

    @Test
    fun theGuardianWatchReadsTheAccountGroupRoute() {
        assertEquals("one group route read in the guardian watch", 1, count(guardian, """BeamioChatPgpStore\.loadRouteForAccount\("""))
    }

    @Test
    fun theListenGateDoesNotStartWithoutACurrentAccount() {
        assertTrue("no current account: the listen does not start", code(module).contains("activePointerOf(ctx)?.lowercase() ?: return false"))
    }

    @Test
    fun theInitUnreadableAnswerIsUnknownWithoutACurrentAccount() {
        assertTrue("no current account: PGP is unknown (unreadable)", code(module).contains("activePointerOf(ctx)?.lowercase() ?: return true"))
    }

    @Test
    fun thePublishRouteIsNullWithoutASessionAccount() {
        assertTrue("no session account: no route", code(module).contains("eoa?.let { BeamioChatPgpStore.loadRouteForAccount(app, it)"))
    }

    @Test
    fun theGuardianMatchHasNoRouteWithoutACurrentAccount() {
        assertTrue(
            "no current account: no mailbox match",
            code(guardian).contains("snapshotState() as? NativeWalletVault.State.Ready)?.eoa?.lowercase() ?: return null"),
        )
    }

    /** The body of the store's function [name], from its signature to the next KDoc block (or the end of the file). */
    private fun storeBody(name: String): String {
        val start = store.indexOf("fun $name(")
        assertTrue("$name is found", start >= 0)
        return store.substring(start, store.indexOf("    /**", start).let { if (it > start) it else store.length })
    }

    /**
     * The account reads copy no legacy record by its label and write nothing to the legacy record, even when the label matches the account
     * (decided 2026-12-08). Restoring the copy call in either read turns the first assertion red; a write in the read turns the second red.
     */
    @Test
    fun theAccountReadsDoNotCopyALabelledLegacyRecord() {
        for (name in listOf("loadForAccount", "loadRouteForAccount")) {
            val body = storeBody(name)
            assertFalse("$name runs no legacy copy", body.contains("copyLegacyIntoGroup("))
            assertFalse("$name writes nothing", body.contains(".edit()"))
        }
    }

    /** The copy helper has no caller: the store names it once, in its own definition. Restoring a call makes the count two and turns this red. */
    @Test
    fun theLegacyCopyHelperHasNoCaller() {
        assertEquals("only the helper's own definition names copyLegacyIntoGroup", 1, count(store, """copyLegacyIntoGroup\(""" ))
    }
}
