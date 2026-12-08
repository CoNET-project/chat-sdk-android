package network.conet.chat.nativekey

import network.conet.chat.ChatHistoryFileNames
import network.conet.chat.passcode.PasscodeRecordStore
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File

/**
 * add4b (J745, J587 "只隔离、不删"): the automatic accountCleanupOld stops deleting. An old account's history, PGP, page records, K items,
 * passcode records and vault records stay on the device under their own account. The production run passes every adapter through
 * [AccountCleanupWiring.isolatedFromDeletion]; the library and the committed cleanup tests are unchanged.
 */
class AccountCleanupStopDeleteTest {
    @get:Rule
    val tmp = TemporaryFolder()

    private val newEoa = "0x1111111111111111111111111111111111111111"
    private val old1 = "0x2222222222222222222222222222222222222222"
    private val newKey = "$newEoa:default"

    /** In-memory K store (the account PGP store's names). */
    private class FakeK(val map: MutableMap<String, String>) : AccountPgpKBackend {
        override fun get(name: String): String? = map[name]
        override fun put(name: String, value: String): Boolean { map[name] = value; return true }
        override fun names(): Set<String> = map.keys.toSet()
        override fun remove(name: String): Boolean { map.remove(name); return true }
    }

    private fun hex(eoa: String) = eoa.removePrefix("0x")

    @Test
    fun theAutomaticRunDeletesNoOldAccountDataAndAnswersOk() {
        val files = tmp.newFolder("files")
        val noBackup = tmp.newFolder("nobackup")
        val native = File(files, "native_wallet_v1").apply { mkdirs() }
        File(native, NativeWalletVault.REC).writeText("""{"v":1,"eoa":"$newEoa"}""")
        File(native, NativeWalletVault.MARK).writeText("""{"v":1,"eoa":"$old1"}""")
        File(native, "pgp.v1.${hex(old1)}").writeText("pgp-old1")
        File(native, "pgp.v1.${hex(newEoa)}").writeText("pgp-new")
        val page = File(noBackup, "page_record_v1").apply { mkdirs() }
        File(page, "page.v1.${hex(old1)}.default.rec").writeText("page-old1")
        File(page, "page.v1.${hex(newEoa)}.default.rec").writeText("page-new")
        val pass = File(noBackup, PasscodeRecordStore.DIRECTORY).apply { mkdirs() }
        File(pass, old1).writeText("pass-old1")
        File(pass, newEoa).writeText("pass-new")
        val history = File(files, "conet-chat").apply { mkdirs() }
        File(history, ChatHistoryFileNames.localName(old1)).writeText("h-old1")
        File(history, ChatHistoryFileNames.localName(newEoa)).writeText("h-new")
        val k = FakeK(mutableMapOf("K.v1|$old1|default" to "k-old1", "K.v1|$newEoa|default" to "k-new"))

        val oldSet = AccountCleanupWiring.oldAccounts(files, noBackup, k, { null }, { null }, newEoa)!!
        assertEquals("the old account is identified", setOf(old1.lowercase()), oldSet)

        val state = AndroidVaultFiles(tmp.newFolder("state"))
        val conf = CleanupConfirmation(state)
        AutoConfirmation.onPageConfirm(conf, newEoa, newEoa, newEoa, 1L)
        val adapters = AccountCleanupWiring.adapters(files, noBackup, k, oldSet, Any(), { newEoa })
            .map { AccountCleanupWiring.isolatedFromDeletion(it) }
        val out = AccountCleanupRun(CleanupJournal(state), conf, adapters).run(
            listOf("accountKey", "idempotencyKey"), newEoa, "idem-stop-delete", false, newKey, true, ReadBackCheck.Verdict.PASS,
        )

        assertEquals("the run answers ok, not clear_incomplete", AccountCleanupOld.OK, out.code)
        assertTrue("nothing is reported deleted", out.deleted.isEmpty())
        assertTrue("old pgp stays", File(native, "pgp.v1.${hex(old1)}").exists())
        assertTrue("old vault record (MARK) stays", File(native, NativeWalletVault.MARK).exists())
        assertTrue("old page record stays", File(page, "page.v1.${hex(old1)}.default.rec").exists())
        assertTrue("old passcode record stays", File(pass, old1).exists())
        assertTrue("old history stays", File(history, ChatHistoryFileNames.localName(old1)).exists())
        assertTrue("old K item stays", k.map.containsKey("K.v1|$old1|default"))
        assertTrue("the new account's own items stay", File(native, "pgp.v1.${hex(newEoa)}").exists())
        assertTrue("the new account's history stays", File(history, ChatHistoryFileNames.localName(newEoa)).exists())
    }
}
