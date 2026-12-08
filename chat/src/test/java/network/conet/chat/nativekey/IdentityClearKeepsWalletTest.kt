package network.conet.chat.nativekey

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * add7 (identityClear option a, J763 and J762): the identity clear keeps the wallet. A held wallet does not block the finish of an interrupted
 * clear (clear_pending settles). Only an unreadable store keeps the block (fail closed). A page file is erased only for the account the clear is for.
 */
class IdentityClearKeepsWalletTest {

    private val x = "0x1111111111111111111111111111111111111111"

    private fun clearer(files: NativeTestFiles, holds: Boolean?, erased: IntArray): IdentityClear = IdentityClear(
        flags = ClearFlagFiles(files),
        backupConfirmed = { true },
        migrationCheck = { true },
        pgpRecordPresent = { false },
        pgpSourceAvailable = { true },
        holdsWallet = { holds },
        eraseWallet = {
            erased[0]++
            true
        },
        eraseInbox = { true },
        reportLegacyAbsent = { true },
        clearPointer = { true },
        markCleared = { true },
    )

    /** Counter-example: an interrupted clear of X with the wallet still held is finished by the redo; the held wallet does not block it. */
    @Test
    fun anInterruptedClearWithTheWalletHeldSettles() {
        val files = NativeTestFiles()
        ClearFlagFiles(files).setClearPending(x)
        val erased = IntArray(1)
        val ic = clearer(files, holds = true, erased = erased)
        assertEquals("the redo finishes; the held wallet does not block it", IdentityClearCode.OK, ic.redoIfInterrupted())
        assertEquals("the group erase ran once", 1, erased[0])
        assertFalse("clear_pending is consumed", ClearFlagFiles(files).clearPendingState() == true)
    }

    /** Fail closed: a store that cannot say whether a wallet is held still blocks the redo, and nothing is erased. */
    @Test
    fun anUnreadableStoreStillBlocksTheRedo() {
        val files = NativeTestFiles()
        ClearFlagFiles(files).setClearPending(x)
        val erased = IntArray(1)
        val ic = clearer(files, holds = null, erased = erased)
        assertEquals(IdentityClearCode.CLEAR_INCOMPLETE, ic.redoIfInterrupted())
        assertEquals("nothing is erased", 0, erased[0])
        assertTrue("clear_pending stays set", ClearFlagFiles(files).clearPendingState() == true)
    }

    /** A page file is owned by the account the clear is for only: another account's page, an unattributable name, or no account is not erased. */
    @Test
    fun aPageIsOwnedOnlyByItsAccount() {
        val hex = x.removePrefix("0x")
        assertTrue("the account's own page", pageOwnedBy("page.v1.$hex.default.rec", x))
        assertFalse("another account's page", pageOwnedBy("page.v1.${"2".repeat(40)}.default.rec", x))
        assertFalse("no current account", pageOwnedBy("page.v1.$hex.default.rec", null))
        assertFalse("an unattributable name", pageOwnedBy("unknown-page-name", x))
    }
}
