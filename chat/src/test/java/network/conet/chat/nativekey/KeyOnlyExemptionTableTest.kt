package network.conet.chat.nativekey

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * D282 add9 item 3 (J788 ④, P3): the truth table of [keyOnlyClearRefusedAt]. The exemption (not refused) holds only when all of its
 * conditions hold together, and each single violation keeps the refusal. A clear that is not key-only is never refused by this rule.
 * Synthetic data only. The P3 vectors (GB-P3a to GB-P3d) are not changed by this table.
 */
class KeyOnlyExemptionTableTest {
    private val eoa = "0x1111111111111111111111111111111111111111"

    /** Every condition of the exemption met: no current account, owner Absent, identity_cleared strict, vault without a key, copy Absent. */
    private fun refused(
        keyOnly: Boolean = true,
        owner: PendingOwner = PendingOwner.Absent,
        currentEoa: String? = null,
        identityClearedStrict: Boolean = true,
        vaultNoKey: Boolean = true,
        copy: NativeWalletVault.PublishedWalletCopy = NativeWalletVault.PublishedWalletCopy.Absent,
    ): Boolean = keyOnlyClearRefusedAt(keyOnly, owner, currentEoa, identityClearedStrict, vaultNoKey, copy)

    @Test
    fun theExemptionHoldsWhenEveryConditionHolds() {
        assertFalse(refused())
    }

    @Test
    fun aPresentPublishedCopyStillLeavesTheExemption() {
        assertFalse(refused(copy = NativeWalletVault.PublishedWalletCopy.Present))
    }

    @Test
    fun eachSingleViolationKeepsTheRefusal() {
        assertTrue("a current account", refused(currentEoa = eoa))
        assertTrue("a clear_pending marker owned by an account", refused(owner = PendingOwner.Owned(eoa)))
        assertTrue("an unknown clear_pending owner", refused(owner = PendingOwner.Unknown))
        assertTrue("a clear_pending marker without an account", refused(owner = PendingOwner.NoAccount))
        assertTrue("identity_cleared not read as set with its content", refused(identityClearedStrict = false))
        assertTrue("the vault holds a key record", refused(vaultNoKey = false))
        assertTrue("the published copy is unreadable", refused(copy = NativeWalletVault.PublishedWalletCopy.Unknown))
    }

    @Test
    fun aClearThatIsNotKeyOnlyIsNeverRefusedByThisRule() {
        assertFalse(refused(keyOnly = false))
        assertFalse(refused(keyOnly = false, currentEoa = eoa, owner = PendingOwner.Owned(eoa), identityClearedStrict = false, vaultNoKey = false))
    }
}
