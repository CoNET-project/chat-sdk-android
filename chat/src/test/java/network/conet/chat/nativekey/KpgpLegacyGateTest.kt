package network.conet.chat.nativekey

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

/**
 * The owner proof's gate account is read only from the vault's valid-phrase account (the reading ShellRecord's gate uses) and counts only when it
 * is this run's account. A store account is a stored value and is never the gate, even when it names the account.
 * Restoring the old source (`storeEoa ?: liveValid()`) turns [storeNamingTheAccountIsNeverTheGate] red.
 */
class KpgpLegacyGateTest {
    private val account = "0x" + "ab".repeat(20)
    private val otherAccount = "0x" + "cd".repeat(20)

    /** The store names this account but the vault has no valid account: the old source would return the store value; the gate is absent. */
    @Test
    fun storeNamingTheAccountIsNeverTheGate() {
        assertNull(KpgpUpgrade.legacyGateEoaOf(account, account) { null })
    }

    /** A store account and a live valid account both present: the store is still not the gate, so the result is absent. */
    @Test
    fun aStoreAccountIsNotTheGateEvenWhenTheVaultAgrees() {
        assertNull(KpgpUpgrade.legacyGateEoaOf(account, account) { account })
    }

    /** No store account: the vault's valid account, when it is this run's account, is the gate. */
    @Test
    fun theVaultsValidAccountIsTheGateWhenItIsThisRunsAccount() {
        assertEquals(account, KpgpUpgrade.legacyGateEoaOf(account, null) { account })
    }

    /** The comparison ignores case, as ShellRecord's validPhraseOf comparison does. */
    @Test
    fun theComparisonIgnoresCase() {
        assertEquals(account.uppercase(), KpgpUpgrade.legacyGateEoaOf(account, null) { account.uppercase() })
    }

    /** The vault's valid account is another account: it is not this run's gate. */
    @Test
    fun anotherValidAccountIsNotTheGate() {
        assertNull(KpgpUpgrade.legacyGateEoaOf(account, null) { otherAccount })
    }

    /** The vault's valid account differs from this run's account in one digit: the comparison is equality, so it is not the gate. */
    @Test
    fun aGateAccountDifferingInOneDigitIsNotTheGate() {
        val nearMiss = "0x" + "ab".repeat(19) + "ac"
        assertNull(KpgpUpgrade.legacyGateEoaOf(account, null) { nearMiss })
    }

    /** No store account and no valid account readable now: no gate. */
    @Test
    fun noValidAccountNowIsNoGate() {
        assertNull(KpgpUpgrade.legacyGateEoaOf(account, null) { null })
    }
}
