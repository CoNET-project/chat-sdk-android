package network.conet.chat

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * add7 (J602, J753 ③): the legacy PGP record is read or copied only for a current account that equals its determinable owner. An unknown or
 * different owner, or no current account, does not match: nothing is copied and no error is raised.
 */
class LegacyCopyOwnerRuleTest {

    private val x = "0x1111111111111111111111111111111111111111"
    private val y = "0x2222222222222222222222222222222222222222"

    @Test
    fun theOwnerMustEqualTheCurrentAccount() {
        assertTrue("the owner is the current account", BeamioChatPgpStore.legacyOwnerMatches(x, x))
    }

    @Test
    fun aDifferentOwnerDoesNotMatch() {
        assertFalse("another account's record is not read", BeamioChatPgpStore.legacyOwnerMatches(y, x))
    }

    @Test
    fun anUnknownOwnerDoesNotMatch() {
        assertFalse("an owner that cannot be determined is not read", BeamioChatPgpStore.legacyOwnerMatches("", x))
    }

    @Test
    fun noCurrentAccountDoesNotMatch() {
        assertFalse("no current account: nothing is read", BeamioChatPgpStore.legacyOwnerMatches(x, null))
    }

    @Test
    fun theComparisonIgnoresCase() {
        assertTrue("the same account in another case matches", BeamioChatPgpStore.legacyOwnerMatches(x.uppercase().replace("0X", "0x"), x))
    }
}
