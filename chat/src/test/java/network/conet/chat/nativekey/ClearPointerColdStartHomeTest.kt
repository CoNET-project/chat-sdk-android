package network.conet.chat.nativekey

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * D282 add9 item 1 (J788 ②, J791): after the account pointer is cleared, a cold start must still reach /home from the vault's mnemonic.
 *
 * The clear (identityClear, clearPointer) erases only [DeviceFlagFiles.POINTER] and [DeviceFlagFiles.ADDRESS] on the page. Those names are not
 * vault files. The cold start (handleInit) takes the account from the vault's Ready state (`idEoa` from `snapshotState()`), not from the pointer
 * and not from a request field. This test drives the production vault, gate and source over the same vault files after a process restart
 * (resetLaunchForTests), and checks that the pointer names are never read.
 *
 * Not covered here: the device cold start, the snapshot refresh thread, and the nodes gate (Y.29). They need the app context (androidTest),
 * which is not available in this environment. Synthetic data only.
 */
class ClearPointerColdStartHomeTest {
    private val phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"

    private fun eoaOf(p: String) = checkNotNull(WalletAddress.fromPrivateKey(checkNotNull(MnemonicDerivation.deriveKey(p))))
    private fun keyOf(p: String) = checkNotNull(MnemonicDerivation.deriveKey(p))

    @Test
    fun afterThePointerIsClearedTheVaultMnemonicStillGivesTheAccountOnColdStart() {
        val wrap = NativeTestWrap()
        val vaultFiles = NativeTestFiles()
        val eoa = eoaOf(phrase)
        assertEquals(NativeWalletVault.Import.OK, NativeWalletVault(wrap, vaultFiles).importMnemonicKey(eoa, keyOf(phrase), phrase))

        // The pointer names belong to the page's device files, not to the vault: the clear cannot change a vault record.
        assertFalse("the pointer is not a vault file", vaultFiles.map.containsKey(DeviceFlagFiles.POINTER))
        assertFalse("the address is not a vault file", vaultFiles.map.containsKey(DeviceFlagFiles.ADDRESS))
        assertTrue("the vault record survives the clear", vaultFiles.map.containsKey(NativeWalletVault.REC))

        // Cold start: a new process reads the same vault files.
        NativeWalletVault.resetLaunchForTests()
        val cold = NativeWalletVault(wrap, vaultFiles)
        val state = cold.state()
        assertTrue("the vault is Ready after the pointer is cleared", state is NativeWalletVault.State.Ready)
        assertEquals(eoa.lowercase(), (state as NativeWalletVault.State.Ready).eoa.lowercase())
        assertFalse(
            "the cold start never reads the pointer or the address",
            vaultFiles.reads.any { it == DeviceFlagFiles.POINTER || it == DeviceFlagFiles.ADDRESS },
        )
        // handleInit: G1 with a Ready vault is not refused, and the session account is the vault's.
        assertEquals(NoKeyGate.Gate.G1, NoKeyGate.gateOf(state, sessionReady = false))
        assertEquals(eoa.lowercase(), NativeSource.accountOf(NativeSource.decide(state, MnemonicSetStore.Current.Absent, null)))
    }

    @Test
    fun anEmptyVaultIsNoKeySoTheReadyAnswerAboveIsNotADefault() {
        assertTrue(NativeWalletVault(NativeTestWrap(), NativeTestFiles()).state() is NativeWalletVault.State.NoKey)
    }
}
