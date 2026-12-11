package network.conet.chat.nativekey

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/** Regression guards for the NoKey + mnemonic-set start path. Accounts and phrases are synthetic. */
class NoKeyStoreStartRegressionTest {
    private val eoa = "0xd49251e1e9f4d4d5bac808861fa4ce23053c986f"
    private val phrase = "fog spot notable regret pizza coffee harvest ensure fog spot notable reflect"
    private val plain = MnemonicSetStore.Current.Found(eoa, MnemonicSetStore.Kind.PLAIN, phrase, 0)
    private val module = File("src/main/java/network/conet/chat/BeamioConetChatModule.kt").readText(Charsets.UTF_8)

    @Test
    fun noKeyPlainWithoutPgpCanQueueColdStartAndInitAdoptsTheAccount() {
        val pending = NoPageListenPolicy.decide(
            vault = NativeWalletVault.State.NoKey,
            store = plain,
            pgpVaultReady = false,
            pgpStoreHasPrivate = false,
            pgpStoreEoa = null,
            pgpStorePresent = false,
            routePublicPresent = false,
            allowPending = true,
        ) as NoPageListenPolicy.Decision.Pending
        assertEquals(eoa, pending.eoa)
        assertEquals(NoPageListenPolicy.WalletSource.STORE_PLAIN, pending.source)

        val start = function("startFromStoreInner")
        assertFalse("the old Ready-only account pointer must not short-circuit the NoKey path", start.contains("activePointerOf(ctx)?.lowercase() ?: return false"))
        assertTrue(start.contains("allowPending = trigger != network.conet.chat.nativekey.StartTrigger.WAKE"))
        assertTrue(start.contains("noPagePending = pendingDecision != null"))
        assertTrue("pending creation returns accepted", start.contains("return true"))
        assertTrue(function("startFromStore").contains("startFromStoreInner(context, reason, network.conet.chat.nativekey.StartTrigger.of(reason)"))

        val init = function("handleInit")
        assertTrue(init.contains("resolveWalletAccount(ctx, vaultNow)"))
        assertTrue(init.contains("WalletAccountResult.Available"))
        assertTrue("init dispatch reaches the existing NoKey adoption branch", module.contains("adoptNativeWallet(ctx, host, reqId, s.eoa)"))
        val adoption = function("adoptNativeWallet")
        assertTrue(adoption.contains("is NativeWalletVault.State.NoKey ->"))
        assertTrue(adoption.contains("StoreSessionAdoption.plainAdoption"))
    }

    @Test
    fun lockedAndUnknownStatesCannotBeMadePendingByAStoreAccount() {
        val stores = listOf(plain, MnemonicSetStore.Current.Found(eoa, MnemonicSetStore.Kind.V3, "{}", 1))
        for (vault in listOf(
            NativeWalletVault.State.Locked("unreadable"),
            NativeWalletVault.State.Locked("passcode_not_provided"),
            NativeWalletVault.State.Locked("rollback_pending"),
            NativeWalletVault.State.Locked("discard_pending"),
            null,
        )) for (store in stores) {
            val result = NoPageListenPolicy.decide(
                vault, store, true, true, eoa, sessionReadyEoa = eoa, sessionKeyVerified = true, allowPending = true,
            )
            assertTrue("vault=$vault result=$result", result is NoPageListenPolicy.Decision.Refuse)
            val expected = if (vault == null) "vault_unknown" else "vault_locked"
            assertEquals(expected, (result as NoPageListenPolicy.Decision.Refuse).diag)
        }
    }

    @Test
    fun v3RetryRequiresBothTheMatchingSessionAndAValidatedSessionKey() {
        val v3 = MnemonicSetStore.Current.Found(eoa, MnemonicSetStore.Kind.V3, "{}", 1)
        val first = NoPageListenPolicy.walletAccount(NativeWalletVault.State.NoKey, v3, null, false)
        assertEquals("v3_waits_passphrase", (first as NoPageListenPolicy.WalletAccountResult.Refused).diag)
        val wrongSession = NoPageListenPolicy.walletAccount(NativeWalletVault.State.NoKey, v3, "0x2222222222222222222222222222222222222222", true)
        assertEquals("v3_waits_passphrase", (wrongSession as NoPageListenPolicy.WalletAccountResult.Refused).diag)
        val retry = NoPageListenPolicy.walletAccount(NativeWalletVault.State.NoKey, v3, eoa, true)
        assertTrue(retry is NoPageListenPolicy.WalletAccountResult.Available)
    }

    @Test
    fun statusLogHasCategoriesButNeverTheWalletAddress() {
        val log = NoPageListenPolicy.diagnostic(NativeWalletVault.State.Locked("unreadable"), plain, false, "vault_locked")
        assertEquals("vault=Locked store=PLAIN session=false diag=vault_locked", log)
        assertFalse(log.contains("0x"))
        assertFalse(log.contains(eoa))
    }

    private fun function(name: String): String {
        val start = Regex("\\n    (?:private |internal )?fun $name\\(").find(module)?.range?.first
            ?: error("$name is missing")
        val next = Regex("\\n    [A-Za-z@/}]").find(module, start + 1)?.range?.first ?: module.length
        return module.substring(start, next)
    }
}
