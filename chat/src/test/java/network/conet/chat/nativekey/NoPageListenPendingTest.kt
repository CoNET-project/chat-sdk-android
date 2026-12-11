package network.conet.chat.nativekey

import network.conet.chat.nativekey.NoPageListenPolicy.Decision
import network.conet.chat.nativekey.NoPageListenPolicy.WalletSource
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * The pending decision of the no-page start (r2 R2-3, B2, B3) against the start decision as it stood at 89c76652.
 *
 * [legacyDecide] is that decision copied verbatim: the baseline. The grid runs over every combination of the inputs, so the complete start cannot
 * drift from the baseline, and allowPending differs only where a pending session is meant to differ.
 */
class NoPageListenPendingTest {

    private val eoa = "0xd49251e1e9f4d4d5bac808861fa4ce23053c986f"
    private val other = "0x2222222222222222222222222222222222222222"
    private val phrase = "fog spot notable regret pizza coffee harvest ensure fog spot notable reflect"

    private data class Input(
        val vault: NativeWalletVault.State?,
        val store: MnemonicSetStore.Current,
        val pgpVaultReady: Boolean,
        val pgpStoreHasPrivate: Boolean,
        val pgpStoreEoa: String?,
        val pgpStorePresent: Boolean,
        val routePublicPresent: Boolean,
        val sessionReadyEoa: String?,
        val sessionKeyVerified: Boolean,
    )

    /** The start decision at 89c76652, copied as it stood. Returns `Start:eoa:source` or `Refuse:diag`. */
    private fun legacyDecide(i: Input): String {
        val pair: Pair<String, WalletSource> = when (val vault = i.vault) {
            null -> return "Refuse:vault_unknown"
            is NativeWalletVault.State.Ready -> vault.eoa to WalletSource.VAULT
            is NativeWalletVault.State.Locked -> return "Refuse:vault_locked"
            is NativeWalletVault.State.NoKey -> when (val store = i.store) {
                is MnemonicSetStore.Current.Found -> when (store.kind) {
                    MnemonicSetStore.Kind.PLAIN -> store.eoa to WalletSource.STORE_PLAIN
                    MnemonicSetStore.Kind.V3 ->
                        if (i.sessionReadyEoa != null && i.sessionReadyEoa.equals(store.eoa, ignoreCase = true) && i.sessionKeyVerified) {
                            store.eoa to WalletSource.STORE_SESSION
                        } else {
                            return "Refuse:v3_waits_passphrase"
                        }
                }
                is MnemonicSetStore.Current.Absent -> return "Refuse:no_store_set"
                is MnemonicSetStore.Current.Unknown -> return "Refuse:store_unknown"
            }
        }
        val (walletEoa, source) = pair
        if (!i.pgpVaultReady) {
            if (!i.pgpStoreHasPrivate) return "Refuse:pgp_not_ready"
            if (i.pgpStoreEoa.isNullOrBlank() || !i.pgpStoreEoa.equals(walletEoa, ignoreCase = true)) {
                return "Refuse:pgp_store_eoa_mismatch"
            }
        }
        if (!i.pgpStorePresent) return "Refuse:pgp_store_missing"
        if (!i.routePublicPresent) return "Refuse:route_public_missing"
        return "Start:${walletEoa.lowercase()}:$source"
    }

    private fun decideNow(i: Input, allowPending: Boolean): Decision = NoPageListenPolicy.decide(
        vault = i.vault,
        store = i.store,
        pgpVaultReady = i.pgpVaultReady,
        pgpStoreHasPrivate = i.pgpStoreHasPrivate,
        pgpStoreEoa = i.pgpStoreEoa,
        pgpStorePresent = i.pgpStorePresent,
        routePublicPresent = i.routePublicPresent,
        sessionReadyEoa = i.sessionReadyEoa,
        sessionKeyVerified = i.sessionKeyVerified,
        allowPending = allowPending,
    )

    private fun key(d: Decision): String = when (d) {
        is Decision.Start -> "Start:${d.eoa}:${d.source}"
        is Decision.Refuse -> "Refuse:${d.diag}"
        is Decision.Pending -> "Pending:${d.eoa}:${d.source}:${d.missing}"
    }

    private fun grid(): List<Input> {
        val vaults: List<NativeWalletVault.State?> = listOf(
            null,
            NativeWalletVault.State.NoKey,
            NativeWalletVault.State.Ready(eoa),
            NativeWalletVault.State.Ready(other),
            NativeWalletVault.State.Locked("unreadable"),
        )
        val stores: List<MnemonicSetStore.Current> = listOf(
            MnemonicSetStore.Current.Absent,
            MnemonicSetStore.Current.Unknown("x"),
            MnemonicSetStore.Current.Found(eoa, MnemonicSetStore.Kind.PLAIN, phrase, 0),
            MnemonicSetStore.Current.Found(other, MnemonicSetStore.Kind.PLAIN, phrase, 0),
            MnemonicSetStore.Current.Found(eoa, MnemonicSetStore.Kind.V3, "{}", 1),
            MnemonicSetStore.Current.Found(other, MnemonicSetStore.Kind.V3, "{}", 1),
        )
        val out = ArrayList<Input>()
        for (vault in vaults) for (store in stores) for (ready in listOf(false, true)) for (priv in listOf(false, true))
            for (storeEoa in listOf(null, "", eoa, eoa.uppercase(), other)) for (present in listOf(false, true))
                for (route in listOf(false, true)) for (session in listOf(null, eoa, other)) for (verified in listOf(false, true)) {
                    out += Input(vault, store, ready, priv, storeEoa, present, route, session, verified)
                }
        return out
    }

    private val pendingCodes = setOf("pgp_not_ready", "pgp_store_eoa_mismatch", "pgp_store_missing", "route_public_missing")

    @Test
    fun theCompleteStartIsTheBaselineForEveryInput() {
        val inputs = grid()
        assertEquals(5 * 6 * 2 * 2 * 5 * 2 * 2 * 3 * 2, inputs.size)
        for (i in inputs) {
            assertEquals(i.toString(), legacyDecide(i), key(decideNow(i, allowPending = false)))
        }
    }

    @Test
    fun aPendingSessionOnlyReplacesAPgpOrRouteRefusalAndKeepsEveryOtherCode() {
        for (i in grid()) {
            val legacy = legacyDecide(i)
            val now = decideNow(i, allowPending = true)
            when {
                legacy.startsWith("Start:") -> assertEquals(i.toString(), legacy, key(now))
                legacy.removePrefix("Refuse:") in pendingCodes -> {
                    val p = now as? Decision.Pending ?: error("$i expected Pending, was ${key(now)}")
                    assertEquals(i.toString(), legacy.removePrefix("Refuse:"), p.missing)
                }
                else -> assertEquals(i.toString(), legacy, key(now))
            }
        }
    }

    /** M1: the store's fields are adopted only for the wallet's own account and only with a readable PGP private key. */
    @Test
    fun theStoreIsAdoptableOnlyForItsAccountWithAReadablePrivateKey() {
        assertTrue(NoPageListenPolicy.storeAdoptable(eoa, pgpVaultReady = true, pgpStoreHasPrivate = false, pgpStoreEoa = eoa))
        assertTrue(NoPageListenPolicy.storeAdoptable(eoa, pgpVaultReady = false, pgpStoreHasPrivate = true, pgpStoreEoa = eoa.uppercase()))
        // A mismatched account is not adopted even when the native PGP vault is ready (the gap O1 applies to the complete start only).
        assertFalse(NoPageListenPolicy.storeAdoptable(eoa, pgpVaultReady = true, pgpStoreHasPrivate = true, pgpStoreEoa = other))
        assertFalse(NoPageListenPolicy.storeAdoptable(eoa, pgpVaultReady = true, pgpStoreHasPrivate = true, pgpStoreEoa = null))
        assertFalse(NoPageListenPolicy.storeAdoptable(eoa, pgpVaultReady = true, pgpStoreHasPrivate = true, pgpStoreEoa = ""))
        // No readable private key: not adopted, even for the same account.
        assertFalse(NoPageListenPolicy.storeAdoptable(eoa, pgpVaultReady = false, pgpStoreHasPrivate = false, pgpStoreEoa = eoa))
    }

    @Test
    fun noKeyPlainWithNoPgpCanEnterPendingOnlyForColdStart() {
        val plain = MnemonicSetStore.Current.Found(eoa, MnemonicSetStore.Kind.PLAIN, phrase, 0)
        val input = Input(
            NativeWalletVault.State.NoKey, plain, false, false, null, false, false, null, false,
        )
        val cold = decideNow(input, allowPending = true) as Decision.Pending
        assertEquals(eoa, cold.eoa)
        assertEquals("pgp_not_ready", cold.missing)
        assertEquals(WalletSource.STORE_PLAIN, cold.source)
        assertEquals("pgp_not_ready", (decideNow(input, allowPending = false) as Decision.Refuse).diag)
    }

    @Test
    fun aPendingDecisionAdoptsTheStoreExactlyWhenTheRuleAllows() {
        for (i in grid()) {
            val now = decideNow(i, allowPending = true)
            if (now is Decision.Pending) {
                val expected = i.pgpStorePresent &&
                    NoPageListenPolicy.storeAdoptable(now.eoa, i.pgpVaultReady, i.pgpStoreHasPrivate, i.pgpStoreEoa)
                assertEquals(i.toString(), expected, now.adoptStore)
            }
        }
    }

    @Test
    fun theVaultAndStoreRefusalsStayRefusalsEvenWithAPendingMandate() {
        val locked = Input(NativeWalletVault.State.Locked("x"), MnemonicSetStore.Current.Absent, false, false, null, true, true, null, false)
        assertEquals("Refuse:vault_locked", key(decideNow(locked, allowPending = true)))
        val v3 = Input(
            NativeWalletVault.State.NoKey, MnemonicSetStore.Current.Found(eoa, MnemonicSetStore.Kind.V3, "{}", 1),
            false, false, null, true, true, null, false,
        )
        assertEquals("Refuse:v3_waits_passphrase", key(decideNow(v3, allowPending = true)))
    }
}
