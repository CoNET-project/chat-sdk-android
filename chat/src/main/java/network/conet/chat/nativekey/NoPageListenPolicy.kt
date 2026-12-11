package network.conet.chat.nativekey

/**
 * The start decision of the no-page listen (pgpReady and walletKey). Pure: it reads only the states it is given.
 *
 * - The account and the wallet key: a Ready vault gives its account (the vault key is used, as before; the store answers only for that account).
 *   A NoKey vault with a plain current set gives the set's account and key (in memory, zeroed by the caller). A v3 set does not start the listen
 *   until the passphrase of step (2) is there. An absent, unknown or Locked vault, and an unknown store, do not start.
 * - PGP readiness: the native PGP vault is Ready, or the published PGP store holds its private armor. In the second case the store's account must
 *   be the wallet account (case-insensitive); a mismatch does not start the listen. The PGP store is read only.
 *
 * Each refusal names a diagnostic code; no key material is in a code.
 */
internal object NoPageListenPolicy {

    enum class WalletSource { VAULT, STORE_PLAIN, STORE_SESSION }

    class WalletAccount(val eoa: String, val source: WalletSource)

    sealed class WalletAccountResult {
        class Available(val account: WalletAccount) : WalletAccountResult()
        class Refused(val diag: String) : WalletAccountResult()
    }

    sealed class Decision {
        class Start(val eoa: String, val source: WalletSource) : Decision()

        /**
         * Only with allowPending: the wallet is known, the PGP material is not complete yet. [adoptStore] says the published store may supply its
         * public armor, route and mailbox (see [storeAdoptable]). [missing] is the refusal code the same call gives without allowPending.
         */
        class Pending(val eoa: String, val source: WalletSource, val adoptStore: Boolean, val missing: String) : Decision()
        class Refuse(val diag: String) : Decision()
    }

    /**
     * The published store's fields are used only for the wallet's own account, and only when the PGP private key is readable (r2 M1). This is the
     * same condition the start of a complete listen rests on, except that the native vault's readiness alone does not pass a mismatched account.
     */
    fun storeAdoptable(eoa: String, pgpVaultReady: Boolean, pgpStoreHasPrivate: Boolean, pgpStoreEoa: String?): Boolean =
        (pgpVaultReady || pgpStoreHasPrivate) && !pgpStoreEoa.isNullOrBlank() && pgpStoreEoa.equals(eoa, ignoreCase = true)

    /** Resolve the current account without ever falling through a locked or unreadable vault. Pure over the supplied snapshots. */
    fun walletAccount(
        vault: NativeWalletVault.State?,
        store: MnemonicSetStore.Current,
        sessionReadyEoa: String?,
        sessionKeyVerified: Boolean,
    ): WalletAccountResult {
        val resolved = when (vault) {
            null -> return WalletAccountResult.Refused("vault_unknown")
            is NativeWalletVault.State.Ready -> WalletAccount(vault.eoa.lowercase(), WalletSource.VAULT)
            is NativeWalletVault.State.Locked -> return WalletAccountResult.Refused("vault_locked")
            is NativeWalletVault.State.NoKey -> when (store) {
                is MnemonicSetStore.Current.Found -> when (store.kind) {
                    MnemonicSetStore.Kind.PLAIN -> WalletAccount(store.eoa.lowercase(), WalletSource.STORE_PLAIN)
                    MnemonicSetStore.Kind.V3 -> if (
                        sessionReadyEoa != null && sessionReadyEoa.equals(store.eoa, ignoreCase = true) && sessionKeyVerified
                    ) {
                        WalletAccount(store.eoa.lowercase(), WalletSource.STORE_SESSION)
                    } else {
                        return WalletAccountResult.Refused("v3_waits_passphrase")
                    }
                }
                is MnemonicSetStore.Current.Absent -> return WalletAccountResult.Refused("no_store_set")
                is MnemonicSetStore.Current.Unknown -> return WalletAccountResult.Refused("store_unknown")
            }
        }
        return WalletAccountResult.Available(resolved)
    }

    /** A log-safe status string. It deliberately exposes neither the account nor any credential material. */
    fun diagnostic(
        vault: NativeWalletVault.State?,
        store: MnemonicSetStore.Current,
        sessionReady: Boolean,
        diag: String,
    ): String {
        val vaultCategory = when (vault) {
            null -> "unknown"
            is NativeWalletVault.State.Ready -> "Ready"
            is NativeWalletVault.State.NoKey -> "NoKey"
            is NativeWalletVault.State.Locked -> "Locked"
        }
        val storeCategory = when (store) {
            is MnemonicSetStore.Current.Found -> store.kind.name
            is MnemonicSetStore.Current.Absent -> "Absent"
            is MnemonicSetStore.Current.Unknown -> "Unknown"
        }
        return "vault=$vaultCategory store=$storeCategory session=$sessionReady diag=$diag"
    }

    fun decide(
        vault: NativeWalletVault.State?,
        store: MnemonicSetStore.Current,
        pgpVaultReady: Boolean,
        pgpStoreHasPrivate: Boolean,
        pgpStoreEoa: String?,
        pgpStorePresent: Boolean = true,
        routePublicPresent: Boolean = true,
        sessionReadyEoa: String? = null,
        sessionKeyVerified: Boolean = false,
        allowPending: Boolean = false,
    ): Decision {
        val wallet = when (val result = walletAccount(vault, store, sessionReadyEoa, sessionKeyVerified)) {
            is WalletAccountResult.Available -> result.account
            is WalletAccountResult.Refused -> return Decision.Refuse(result.diag)
        }
        val eoa = wallet.eoa
        val source = wallet.source
        // The first refusal in this order is the code; the order is the one this policy has always used.
        val missing = when {
            !pgpVaultReady && !pgpStoreHasPrivate -> "pgp_not_ready"
            !pgpVaultReady && (pgpStoreEoa.isNullOrBlank() || !pgpStoreEoa.equals(eoa, ignoreCase = true)) -> "pgp_store_eoa_mismatch"
            // The published PGP store supplies the public and the route armor and the mailbox; without the store the listen has no identity.
            !pgpStorePresent -> "pgp_store_missing"
            // The route public key is used by the listen (route registration and the listen's own route check): its absence refuses with a code.
            !routePublicPresent -> "route_public_missing"
            else -> null
        }
        if (missing == null) return Decision.Start(eoa.lowercase(), source)
        if (!allowPending) return Decision.Refuse(missing)
        return Decision.Pending(
            eoa = eoa.lowercase(),
            source = source,
            adoptStore = pgpStorePresent && storeAdoptable(eoa, pgpVaultReady, pgpStoreHasPrivate, pgpStoreEoa),
            missing = missing,
        )
    }
}
