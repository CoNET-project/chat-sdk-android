package network.conet.chat.nativekey

/**
 * The three proofs a legacy PGP key (an older build's single slot, `beamio_chat_pgp_v1`) must pass before the SDK adopts it as the account's
 * first identity (ruling R3, 2026-12-08, under the cold-start rule 10: a label is not an owner proof).
 *
 *  1. the private key pairs with the supplied public key (fingerprint, subkey and the whole ring);
 *  2. the key's owner label equals the account derived from the mnemonic (a filter only: the label alone is not proof);
 *  3. the on-chain AddressPGP registration of the account holds the same fingerprint.
 *
 * All three must pass. Any mismatch refuses the adoption, and nothing is written from the legacy key: the original stays where it is.
 * Unknown (a cryptographic operation that could not be confirmed) keeps the caller's retry, as before. The proof runs before any write.
 */
internal object LegacyAdoptionProof {
    sealed class Verdict {
        class Adopt(val armor: String) : Verdict()
        class Refuse(val reason: String) : Verdict()
        object Unknown : Verdict()
    }

    fun verify(
        armor: String,
        publicArmor: String?,
        ownerEoa: String?,
        accountEoa: String,
        onChainFingerprint: String?,
    ): Verdict {
        // 1. keypair: without a public key there is nothing to pair, so the key is refused.
        if (publicArmor == null) return Verdict.Refuse("no_public_armor")
        val valid = when (val checked = LocalPgpImportCheck.check(armor, publicArmor)) {
            is LocalPgpImportCheck.Result.Valid -> checked
            is LocalPgpImportCheck.Result.Invalid -> return Verdict.Refuse("keypair_mismatch")
            is LocalPgpImportCheck.Result.Unknown -> return Verdict.Unknown
        }
        // 2. owner: the label must name this account (the mnemonic-derived EOA).
        if (ownerEoa == null || !ownerEoa.equals(accountEoa, ignoreCase = true)) return Verdict.Refuse("owner_mismatch")
        // 3. chain: the on-chain registration must hold this same key. No registration is not a proof.
        if (onChainFingerprint == null || !onChainFingerprint.equals(valid.identity.fingerprint, ignoreCase = true)) {
            return Verdict.Refuse("chain_mismatch")
        }
        return Verdict.Adopt(armor)
    }
}
