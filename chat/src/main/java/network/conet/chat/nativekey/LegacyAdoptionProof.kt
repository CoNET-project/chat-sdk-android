package network.conet.chat.nativekey

/**
 * The three proofs a legacy PGP key (an older build's single slot, `beamio_chat_pgp_v1`) must pass before the SDK adopts it as the account's
 * first identity (ruling R3, 2026-12-08, under the cold-start rule 10: a label is not an owner proof).
 *
 *  1. the private key pairs with the supplied public key (fingerprint, subkey and the whole ring);
 *  2. the owner is the account that passed the wallet gate in this same run ([gateEoa], the mnemonic-derived account), and the legacy copy's
 *     owner label (the candidate's [candidateEoa]) names that same account. The label only selects the candidate; it is never the proof alone;
 *  3. the on-chain AddressPGP registration of the account holds the same fingerprint.
 *
 * All three must pass. Any mismatch refuses the adoption, and nothing is written from the legacy key: the original stays where it is.
 * No gate account readable now refuses too ("gate_unavailable"): this run skips the legacy import and continues, and no retry is scheduled for it.
 * Unknown (a cryptographic operation that could not be confirmed) keeps the caller's retry and never generates a key.
 * The proof runs before any write.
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
        candidateEoa: String?,
        gateEoa: String?,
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
        // 2. owner: the wallet gate of this run must name this account (no gate account readable now refuses: the legacy import is skipped for this
        //    run, and no retry is scheduled for it), and the label of the legacy copy must name that same gate account.
        if (gateEoa == null) return Verdict.Refuse("gate_unavailable")
        if (!gateEoa.equals(accountEoa, ignoreCase = true)) return Verdict.Refuse("gate_mismatch")
        if (candidateEoa == null || !candidateEoa.equals(gateEoa, ignoreCase = true)) return Verdict.Refuse("owner_mismatch")
        // 3. chain: the on-chain registration must hold this same key. No registration is not a proof.
        if (onChainFingerprint == null || !onChainFingerprint.equals(valid.identity.fingerprint, ignoreCase = true)) {
            return Verdict.Refuse("chain_mismatch")
        }
        return Verdict.Adopt(armor)
    }
}
