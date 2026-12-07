package network.conet.chat.nativekey

/**
 * The caller key judgement of an incoming call. The SDK judges the caller's key itself; the page does not.
 *
 * The steps, fixed:
 *  1. one read of the caller's AddressPGP record from the primary endpoint, CoNET L1 chain only. A read that fails, or a record that does not
 *     parse, is [Verdict.UNCONFIRMED] (never a verdict on the key).
 *  2. no record on the chain is [Verdict.DENY_MISMATCH].
 *  3. the encryption subkey is the one OpenPGP selects ([EncryptionSubkey]); none or an ambiguous one is [Verdict.DENY_MISMATCH].
 *  4. a pin of this contact that equals the primary fingerprint is [Verdict.PASS_SAME] (the PWA's rule; no further check).
 *  5. otherwise the chain conditions (the PWA's chainRecordTrust): the read comes from the whitelisted contract on chain 224422, it was made for
 *     the caller's address, and the record's key ID is the key ID of the encryption subkey. All hold: [Verdict.PASS_FIRST_CONTACT] (no pin before)
 *     or [Verdict.PASS_CHANGED] (a different pin before, kept as `prev`), and the new pin is stored. Any one fails: [Verdict.DENY_MISMATCH], and
 *     the stored pin is left as it was.
 *
 * Nothing is trusted on an ambiguity. A failed store write does not change a pass (the chain conditions already held); it is only the pin that is lost.
 */
internal object CallerKeyJudge {
    enum class Verdict(val wire: String) {
        PASS_SAME("pass_same"),
        PASS_FIRST_CONTACT("pass_first_contact"),
        PASS_CHANGED("pass_changed"),
        DENY_MISMATCH("deny_mismatch"),
        UNCONFIRMED("unconfirmed");

        val passed: Boolean get() = this == PASS_SAME || this == PASS_FIRST_CONTACT || this == PASS_CHANGED
    }

    private const val SCHEME = "openpgp:"
    private val HEX = Regex("^[0-9a-f]+$")

    /**
     * Judges [callerEoa] for the local account [localEoa]. [store] holds the local account's pins; [rpcFor] is the transport (production: HTTP,
     * tests: a fixed answer). [epoch] is the account's clear generation read ([CallKeyStore.epochOf]) when the judgement was requested: a pin is
     * written only while the account was not cleared since then. Null writes without that check.
     */
    fun judge(
        callerEoa: String,
        localEoa: String,
        nowMs: Long,
        store: CallKeyStore,
        config: AddressPgpConfig = AddressPgpConfig.default,
        rpcFor: (RegistryEndpoint) -> AddressPgpRead.Rpc,
        epoch: Long? = null,
    ): Verdict {
        val caller = callerEoa.lowercase()
        val chain = AddressPgpChain.readSingle(caller, config, rpcFor)
        if (!chain.chainReadable()) return Verdict.UNCONFIRMED
        val key = (chain.registeredKey() as? RegisteredKeyRead.Present)?.key ?: return Verdict.DENY_MISMATCH
        val enc = EncryptionSubkey.select(key.publicArmor, nowMs) ?: return Verdict.DENY_MISMATCH
        val primary = SCHEME + key.fingerprint.lowercase()
        val account = when (val r = store.read(localEoa)) {
            is CallKeyStore.Read.Ok -> r.account
            else -> CallKeyStore.Account(localEoa.lowercase())
        }
        val stored = account.contacts[caller]
        if (stored != null && stored.fp == primary) return Verdict.PASS_SAME
        val listed = key.chainId == AddressPgpChain.CONET_CHAIN_ID && key.contract == config.contract.lowercase()
        val ownRecord = key.account == caller
        val recordId = chain.recordPgpKeyId()
        if (!(listed && ownRecord && keyIdMatchesFingerprint(recordId, enc.fingerprint))) return Verdict.DENY_MISMATCH
        account.pin(
            caller,
            CallKeyStore.Pin(
                fp = primary,
                encFp = enc.fingerprint,
                recordKeyId = normHex(recordId),
                chainId = key.chainId,
                pinnedAt = nowMs,
                via = if (stored == null) "first_contact" else "changed",
                prev = stored?.fp,
            ),
        )
        if (epoch == null) store.write(account, nowMs) else store.writeIfCurrent(account, nowMs, epoch)
        return if (stored == null) Verdict.PASS_FIRST_CONTACT else Verdict.PASS_CHANGED
    }

    /**
     * True when the record's key ID is the key in use: 16 hex digits (the low 64 bits of a v4 fingerprint, the high 64 bits of a v6 one) or the full
     * fingerprint. Case and a 0x prefix are ignored; anything else does not match. The same rule as the PWA's `keyIdMatchesFingerprint`.
     */
    internal fun keyIdMatchesFingerprint(recordKeyId: String?, fingerprint: String): Boolean {
        val id = normHex(recordKeyId)
        val fp = normHex(fingerprint)
        if (!HEX.matches(id) || !HEX.matches(fp)) return false
        return when (fp.length) {
            40 -> id == fp || (id.length == 16 && fp.endsWith(id))
            64 -> id == fp || (id.length == 16 && fp.startsWith(id))
            else -> false
        }
    }

    private fun normHex(value: String?): String = (value ?: "").trim().lowercase().removePrefix("0x")
}
