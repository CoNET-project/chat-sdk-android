package network.conet.chat.nativekey

/**
 * The caller key judgement of an incoming call. The SDK judges the caller's key itself; the page does not.
 *
 * The steps, fixed (the chain judgement of the call-key rules):
 *  0. [route] is given and empty: unconfirmed, and the chain is not read. A path that carries no route passes null.
 *  1. one read of the caller's AddressPGP record from the primary endpoint, CoNET L1 chain only. A read that fails, a wrong chain id, or a
 *     malformed answer is [Verdict.UNCONFIRMED]. A read that answers is a result: no record, or a record whose armor is not a usable public key
 *     (unparseable, or primary-only), is [Verdict.DENY_MISMATCH].
 *  2. a pin of this contact that equals the primary fingerprint passes as [Verdict.PASS_SAME], once the encryption subkey among the subkeys
 *     verifies ([EncryptionSubkey.selectable]). A binding that does not verify is a deny; a binding this side cannot verify is unconfirmed.
 *  3. otherwise the chain conditions: the key holds exactly one subkey, that subkey is a valid encryption subkey ([EncryptionSubkey.sole]), the read
 *     comes from the whitelisted contract on chain 224422, it was made for the caller's address, and the record's key ID is that subkey's. All hold:
 *     [Verdict.PASS_FIRST_CONTACT] (no pin before) or [Verdict.PASS_CHANGED] (a different pin before, kept as `prev`), and the new pin is stored.
 *     Any one fails: [Verdict.DENY_MISMATCH], and the stored pin is left as it was.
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

    /** The whitelisted AddressPGP contract on CoNET L1, in lower case. */
    private const val WHITELIST = "0x684b0ac760cee9c9b85de36d69746420648cf9e2"

    /**
     * The read's source is the whitelisted contract on chain 224422, queried for the caller: the three conditions of the PWA's chainRecordTrusted.
     * A null source, a chain id that is not the number 224422, another contract, or another queried address does not pass.
     */
    internal fun sourceTrusted(source: ReadSource?, caller: String): Boolean {
        val s = source ?: return false
        return caller.isNotEmpty() && s.chainId == AddressPgpChain.CONET_CHAIN_ID &&
            s.contract?.lowercase() == WHITELIST && s.queriedAddress?.lowercase() == caller
    }

    /**
     * Judges [callerEoa] for the local account [localEoa]. [store] holds the local account's pins; [rpcFor] is the transport (production: HTTP,
     * tests: a fixed answer). [epoch] is the account's clear generation read ([CallKeyStore.epochOf]) when the judgement was requested: a pin is
     * written only while the account was not cleared since then. [route] is the route of the call when the path carries one; null when it does not.
     * [afterRead] adjusts the chain once it is read; the production path passes the identity, the vector run passes the case's source.
     */
    fun judge(
        callerEoa: String,
        localEoa: String,
        nowMs: Long,
        store: CallKeyStore,
        config: AddressPgpConfig = AddressPgpConfig.default,
        rpcFor: (RegistryEndpoint) -> AddressPgpRead.Rpc,
        epoch: Long,
        route: String? = null,
        afterRead: (AddressPgpChain) -> AddressPgpChain = { it },
    ): Verdict {
        if (route != null && route.isEmpty()) return Verdict.UNCONFIRMED
        val caller = callerEoa.lowercase()
        val chain = afterRead(AddressPgpChain.readSingle(caller, config, rpcFor))
        if (!chain.answeredRecord()) return Verdict.UNCONFIRMED
        val key = (chain.registeredKey() as? RegisteredKeyRead.Present)?.key ?: return Verdict.DENY_MISMATCH
        val primary = SCHEME + key.fingerprint.lowercase()
        val account = when (val r = store.read(localEoa)) {
            is CallKeyStore.Read.Ok -> r.account
            else -> CallKeyStore.Account(localEoa.lowercase())
        }
        val stored = account.contacts[caller]
        if (stored != null && stored.fp == primary) {
            return when (val r = EncryptionSubkey.pinnedChoice(key.publicArmor, nowMs)) {
                is EncryptionSubkey.Reading.Usable -> Verdict.PASS_SAME
                is EncryptionSubkey.Reading.Denied -> Verdict.DENY_MISMATCH
                is EncryptionSubkey.Reading.Unverifiable -> Verdict.UNCONFIRMED
            }
        }
        val enc = when (val r = EncryptionSubkey.sole(key.publicArmor, nowMs)) {
            is EncryptionSubkey.Reading.Usable -> r.selected
            is EncryptionSubkey.Reading.Denied -> return Verdict.DENY_MISMATCH
            is EncryptionSubkey.Reading.Unverifiable -> return Verdict.UNCONFIRMED
        }
        val listed = key.chainId == AddressPgpChain.CONET_CHAIN_ID && key.contract == WHITELIST
        val ownRecord = key.account == caller
        val recordId = chain.recordPgpKeyId()
        val sourced = sourceTrusted(chain.readSource(), caller)
        if (!(listed && ownRecord && sourced && keyIdMatchesFingerprint(recordId, enc.fingerprint))) return Verdict.DENY_MISMATCH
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
        store.writeIfCurrent(account, nowMs, epoch)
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
