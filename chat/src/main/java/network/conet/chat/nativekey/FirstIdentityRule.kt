package network.conet.chat.nativekey

/**
 * The `legacy` and `chain` fields of `pgpRestoreEvaluate` (frozen shell passcode protocol §13; passcode vectors `pgpRestoreEvaluateReply`,
 * cases S-1…S-10). Pure: the caller supplies the readings. Anything missing or unknown is `unknown` (fail closed).
 *
 * Chain caliber (single RPC): the primary endpoint answers registered → `registered`; a successful read with no
 * registration → `unregistered`; a failure, timeout, malformed answer or wrong chain id → `unknown`. No second endpoint is needed.
 */
internal object FirstIdentityRule {
    /**
     * The `legacy` field (R2, 2026-12-08). Neither legacy source is read for it any more: the start-up report and the old single-slot armor (with or
     * without a label) judge no existence here. The value is fixed ABSENT, so that the chain check alone gates a creation entry (cold-start rule 10).
     * The field name, the value set and the frame are unchanged.
     */
    fun legacyVerdict(): String = "ABSENT"

    /** The `chain` field from one RPC outcome: `registered`, `unregistered`, or anything else (timeout, error, malformed) as unknown. */
    fun chainVerdict(outcome: String?): String = when (outcome) {
        "registered", "unregistered" -> outcome
        else -> "unknown"
    }

    /** The `chain` field from a single-RPC read of the chain (the same mapping as [chainVerdict], from the three-state identity read). */
    fun chainOfRead(chain: AddressPgpChain): String = when (chain.identityRead()) {
        is IdentityRead.Present -> "registered"
        IdentityRead.Absent -> "unregistered"
        IdentityRead.Unknown -> "unknown"
    }

    /** The creation entry opens only for a first identity with no legacy copy and an unregistered chain (protocol §13 rule). */
    fun creationEntryOpen(state: String, legacy: String, chain: String): Boolean =
        state == "first_identity" && legacy == "ABSENT" && chain == "unregistered"
}
