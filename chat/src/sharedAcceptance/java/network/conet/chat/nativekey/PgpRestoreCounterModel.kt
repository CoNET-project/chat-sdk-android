package network.conet.chat.nativekey

/**
 * The test-side counter model (D481 续, S2a): the nine restore counters, derived from what a run shows and never read from the machine's own
 * counters. It is fed by three hooks (a chain write made by the machine, a key generation, an external write) and, per step, by the step's
 * answer and the vault slot kinds before and after the step. Each rule names the machine code it follows, so a mismatch points at the rule.
 */
internal class PgpRestoreCounterModel {
    /** The kind of one device's three vault slots: "NoKey", "Ready", "Locked" or "Error" (a read that threw). */
    data class Slots(val active: String, val old: String, val pending: String)

    var keygen = 0
        private set
    var onchainWrites = 0
        private set
    var backupWrites = 0
        private set
    var registrations = 0
        private set
    var replacements = 0
        private set
    var localWrites = 0
        private set
    var pendingDiscarded = 0
        private set
    var externalWrites = 0
        private set

    /** The wallet interface has no write method ([PgpRestoreWallet]), so no step can count a wallet write. */
    val walletWrites: Int = 0

    /** Hook: a key was generated (the machine asks its key source once per generation). */
    fun onKeygen() {
        keygen++
    }

    /**
     * Hook: the machine wrote the chain (writeIdentity, registerDirect). [priorHeld] is whether the chain held a record before the write
     * (an identity or a backup text): such a write is a replacement.
     */
    fun onMachineWrite(priorHeld: Boolean) {
        onchainWrites++
        backupWrites++
        registrations++
        if (priorHeld) replacements++
    }

    /** Hook: an external write by another client (externalWrite). It is not a step of a device. */
    fun onExternalWrite() {
        externalWrites++
    }

    /**
     * One machine step: [op] and [devId] (null when the step names no device), the answer [result] and [code], and the slots of every device
     * before ([pre]) and after ([post]) the step.
     */
    fun applyStep(op: String, devId: String?, result: String, code: String?, pre: Map<String, Slots>, post: Map<String, Slots>) {
        for ((id, p) in pre) {
            val q = post.getValue(id)
            // L-b: the active slot is written from NoKey: writeIdentity (after activeHoldsKey), evalRestore (before its counter), resume.
            if (p.active != "Ready" && q.active == "Ready") localWrites++
            // L-a: the old slot is written before a replacement (wrapOldBackupIfReadable).
            if (p.old != "Ready" && q.old == "Ready") localWrites++
            // L-c: the pending slot is written by keygen (after pending.put).
            if (p.pending != "Ready" && q.pending == "Ready") localWrites++
        }
        if (op == "resume" && devId != null) {
            val p = pre.getValue(devId)
            val q = post.getValue(devId)
            // L-d: resume's match branch counts when the active slot holds the pending key without having been written in this step
            // (the "already holds" case). The answers reconciled_complete and pgp_write_in_progress come only from that branch.
            val matched = result == "reconciled_complete" || (result == "undetermined" && code == "pgp_write_in_progress")
            val activeWritten = p.active != "Ready" && q.active == "Ready"
            if (matched && !activeWritten) localWrites++
            // P-b: resume's discard branch counts when it clears the pending key (reconciled_discarded is answered only after that).
            if (result == "reconciled_discarded") pendingDiscarded++
        }
        // P-a: commit's version or first-identity conflict clears the pending key it generated, and answers cas_conflict only after that.
        if (op == "commit" && result == "rejected" && code == "cas_conflict") pendingDiscarded++
    }
}
