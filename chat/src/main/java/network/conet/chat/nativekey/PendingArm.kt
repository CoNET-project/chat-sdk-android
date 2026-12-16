package network.conet.chat.nativekey

/**
 * The gate that starts a no-page pending session (r2 M2, M3, M5). Pure: the caller reads the states on the main thread and acts on the answer.
 * It holds no Android type, so the order of the checks is testable on the JVM.
 */
internal object PendingArm {

    enum class Action { NONE, CLEAR_PENDING, WAIT, START }

    /**
     * [isCurrent]: the session is still the module's current session. [pending]: the pending mark is set. [owns]: the session's account and epoch
     * are still the owner's. [listenActive]: the listen is already started. [signerReady]: the signer holds the wallet key. [canListen]: the route
     * and the roster are both present.
     */
    fun decide(
        isCurrent: Boolean,
        pending: Boolean,
        owns: Boolean,
        listenActive: Boolean,
        signerReady: Boolean,
        canListen: Boolean,
    ): Action = when {
        !isCurrent || !pending || !owns -> Action.NONE
        listenActive -> Action.CLEAR_PENDING
        !signerReady || !canListen -> Action.WAIT
        else -> Action.START
    }

    /** The listen needs the route armor and at least one roster node. The published PGP store is not required here (r2 S1). */
    fun canListen(routeArmor: String, nodeCount: Int): Boolean = routeArmor.isNotEmpty() && nodeCount > 0

    class RouteCandidate(val domain: String, val armor: String, val ip: String)

    internal sealed class IdentityOutcome {
        internal object Unknown : IdentityOutcome()
        internal object Absent : IdentityOutcome()
        internal object Rejected : IdentityOutcome()
        internal object Conflict : IdentityOutcome()
        internal class Verified(val nodeIndex: Int) : IdentityOutcome()
    }

    internal fun matchIdentity(
        read: ChainIdentityRead,
        localFingerprint: String,
        localKeyId: String,
        candidates: List<RouteCandidate>,
        routeKeyIdOf: (String) -> String?,
    ): IdentityOutcome {
        val view = when (read) {
            ChainIdentityRead.Unknown -> return IdentityOutcome.Unknown
            ChainIdentityRead.Absent -> return IdentityOutcome.Absent
            is ChainIdentityRead.Present -> read.view
        }
        if (!isHex(view.fingerprint, 40) || !isHex(view.subkeyKeyId, 16)) return IdentityOutcome.Rejected
        if (!isHex(localFingerprint, 40) || !isHex(localKeyId, 16)) return IdentityOutcome.Rejected
        if (!view.fingerprint.equals(localFingerprint, ignoreCase = true)) return IdentityOutcome.Rejected
        if (!view.subkeyKeyId.equals(localKeyId, ignoreCase = true)) return IdentityOutcome.Rejected
        val expectedRoute = view.routeKeyId ?: return IdentityOutcome.Absent
        if (!isHex(expectedRoute, 16)) return IdentityOutcome.Rejected

        // The chain route key ID is the expected domain; exactly one roster node must carry it.
        val matches = candidates.indices.filter { candidates[it].domain.equals(expectedRoute, ignoreCase = true) }
        if (matches.size != 1) return IdentityOutcome.Rejected
        val index = matches[0]
        val c = candidates[index]
        if (c.armor.isBlank() || c.ip.isBlank()) return IdentityOutcome.Rejected
        val id = routeKeyIdOf(c.armor) ?: return IdentityOutcome.Rejected
        if (!isHex(id, 16)) return IdentityOutcome.Rejected
        return if (id.equals(expectedRoute, ignoreCase = true)) IdentityOutcome.Verified(index) else IdentityOutcome.Conflict
    }

    private fun isHex(s: String, length: Int): Boolean =
        s.length == length && s.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }
}

/**
 * The check on a stale session of another account before it is replaced (r2 M4). The caller evaluates it under the module's lock: the session is
 * cleared only when it is still the same object and still does not own the wallet.
 */
internal object StaleSession {

    enum class Verdict { CLEAR, CHANGED, KEEP }

    /** [stillCurrent]: the session is still the one that was seen. [owns]: the session owns the wallet now. */
    fun verdict(stillCurrent: Boolean, owns: Boolean): Verdict = when {
        !stillCurrent -> Verdict.CHANGED
        owns -> Verdict.KEEP
        else -> Verdict.CLEAR
    }
}
