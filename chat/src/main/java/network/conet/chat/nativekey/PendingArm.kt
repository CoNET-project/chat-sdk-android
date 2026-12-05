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
