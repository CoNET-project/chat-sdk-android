package network.conet.chat

/** Session-object ownership check for asynchronous history replies. A new session for the same EOA is a new generation. */
internal object HistoryRequestOwnership {
    fun isCurrent(owner: Any?, current: Any?, destroyed: Boolean): Boolean =
        owner != null && owner === current && !destroyed
}
