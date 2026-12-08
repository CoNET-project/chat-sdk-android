package network.conet.chat.nativekey

/**
 * The origin check of every mailbox listen callback: a frame is handled only while the session that started its listen is still the
 * current, live session of its wallet. A frame whose session was destroyed, replaced by another account, or whose wallet generation has
 * moved on is dropped without an ack; the mailbox keeps it and sends it again on the next listen.
 */
internal object InboundOriginGate {
    fun admits(origin: Any, current: Any?, originDestroyed: Boolean, ownsWallet: Boolean): Boolean =
        current != null && current === origin && !originDestroyed && ownsWallet
}
