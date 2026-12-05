package network.conet.chat.nativekey

/**
 * What asked for the no-page start (r2 R2-11). Only the two shell reasons below may open a pending session. Every other reason, and the native
 * wake path, is [WAKE]: it keeps the start that needs complete PGP material and fails closed as before.
 */
internal enum class StartTrigger {
    /** The native wake (call push, call state, foreground). Never creates a pending session. */
    WAKE,

    /** The shell's first save or unlock of a wallet (PWA wallet sync). */
    PWA_SYNC,

    /** The shell's cold start, once its stored snapshot is readable (J42). */
    COLD_START;

    companion object {
        /** The reason strings the shell may pass to `startFromStore`. */
        const val REASON_PWA_WALLET_SYNC = "pwaWalletSync"
        const val REASON_COLD_START = "coldStart"

        /** Any other string, including the empty one, maps to [WAKE]. */
        fun of(reason: String): StartTrigger = when (reason) {
            REASON_PWA_WALLET_SYNC -> PWA_SYNC
            REASON_COLD_START -> COLD_START
            else -> WAKE
        }
    }
}
