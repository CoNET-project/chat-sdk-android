package network.conet.chat.nativekey

/**
 * The shell's answer to "is another call of this device in progress?" (contract G1 / C5, the busy provider).
 *
 * The shell registers one provider through `BeamioConetChatModule.setNativeBusyProvider`. The SDK asks it before the caller key judgement of an
 * admitted incoming offer, passing that call's own callId and sessionId so the call does not count itself. True means another call is in progress.
 * With no provider registered (a browser, an older shell) the answer is not busy. A provider that throws is read as not busy, the same as none.
 *
 * [routeOffer] is the single first step for an admitted offer. A silenced offer is never judged: it is handed to the silent path. Silenced offers
 * are remembered by account, callId and sessionId in a bounded set, so a redelivery of the same offer stays silent after the first call has ended.
 */
internal object NativeBusyGate {
    /** The bound of the silenced offers remembered. The oldest is forgotten first. */
    private const val MAX_SILENT = 256

    @Volatile private var provider: ((String, String) -> Boolean)? = null
    private val silentOffers = LinkedHashSet<String>()

    /** Registers the shell's provider. A later registration replaces the earlier one. */
    fun register(p: (String, String) -> Boolean) {
        provider = p
    }

    /** Test seam: removes the provider, so the unregistered answer can be checked. Not called on the product path. */
    internal fun unregister() {
        provider = null
    }

    /** True when another call of this device is in progress, excluding the call with [excludingCallId] and [excludingSessionId]. */
    fun isBusy(excludingCallId: String, excludingSessionId: String): Boolean {
        val p = provider ?: return false
        return runCatching { p(excludingCallId, excludingSessionId) }.getOrDefault(false)
    }

    private fun keyOf(localEoa: String, callId: String, sessionId: String): String = localEoa.lowercase() + "|" + callId + ":" + sessionId

    /** True when this offer was silenced before on this device (its redelivery). */
    internal fun isSilent(localEoa: String, callId: String, sessionId: String): Boolean =
        synchronized(silentOffers) { keyOf(localEoa, callId, sessionId) in silentOffers }

    private fun remember(localEoa: String, callId: String, sessionId: String) {
        val key = keyOf(localEoa, callId, sessionId)
        synchronized(silentOffers) {
            silentOffers.remove(key)
            silentOffers.add(key)
            while (silentOffers.size > MAX_SILENT) silentOffers.remove(silentOffers.first())
        }
    }

    /**
     * The first step for an admitted offer, before any key judgement. [silent] runs when the offer is silenced: another call of this device is in
     * progress, or the offer was silenced before. [judge] runs otherwise. Returns true when the offer was silenced.
     */
    internal fun routeOffer(localEoa: String, callId: String, sessionId: String, silent: () -> Unit, judge: () -> Unit): Boolean {
        if (isSilent(localEoa, callId, sessionId) || isBusy(callId, sessionId)) {
            remember(localEoa, callId, sessionId)
            silent()
            return true
        }
        judge()
        return false
    }
}
