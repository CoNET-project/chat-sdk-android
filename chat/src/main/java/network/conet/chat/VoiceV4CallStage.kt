package network.conet.chat

/**
 * Host-owned lifecycle marker plus SDK-internal retained-call registry (protocol 5A).
 *
 * Retained entries come from an outbound offer that passed [VoiceV4OutgoingGuard], or an
 * inbound offer that passed [VoiceV4Wire.verifyOffer] / [VoiceOfferDecrypt] verification.
 * Control-frame admission requires a live retained preconnect row for the same callId/sessionId and the same account
 * (owner, lower-case EOA). A row of another account is never admitted; the lock (UI lock) does not clear rows.
 */
object VoiceV4CallStage {
    private val sid = Regex("^[0-9a-f]{32}$")
    private val active = HashSet<String>()
    private val ended = LinkedHashSet<String>()
    /**
     * A retained row: the offer expiresAt (ms), the account (lower-case EOA) it was retained for, and the other party of the call
     * (lower-case EOA; empty when it was not recorded, and then protocol 5A F7 never matches the row).
     */
    private class Retained(val expiresAt: Long, val owner: String, val peer: String)

    /** callId:sessionId → retained row. Insertion order for cap eviction. */
    private val retained = LinkedHashMap<String, Retained>()

    private const val MAX_RETAINED = 1000
    private const val MAX_ENDED = 1000

    private fun key(callId: String, sessionId: String): String? =
        if (sid.matches(callId) && sid.matches(sessionId)) "$callId:$sessionId" else null

    /**
     * [owner] is the account the call was retained for; the admission gate matches it with [hasRetainedFor]. The other party is not
     * recorded, so protocol 5A F7 does not match the row; callers that have the peer use the overload with [peer].
     */
    fun retain(callId: String, sessionId: String, expiresAt: Long, owner: String) =
        retain(callId, sessionId, expiresAt, owner, peer = "")

    /** As [retain]; [peer] is the other party of the call, which protocol 5A F7 checks against the signer of an end. */
    @Synchronized internal fun retain(callId: String, sessionId: String, expiresAt: Long, owner: String, peer: String) {
        val k = key(callId, sessionId) ?: return
        if (k in ended) return
        retained.remove(k)
        retained[k] = Retained(expiresAt, owner.lowercase(), peer.lowercase())
        while (retained.size > MAX_RETAINED) {
            val first = retained.entries.iterator().next()
            retained.remove(first.key)
        }
    }

    /**
     * True when this call/session is retained and its offer expiresAt has not passed. An answered call (active) keeps its row until
     * [markEnded] (protocol 5A F7), so the offer expiresAt does not end it.
     */
    @Synchronized fun hasRetained(callId: String, sessionId: String, nowMs: Long): Boolean {
        val k = key(callId, sessionId) ?: return false
        val row = retained[k] ?: return false
        if (k !in active && nowMs > row.expiresAt) {
            retained.remove(k)
            return false
        }
        return true
    }

    /** [hasRetained] and the row belongs to [owner] (case-insensitive). An empty owner never matches. */
    @Synchronized fun hasRetainedFor(owner: String, callId: String, sessionId: String, nowMs: Long): Boolean {
        if (owner.isEmpty() || !hasRetained(callId, sessionId, nowMs)) return false
        val k = key(callId, sessionId) ?: return false
        return retained[k]?.owner == owner.lowercase()
    }

    /**
     * The other party recorded for the retained call of [owner] (lower-case EOA), or null when there is no live row for [owner] or no peer
     * was recorded. Protocol 5A F7 compares the signer of an end with this value.
     */
    @Synchronized internal fun peerFor(owner: String, callId: String, sessionId: String, nowMs: Long): String? {
        if (!hasRetainedFor(owner, callId, sessionId, nowMs)) return null
        val k = key(callId, sessionId) ?: return null
        return retained[k]?.peer?.takeIf { it.isNotEmpty() }
    }

    /**
     * Retained and still preconnect (not active, not ended). Used by inbound control admission
     * and outbound preconnect control sends (protocol 5A).
     */
    @Synchronized fun isRetainedPreconnect(callId: String, sessionId: String, nowMs: Long): Boolean {
        if (!hasRetained(callId, sessionId, nowMs)) return false
        val k = key(callId, sessionId) ?: return false
        return k !in active && k !in ended
    }

    @Synchronized fun markActive(callId: String, sessionId: String) {
        key(callId, sessionId)?.let { if (it !in ended) active.add(it) }
    }

    @Synchronized fun markEnded(callId: String, sessionId: String) {
        key(callId, sessionId)?.let {
            active.remove(it)
            retained.remove(it)
            ended.add(it)
            while (ended.size > MAX_ENDED) ended.iterator().let { iter -> iter.next(); iter.remove() }
        }
    }

    /** Lifecycle only: not active and not ended. Unknown ids are true (legacy callers). Prefer [isRetainedPreconnect] for 5A gates. */
    @Synchronized fun isPreconnect(callId: String, sessionId: String): Boolean =
        key(callId, sessionId)?.let { it !in active && it !in ended } ?: false

    @Synchronized fun clear() {
        active.clear()
        ended.clear()
        retained.clear()
    }
}
