package network.conet.chat

/** Host-owned lifecycle marker. Chat voice_end is valid only before channel activation. */
object VoiceV4CallStage {
    private val sid = Regex("^[0-9a-f]{32}$")
    private val active = HashSet<String>()
    private val ended = LinkedHashSet<String>()
    private fun key(callId: String, sessionId: String): String? =
        if (sid.matches(callId) && sid.matches(sessionId)) "$callId:$sessionId" else null

    @Synchronized fun markActive(callId: String, sessionId: String) {
        key(callId, sessionId)?.let { if (it !in ended) active.add(it) }
    }
    @Synchronized fun markEnded(callId: String, sessionId: String) {
        key(callId, sessionId)?.let {
            active.remove(it)
            ended.add(it)
            while (ended.size > 1000) ended.iterator().let { iter -> iter.next(); iter.remove() }
        }
    }
    @Synchronized fun isPreconnect(callId: String, sessionId: String): Boolean =
        key(callId, sessionId)?.let { it !in active && it !in ended } ?: false
    @Synchronized fun clear() {
        active.clear()
        ended.clear()
    }
}
