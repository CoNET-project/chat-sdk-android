package network.conet.chat

import network.conet.chat.nativekey.CommandAnswerGuard
import org.json.JSONObject

/**
 * Echo of the shell's request-instance mark (`shellInst`, Android shell only; contract row S1).
 *
 * The shell may add an optional integer `shellInst` to a command. When the command's `ack` leaves the module, the same value is put on the ack, so the shell
 * can tell which instance of a request id the answer belongs to. Nothing else reads it; a command without it, or an ack with none registered, is unchanged.
 *
 * Marks wait per request id in arrival order and expire after [HOLD_MS] (the shell never holds a send longer). Two live commands with the same request
 * id inside the module are matched to answers in arrival order: that order is an assumption, not a guarantee (the module does not order answers by request).
 */
internal object ShellInstanceEcho {
    const val FIELD = "shellInst"
    const val HOLD_MS = 50_000L
    private const val MAX_PER_KEY = 8
    private const val MAX_KEYS = 256

    private class Mark(val inst: Long, val at: Long)

    private val lock = Any()
    private val marks = HashMap<String, ArrayDeque<Mark>>()
    @Volatile internal var clock: () -> Long = { System.currentTimeMillis() }

    /** A command reached the module: remember its mark under its request id. A missing or non-numeric mark, or a missing request id, registers nothing. */
    fun register(body: JSONObject) {
        val key = CommandAnswerGuard.keyOf(body.opt("reqId")) ?: return
        val raw = body.opt(FIELD)
        val inst = (raw as? Number)?.toLong() ?: return
        if (inst < 0) return
        synchronized(lock) {
            val now = clock()
            expire(now)
            if (!marks.containsKey(key) && marks.size >= MAX_KEYS) return
            val q = marks.getOrPut(key) { ArrayDeque() }
            if (q.size >= MAX_PER_KEY) q.removeFirst()
            q.addLast(Mark(inst, now))
        }
    }

    /** An ack is leaving: put the oldest live mark of its request id on it. Not an ack, an ack that already carries a mark, or no mark: unchanged. */
    fun stamp(payload: JSONObject) {
        if (payload.optString("type") != "ack" || payload.has(FIELD)) return
        val key = CommandAnswerGuard.keyOf(payload.opt("reqId")) ?: return
        synchronized(lock) {
            expire(clock())
            val q = marks[key] ?: return
            val m = q.removeFirstOrNull() ?: return
            if (q.isEmpty()) marks.remove(key)
            payload.put(FIELD, m.inst)
        }
    }

    internal fun resetForTest() = synchronized(lock) { marks.clear() }

    private fun expire(now: Long) {
        val it = marks.entries.iterator()
        while (it.hasNext()) {
            val e = it.next()
            while (e.value.isNotEmpty() && now - e.value.first().at > HOLD_MS) e.value.removeFirst()
            if (e.value.isEmpty()) it.remove()
        }
    }
}
