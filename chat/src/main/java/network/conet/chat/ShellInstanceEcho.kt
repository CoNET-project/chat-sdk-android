package network.conet.chat

import org.json.JSONObject

/**
 * The shell's request-instance mark (`shellInst`, Android shell only; contract row S1).
 *
 * The shell may add an optional non-negative integer `shellInst` to a send-family command (`send`, `sendGroup`, `issueGroupRoster`,
 * `issueGroupTombstone`). The handler of that command reads it from its own command and puts the same value on the answers it gives for that command,
 * so the shell can tell which instance of a request id an answer belongs to. Nothing else reads it. A command without it, or with a value that is not
 * a non-negative integer, is answered as before. An answer that comes from outside the handler (the readiness gate, an escaped exception) carries no mark.
 */
internal object ShellInstanceEcho {
    const val FIELD = "shellInst"

    /** The commands whose answers carry the mark. */
    val SEND_FAMILY = setOf("send", "sendGroup", "issueGroupRoster", "issueGroupTombstone")

    /** The mark of [body], or null when it is absent or not a non-negative integer. */
    fun markOf(body: JSONObject): Long? {
        val raw = body.opt(FIELD)
        if (raw !is Int && raw !is Long) return null
        val v = (raw as Number).toLong()
        return if (v >= 0) v else null
    }

    /** The mark of [body] when [type] is a send-family command, else null. Used by the entry to pass the mark straight to the answers it gives itself. */
    fun markForEntry(type: String, body: JSONObject): Long? = if (type in SEND_FAMILY) markOf(body) else null
}
