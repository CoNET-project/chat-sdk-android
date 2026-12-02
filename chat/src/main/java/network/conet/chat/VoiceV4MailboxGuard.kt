package network.conet.chat

import org.json.JSONObject

/** Generic mailbox commands must never be a voice transport (§124, §157.3–157.5). */
internal object VoiceV4MailboxGuard {
    fun isAllowed(command: JSONObject): Boolean {
        val name = command.opt("command") as? String ?: return false
        return !name.startsWith("voice", ignoreCase = true)
    }
}
