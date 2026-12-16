package network.conet.chat

import org.json.JSONObject

internal object MailboxProbe {
    const val NAME = "mailboxProbeSign"
    const val CAPABILITY = "mailbox.probe.sign.v1"
    private val allowed = setOf("wallet_online_query", "wallet_native_wake_query")
    private val required = setOf("type", "reqId", "command", "targetWallet", "timestamp")
    private val addressRe = Regex("0x[0-9a-fA-F]{40}")
    private val signatureRe = Regex("0x[0-9a-fA-F]{130}")
    private const val MAX_SAFE = 9007199254740991L

    fun reply(body: JSONObject, id: Any, account: String, current: () -> Boolean, sign: (String) -> String?): JSONObject {
        val command = body.opt("command") as? String
        val target = body.opt("targetWallet") as? String
        val ts = timestampOf(body.opt("timestamp"))
        if (body.length() != 5 || !required.all { body.has(it) } || body.opt("type") != NAME ||
            command == null || command !in allowed || target == null || !addressRe.matches(target) || ts == null
        ) return failure(id, "bad_request")
        try {
            if (!addressRe.matches(account) || !current()) return failure(id, "not_ready")
            val message = buildMessage(command, account, target, ts)
            val signature = sign(message)
            if (signature == null || !signatureRe.matches(signature) || !current()) return failure(id, "not_ready")
            return JSONObject().put("type", "ack").put("reqId", id).put("ok", true)
                .put("result", JSONObject().put("message", message).put("signature", signature))
        } catch (e: Exception) {
            return failure(id, "not_ready")
        }
    }

    private fun failure(id: Any, error: String): JSONObject =
        JSONObject().put("type", "ack").put("reqId", id).put("ok", false).put("error", error)

    private fun timestampOf(v: Any?): Long? {
        val n: Long = when (v) {
            is Int -> v.toLong()
            is Long -> v
            is Double -> {
                if (!v.isFinite() || v != Math.floor(v) || v > MAX_SAFE.toDouble()) return null
                v.toLong()
            }
            else -> return null
        }
        return if (n > 0L && n <= MAX_SAFE) n else null
    }

    private fun buildMessage(command: String, account: String, target: String, ts: Long): String =
        "{\"command\":\"" + command + "\",\"walletAddress\":\"" + account +
            "\",\"targetWallet\":\"" + target + "\",\"timestamp\":" + ts + "}"
}
