package network.conet.chat.nativekey

import org.json.JSONObject

/** Strict page bridge for the two V4 operations exposed to PWA. */
internal object VoiceEphemeralBridge {
    /** Strip the native API envelope before the outer bridge ACK wraps the result. */
    fun ackResult(native: JSONObject, prepare: Boolean): JSONObject =
        if (prepare) JSONObject().put("channel", native.getJSONObject("channel")) else JSONObject()

    fun execute(body: JSONObject, owner: String?, prepare: Boolean): JSONObject {
        val allowed = if (prepare) VoiceEphemeral.PREPARE_FIELDS else VoiceEphemeral.FORGET_FIELDS
        val expected = if (prepare) "voiceEphemeralPrepare" else "voiceEphemeralForget"
        if (body.opt("type") != expected || body.keys().asSequence().any { it !in allowed } || allowed.any { !body.has(it) })
            return JSONObject().put("ok", false).put("error", VoiceEphemeral.BAD_REQUEST)
        return if (prepare) {
            if (owner == null) JSONObject().put("ok", false).put("error", VoiceEphemeral.NOT_READY)
            else VoiceEphemeral.prepareForAccount(owner, body.opt("role"), body.opt("sid"), body.opt("needPgp"))
        } else {
            VoiceEphemeral.forgetForAccount(owner, body.opt("sid"))
        }
    }
}
