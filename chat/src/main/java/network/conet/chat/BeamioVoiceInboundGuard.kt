package network.conet.chat

import org.json.JSONArray
import org.json.JSONObject

/**
 * Inbound chat guard for unknown `voice*` wire types.
 *
 * The whole decrypted plaintext (the signed envelope string) is layer 0. The walk visits every nested layer:
 * JSON objects, arrays, JSON strings that parse to an object or an array (a leading U+FEFF byte-order mark is
 * skipped), and standard base64 strings (strict form) that decode to UTF-8 JSON. A `type` or `command` value that starts with `voice` (any case) and is neither in
 * [ALLOWED_CHAT_TYPES] nor [VOICE_MESSAGE_TYPE] refuses the whole line, at any layer.
 *
 * Depth is not a refusal reason. [HARD_CAP] only bounds the walk against stack overflow; a line whose walk reaches
 * that layer is refused whole.
 *
 * - [isVoiceName]: lowercased prefix `voice`.
 * - [ALLOWED_CHAT_TYPES]: the six call-signal types, matched case-sensitively (`Voice_call_offer_v1` is refused).
 * - [VOICE_MESSAGE_TYPE]: chat voice bar; allowed as a `type` value.
 *
 * Media-field refusal and voice_message manifest checks are outside this guard. Only the unknown `voice*` discard
 * runs before [BeamioConetChatCallSignal.classify].
 */
object BeamioVoiceInboundGuard {
    val ALLOWED_CHAT_TYPES: Set<String> = setOf(
        "voice_call_offer_v1",
        "voice_call_accept_v1",
        "voice_call_ringing_v1",
        "voice_call_reject_v1",
        "voice_call_timeout_v1",
        "voice_end_v1",
    )

    const val VOICE_MESSAGE_TYPE = "voice_message_v1"

    /**
     * Bounds the walk only (stack safety); it is not a protocol depth rule. A walk that reaches this layer
     * refuses the whole line. Below it, depth never refuses by itself.
     */
    const val HARD_CAP = 32
    /** Byte-order mark U+FEFF. Kotlin's trim() does not remove it. */
    private const val BOM = '\uFEFF'
    private val BASE64 = Regex("^[A-Za-z0-9+/]+={0,2}$")

    fun isVoiceName(text: String): Boolean = text.lowercase().startsWith("voice")

    /**
     * True when a decrypted chat line must be dropped entirely: some layer has a `type` or `command`
     * that starts with `voice` (any case) and is not one of [ALLOWED_CHAT_TYPES]; a `type` equal to
     * [VOICE_MESSAGE_TYPE] is not dropped. A walk that reaches [HARD_CAP] is dropped too.
     * No store, no ACK, no event.
     */
    fun shouldDiscardUnknownVoiceType(plaintext: String): Boolean = refuses(plaintext, 0)

    private fun refuses(value: Any?, depth: Int): Boolean {
        // A null value is a non-refusal. Reaching HARD_CAP refuses the whole line; below it, depth alone never refuses.
        if (value == null) return false
        if (depth >= HARD_CAP) return true
        when (value) {
            is String -> {
                val trimmed = value.trim()
                parseJson(trimmed)?.let { return refuses(it, depth + 1) }
                decodeBase64Utf8(trimmed)?.let { decoded ->
                    parseJson(decoded)?.let { return refuses(it, depth + 1) }
                }
                return false
            }
            is JSONArray -> {
                for (i in 0 until value.length()) {
                    if (refuses(value.opt(i), depth + 1)) return true
                }
                return false
            }
            is JSONObject -> return refusesObject(value, depth)
            else -> return false
        }
    }

    private fun refusesObject(object_: JSONObject, depth: Int): Boolean {
        for (key in listOf("command", "type")) {
            val name = object_.opt(key) as? String ?: continue
            if (!isVoiceName(name)) continue
            // Chat voice bar: keep (iOS exception; not a call-signal type).
            if (key == "type" && name == VOICE_MESSAGE_TYPE) continue
            if (name !in ALLOWED_CHAT_TYPES) return true
        }
        val keys = object_.keys()
        while (keys.hasNext()) {
            val nested = object_.opt(keys.next())
            if (nested is JSONObject || nested is JSONArray || nested is String) {
                if (refuses(nested, depth + 1)) return true
            }
        }
        return false
    }

    private fun parseJson(text: String): Any? {
        // Leading byte-order marks (any number, mixed with whitespace) are skipped before the first-character check, so
        // BOM-prefixed JSON is walked like any other. This only adds walks, so it can only add refusals.
        val t = text.trimStart { it == BOM || it.isWhitespace() }.trim()
        if (t.startsWith("{")) return runCatching { JSONObject(t) }.getOrNull()
        if (t.startsWith("[")) return runCatching { JSONArray(t) }.getOrNull()
        return null
    }

    private fun decodeBase64Utf8(text: String): String? {
        val compact = text.filter { !it.isWhitespace() }
        if (compact.isEmpty() || compact.length % 4 != 0 || !BASE64.matches(compact)) return null
        val bytes = runCatching { ConetChatCryptoUtil.base64Decode(compact) }.getOrNull() ?: return null
        val decoder = Charsets.UTF_8.newDecoder()
        return runCatching { decoder.decode(java.nio.ByteBuffer.wrap(bytes)).toString() }.getOrNull()
    }
}
