package network.conet.chat

import org.json.JSONArray
import org.json.JSONObject

/**
 * Inbound chat guard for unknown `voice*` wire types (D91 / J243).
 *
 * Aligns with iOS `BeamioVoiceMailboxGuard` at chat-sdk-ios `6f1abea`
 * (`Sources/ConetChatSDK/BeamioVoiceMailboxGuard.swift`):
 * - [isVoiceName]: lowercased `hasPrefix("voice")` (Swift L31)
 * - [ALLOWED_CHAT_TYPES]: the six call-signal types (Swift L16–18)
 * - [VOICE_MESSAGE_TYPE]: chat voice bar; not a call signal — do not discard by name
 *   (Swift L20–22, L88–90; inbound display path keeps the line — D90 RECEIPT-r2)
 * - Nesting: JSON / standard base64 text, arrays, objects; depth 8 (Swift L29, L43–60)
 * - Case: allowed names are case-sensitive; `Voice_call_offer_v1` is refused
 *
 * Media-field refusal and voice_message manifest checks are out of this ticket's
 * scope (only unknown `voice*` type discard before [BeamioConetChatCallSignal.classify]).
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

    private const val MAX_DEPTH = 8
    private val BASE64 = Regex("^[A-Za-z0-9+/]+={0,2}$")

    fun isVoiceName(text: String): Boolean = text.lowercase().startsWith("voice")

    /**
     * True when a decrypted chat line must be dropped entirely: a `type` or `command`
     * starts with `voice` (any case) and is not one of [ALLOWED_CHAT_TYPES], and is not
     * [VOICE_MESSAGE_TYPE]. No store, no ACK, no event.
     */
    fun shouldDiscardUnknownVoiceType(plaintext: String): Boolean = refuses(plaintext, 0)

    private fun refuses(value: Any?, depth: Int): Boolean {
        // Align iOS BeamioVoiceMailboxGuard: depth >= maxDepth → refuse (take the
        // stricter path). null is still a non-refusal; keep that branch separate.
        if (value == null) return false
        if (depth >= MAX_DEPTH) return true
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
        val t = text.trim()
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
