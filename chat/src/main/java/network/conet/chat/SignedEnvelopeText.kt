package network.conet.chat

import org.json.JSONObject

/**
 * The signed text of a plaintext envelope (D116, SPEC-v2 §4; J386). The outer signature covers the `text` field only (the Beamio Chat call protocol,
 * §2), so the text is read from `text` alone. A `message` field is never a fallback: an envelope that carries only `message` has no signed text.
 */
internal object SignedEnvelopeText {

    /** The `text` and the non-empty `signMessage` of [plaintext], or null when the object is not JSON, `text` is not a string, or the signature is empty. */
    fun textAndSignature(plaintext: String): Pair<String, String>? {
        val obj = try {
            JSONObject(plaintext)
        } catch (_: Exception) {
            return null
        }
        val text = obj.opt("text") as? String ?: return null
        val sig = obj.optString("signMessage", "").takeIf { it.isNotEmpty() } ?: return null
        return text to sig
    }
}
