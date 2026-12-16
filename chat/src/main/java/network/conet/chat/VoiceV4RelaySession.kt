package network.conet.chat

import network.conet.chat.media.MediaFrameKind
import network.conet.chat.media.MediaKind
import org.json.JSONObject

/** One authenticated media blob routed by its inner kind. BOPU goes to the Opus audio object only. */
class MediaRoute(val kind: MediaKind, val payload: ByteArray)

/** One call's verified receive channels. SI SSE delivers B without its locator or MAC. */
class VoiceV4RelaySession private constructor(
    val callId: String,
    val sessionId: String,
    private val channels: Map<String, Channel>,
) {
    private data class Channel(val key: String, val peerRole: Int)

    /** The sid is supplied by the listener that received B, never by network content. */
    fun decodeRelayBlob(sid: String, blob: ByteArray): VoiceV4Cvc2Codec.Decoded? {
        val channel = channels[sid] ?: return null
        return VoiceV4Cvc2Codec.decodeSseBlob(blob, sid, channel.key, channel.peerRole)
    }

    fun receivingSids(): Set<String> = channels.keys.toSet()

    /** Shell entry for one received media blob: CVC2 authentication first, then the inner kind. Null when rejected. */
    internal fun routeMediaBlob(sid: String, blob: ByteArray): MediaRoute? {
        val decoded = decodeRelayBlob(sid, blob) ?: return null
        return MediaRoute(MediaFrameKind.classify(decoded.payload), decoded.payload)
    }

    companion object {
        /** The retained offer and accept must pass complete signature and payment verification first. */
        fun open(offer: JSONObject, accept: JSONObject, localEoa: String, nowMs: Long): VoiceV4RelaySession? {
            return open(offer, accept, localEoa, nowMs, null)
        }

        internal fun open(
            offer: JSONObject,
            accept: JSONObject,
            localEoa: String,
            nowMs: Long,
            verifier: VoiceV4WireVerifier?,
        ): VoiceV4RelaySession? {
            if (localEoa != offer.optString("from") && localEoa != offer.optString("to")) return null
            val failure = if (verifier == null) VoiceV4Wire.verifyAccept(offer, accept, offer.optString("from"), nowMs)
                else verifier.verifyAccept(offer, accept, offer.optString("from"), nowMs)
            if (failure != null) return null
            val caller = localEoa == offer.optString("from")
            val source = if (caller) offer else accept
            val roles = if (caller) listOf("cv", "cV") else listOf("ev", "eV")
            val channels = roles.associate { role ->
                source.getJSONObject(role).let { it.getString("sid") to Channel(it.getString("key"), if (caller) 1 else 0) }
            }
            if (channels.size != 2) return null
            return VoiceV4RelaySession(offer.getString("callId"), offer.getString("sessionId"), channels)
        }
    }
}
