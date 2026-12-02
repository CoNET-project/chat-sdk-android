package network.conet.chat

import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.MessageDigest
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/** r2 CVC2 receive boundary. Invalid network data is discarded before it can affect call state. */
object VoiceV4Cvc2Codec {
    private val magic = byteArrayOf('C'.code.toByte(), 'V'.code.toByte(), 'C'.code.toByte(), '2'.code.toByte())
    private const val PREFIX = 36
    private const val MAX_B = 8960
    private const val MAX_PAYLOAD = 8904

    data class Decoded(val header: VoiceV4Cvc2Header.Header, val payload: ByteArray, val blob: ByteArray)

    /** [sid], [key] and [wk] must come from the fully authenticated offer/accept for this receiving channel. */
    fun decode(literal: ByteArray, sid: String, key: String, wk: String, peerRole: Int): Decoded? {
        return try {
        if (literal.size < PREFIX + 256 || literal.size > PREFIX + MAX_B ||
            (literal.size - PREFIX) % 256 != 0 || peerRole !in 0..1 ||
            !Regex("^[0-9a-f]{32}$").matches(sid)) return null
        if (!literal.copyOfRange(0, 4).contentEquals(magic)) return null
        val locator = ConetChatCryptoUtil.hexToBytes(sid) ?: return null
        if (!MessageDigest.isEqual(locator, literal.copyOfRange(4, 20))) return null
        val aes = decodeKey(key) ?: return null
        val hmac = decodeKey(wk) ?: return null
        val blob = literal.copyOfRange(PREFIX, literal.size)
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(hmac, "HmacSHA256"))
        mac.update(locator)
        mac.update(blob)
        if (!MessageDigest.isEqual(mac.doFinal().copyOfRange(0, 16), literal.copyOfRange(20, PREFIX))) return null
        decrypt(blob, locator, aes, peerRole)
        } catch (_: Exception) { null }
    }

    /** SI SSE `d` is B only. The authenticated receiving channel supplies sid/key and therefore the GCM AAD. */
    fun decodeSseBlob(blob: ByteArray, sid: String, key: String, peerRole: Int): Decoded? {
        return try {
            if (blob.size !in 256..MAX_B || blob.size % 256 != 0 ||
                !Regex("^[0-9a-f]{32}$").matches(sid)) return null
            val locator = ConetChatCryptoUtil.hexToBytes(sid) ?: return null
            val aes = decodeKey(key) ?: return null
            decrypt(blob, locator, aes, peerRole)
        } catch (_: Exception) { null }
    }

    private fun decrypt(blob: ByteArray, locator: ByteArray, aes: ByteArray, peerRole: Int): Decoded? {
        if (peerRole !in 0..1) return null
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(aes, "AES"), GCMParameterSpec(128, blob.copyOfRange(0, 12)))
        cipher.updateAAD(magic + locator)
        val plain = cipher.doFinal(blob.copyOfRange(12, blob.size))
        if (plain.size < 28) return null
        val header = VoiceV4Cvc2Header.parse(plain) ?: return null
        if (header.role != peerRole) return null
        val length = ByteBuffer.wrap(plain, 24, 4).order(ByteOrder.BIG_ENDIAN).int
        if (length < 0 || length > MAX_PAYLOAD || length > plain.size - 28) return null
        if ((28 + length until plain.size).any { plain[it] != 0.toByte() }) return null
        return Decoded(header, plain.copyOfRange(28, 28 + length), blob)
    }

    private fun decodeKey(value: String): ByteArray? = try {
        val raw = Base64.getDecoder().decode(value)
        raw.takeIf { it.size == 32 && Base64.getEncoder().encodeToString(it) == value }
    } catch (_: IllegalArgumentException) { null }
}
