package network.conet.chat.nativekey

import org.json.JSONObject
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * The mnemonic cipher format v4 (D116, SPEC-v2 §1.3, 2026-12-06): the v3 construction without the account. The envelope is
 * `{v:4, mode:"passcode", kdf, salt, iv, alg, ct}`; there is no `eoa`. The AAD is [AAD_TEXT], so the ciphertext is not bound to an account: the
 * account is the one the opened phrase derives. KDF, cipher, tag and sizes are those of v3 ([MnemonicCipherV3]).
 *
 * Opening a cipher object is done by [PwaSyncCipher] (the one decision of pwaWalletSync). This object gives the AAD and seals a v4 envelope; the
 * production envelope is written by the PWA, so [seal] serves the tests and the fixtures of the SDK.
 */
internal object MnemonicCipherV4 {
    const val VERSION = 4

    /** The AAD of every v4 envelope (no account, the version and the cipher only). */
    const val AAD_TEXT = "beamio-mnemonic-cipher-v4|argon2id-aes256gcm"

    fun aad(): ByteArray = AAD_TEXT.toByteArray(Charsets.UTF_8)

    /**
     * Seals [phrase] under [passcode] with the given [salt] and [iv] (random in production; fixed only in the vectors). Returns the envelope object as
     * the UI sends it. The derived key is zeroed here.
     */
    fun seal(passcode: String, phrase: String, salt: ByteArray, iv: ByteArray): JSONObject {
        require(salt.size == MnemonicCipherV3.SALT_BYTES && iv.size == MnemonicCipherV3.IV_BYTES) { "bad salt or iv size" }
        val key = MnemonicCipherV3.deriveKey(passcode, salt)
        try {
            val c = Cipher.getInstance("AES/GCM/NoPadding")
            c.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(MnemonicCipherV3.TAG_BITS, iv))
            c.updateAAD(aad())
            val ct = c.doFinal(phrase.toByteArray(Charsets.UTF_8))
            val b64 = java.util.Base64.getEncoder()
            return JSONObject()
                .put("v", VERSION)
                .put("mode", MnemonicCipherV3.MODE)
                .put("kdf", MnemonicCipherV3.KDF)
                .put("salt", b64.encodeToString(salt))
                .put("iv", b64.encodeToString(iv))
                .put("alg", MnemonicCipherV3.ALG)
                .put("ct", b64.encodeToString(ct))
        } finally {
            key.fill(0)
        }
    }
}
