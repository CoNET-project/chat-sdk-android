package network.conet.chat.nativekey

import org.bouncycastle.bcpg.sig.KeyFlags
import org.bouncycastle.openpgp.PGPPublicKey
import org.bouncycastle.openpgp.PGPPublicKeyRing
import org.bouncycastle.openpgp.PGPSignature
import org.bouncycastle.openpgp.PGPUtil
import org.bouncycastle.openpgp.operator.bc.BcKeyFingerprintCalculator
import org.bouncycastle.openpgp.operator.bc.BcPGPContentVerifierBuilderProvider
import java.io.ByteArrayInputStream

/**
 * The encryption subkey that OpenPGP selects for an armor, the rule the PWA uses (`getEncryptionKey()`): among the subkeys that are not revoked,
 * not expired at [nowMs], whose binding signature verifies against the primary key and carries an encryption key flag (encrypt communications or
 * storage), the one created newest.
 *
 * A subkey whose newest binding signature does not verify is not a candidate (it is not selectable, as OpenPGP treats it). Ambiguity is never trusted:
 * no candidate, or two candidates that share the newest creation second, gives null. A primary-only key (no subkey) also gives null here, which is
 * stricter than the PWA (the PWA would then fall back to the primary key); the record of a registered key always names a subkey.
 */
internal object EncryptionSubkey {
    internal class Selected(val fingerprint: String, val keyId: String)

    fun select(armor: String, nowMs: Long): Selected? = selectBytes(armor.toByteArray(Charsets.UTF_8), nowMs)

    /** The same selection over the ring bytes, armored or binary. */
    internal fun selectBytes(bytes: ByteArray, nowMs: Long): Selected? {
        return try {
            val ring = PGPPublicKeyRing(
                PGPUtil.getDecoderStream(ByteArrayInputStream(bytes)),
                BcKeyFingerprintCalculator(),
            )
            val keys = ring.publicKeys.asSequence().toList()
            val master = keys.firstOrNull { it.isMasterKey } ?: return null
            val candidates = keys.filter { k ->
                !k.isMasterKey && k.isEncryptionKey && !k.isRevoked && !expired(k, nowMs) &&
                    bindingVerified(master, k) && encryptionFlag(k)
            }
            val newest = candidates.maxOfOrNull { it.creationTime.time } ?: return null
            val top = candidates.filter { it.creationTime.time == newest }
            if (top.size != 1) return null
            val k = top[0]
            Selected(k.fingerprint.joinToString("") { "%02x".format(it) }, "%016X".format(k.keyID))
        } catch (_: Exception) {
            null
        }
    }

    private fun expired(k: PGPPublicKey, nowMs: Long): Boolean {
        val validSeconds = k.validSeconds
        return validSeconds > 0 && nowMs > k.creationTime.time + validSeconds * 1000L
    }

    /** The newest subkey binding signature of [k], or null when it has none. */
    private fun newestBinding(k: PGPPublicKey): PGPSignature? =
        k.getSignaturesOfType(PGPSignature.SUBKEY_BINDING).asSequence()
            .filterIsInstance<PGPSignature>()
            .maxByOrNull { it.creationTime.time }

    /** The newest binding signature is made by the primary key over this subkey: it verifies, not merely exists. */
    private fun bindingVerified(master: PGPPublicKey, k: PGPPublicKey): Boolean {
        val binding = newestBinding(k) ?: return false
        return try {
            binding.init(BcPGPContentVerifierBuilderProvider(), master)
            binding.verifyCertification(master, k)
        } catch (_: Exception) {
            false
        }
    }

    /** The key flags of the newest subkey binding signature carry an encryption use. A subkey with no binding signature has none. */
    private fun encryptionFlag(k: PGPPublicKey): Boolean {
        val binding = newestBinding(k) ?: return false
        val flags = binding.hashedSubPackets?.keyFlags ?: 0
        return flags and (KeyFlags.ENCRYPT_COMMS or KeyFlags.ENCRYPT_STORAGE) != 0
    }
}
