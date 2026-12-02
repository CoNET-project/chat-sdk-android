package network.conet.chat.nativekey

import org.bouncycastle.openpgp.PGPPublicKeyRing
import org.bouncycastle.openpgp.PGPUtil
import org.bouncycastle.openpgp.operator.bc.BcKeyFingerprintCalculator
import java.security.SecureRandom

/** Checks a local key without treating a failed cryptographic operation as proof that the key is bad. */
internal object LocalPgpImportCheck {
    sealed class Result {
        class Valid(val armor: String, val identity: PgpIdentity) : Result()
        object Invalid : Result()
        object Unknown : Result()
    }

    fun check(armor: String, publicArmor: String? = null, keyId: String? = null): Result {
        val secret = try { NativePgp.parseSecret(armor) } catch (_: Exception) { null } ?: return Result.Invalid
        val subkey = NativePgpBackup.subkeyKeyId(secret) ?: return Result.Invalid
        val derivedPublic = NativePgpKeyGen.publicArmorOf(armor) ?: return Result.Invalid
        val public = PgpPublicIdentity.parse(derivedPublic) ?: return Result.Invalid
        if (keyId != null && !keyId.equals(subkey, ignoreCase = true)) return Result.Invalid
        if (publicArmor != null) {
            val supplied = PgpPublicIdentity.parse(publicArmor) ?: return Result.Invalid
            if (!supplied.fingerprint.equals(secret.fingerprint, ignoreCase = true) ||
                !supplied.subkeyKeyId.equals(subkey, ignoreCase = true)) return Result.Invalid
            val sameRing = try {
                fun ring(value: String) = PGPPublicKeyRing(PGPUtil.getDecoderStream(value.byteInputStream()), BcKeyFingerprintCalculator())
                ring(publicArmor).encoded.contentEquals(ring(derivedPublic).encoded)
            } catch (_: Exception) { false }
            if (!sameRing) return Result.Invalid
        }
        val challenge = ByteArray(32).also { SecureRandom().nextBytes(it) }
        return try {
            val label = "beamio.pgp.local-import.v1\n"
            val signed = NativePgp.signDocument(secret, "", label, challenge, NativePgp.SIG_CANONICAL_TEXT)
            if (!signed.ok || signed.value == null) Result.Unknown
            else if (NativePgp.verifyDocument(secret, label, challenge, signed.value) &&
                !NativePgp.verifyDocument(secret, label, challenge.copyOf().also { it[0] = (it[0].toInt() xor 1).toByte() }, signed.value))
                Result.Valid(armor, PgpIdentity(public.fingerprint, public.subkeyKeyId))
            else Result.Unknown
        } catch (_: Exception) { Result.Unknown } finally { challenge.fill(0) }
    }
}
