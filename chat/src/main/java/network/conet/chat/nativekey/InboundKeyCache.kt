package network.conet.chat.nativekey

import org.bouncycastle.openpgp.PGPSecretKey
import org.bouncycastle.openpgp.PGPSecretKeyRing
import org.bouncycastle.openpgp.operator.bc.BcPBESecretKeyDecryptorBuilder
import org.bouncycastle.openpgp.operator.bc.BcPGPDigestCalculatorProvider

/**
 * The opened decryption key of the current wallet owner's active PGP record, for inbound decryption only. Opening the record is a Keystore
 * operation (seconds on some devices), so a burst of inbound messages opens it once.
 *
 * At most one key is held, in process memory only. It is never written, logged or handed to the page, and the record's armor, its passphrase and
 * the recovery phrase are not kept. It is bound to the account, to the signature of the record's files ([NativePgpVault.fileSignature]) and to the
 * owner epoch ([AccountPointerEvents.generation]); each is compared again on every use.
 *
 * [invalidate] drops it: before and after every write or removal of an active record, on every owner change, when an identity clear starts and when
 * the page reports a UI lock. A key that was being opened at that moment is used for its own message and is not kept. After a UI lock the listen goes
 * on, as a locked account still receives calls: the next inbound message opens the record again and the key is kept again.
 *
 * The OpenPGP library's key objects cannot be zeroed. Dropping the key removes the reference; the memory is reclaimed by the garbage collector.
 */
internal object InboundKeyCache {

    /** What the caller of [claim] does next. */
    sealed class Claim {
        /** The key is held: no Keystore operation is needed. Its encryption keys need no passphrase. */
        class Held(val secret: NativePgp.Secret) : Claim()

        /** This caller opens the record, then calls [settle] once, whatever the result. */
        class Open internal constructor(val account: String, val signature: String, val ownerGeneration: Long) : Claim()

        /** Another caller was opening the record. The files are read again before the next [claim]. */
        object Again : Claim()

        /** The account is not the current owner: the record is opened for this call alone. */
        object NotKept : Claim()
    }

    private class Entry(val account: String, val signature: String, val ownerGeneration: Long, val secret: NativePgp.Secret)

    private val lock = Object()

    /** Both fields are guarded by [lock]. [opening] is the claim being opened; [invalidate] withdraws it, so its result is refused by [settle]. */
    private var entry: Entry? = null
    private var opening: Claim.Open? = null

    /** [signature] is that of the files the caller has just read and checked. Waits while another caller opens the record. */
    fun claim(account: String, signature: String): Claim {
        val ownerGeneration = AccountPointerEvents.generation()
        if (!AccountPointerEvents.owns(account, ownerGeneration)) return Claim.NotKept
        synchronized(lock) {
            entry?.let {
                if (it.account == account && it.signature == signature && it.ownerGeneration == ownerGeneration) return Claim.Held(it.secret)
                entry = null
            }
            if (opening != null) {
                return try {
                    lock.wait()
                    Claim.Again
                } catch (_: InterruptedException) {
                    Thread.currentThread().interrupt()
                    Claim.NotKept
                }
            }
            return Claim.Open(account, signature, ownerGeneration).also { opening = it }
        }
    }

    /**
     * Ends [claim]. [secret] is kept only when nothing was invalidated since the claim, the files still have the claimed signature (an unreadable
     * file is null and never matches) and the account is still the owner of the same epoch. Null when the key could not be opened.
     */
    fun settle(claim: Claim.Open, secret: NativePgp.Secret?, currentSignature: () -> String?) {
        synchronized(lock) {
            if (opening !== claim) return
            opening = null
            lock.notifyAll()
            if (secret == null || currentSignature() != claim.signature) return
            if (!AccountPointerEvents.owns(claim.account, claim.ownerGeneration)) return
            entry = Entry(claim.account, claim.signature, claim.ownerGeneration, secret)
        }
    }

    /** Drops the held key and refuses the result of an open in progress. */
    fun invalidate() {
        synchronized(lock) {
            entry = null
            opening = null
            lock.notifyAll()
        }
    }

    /**
     * [secret] with its encryption keys already unlocked, so that its use needs no passphrase and no key derivation. A key counts as an encryption key
     * by its algorithm, so an RSA primary key is one too. Every other key of the ring stays as it was stored. Null when an encryption key does not open with [passphrase]: such a key is not kept.
     */
    fun unlocked(secret: NativePgp.Secret, passphrase: String): NativePgp.Secret? = try {
        val decryptor = BcPBESecretKeyDecryptorBuilder(BcPGPDigestCalculatorProvider()).build(passphrase.toCharArray())
        var ring = secret.ring
        for (key in secret.ring.secretKeys.asSequence().filter { it.publicKey.isEncryptionKey }.toList()) {
            ring = PGPSecretKeyRing.insertSecretKey(ring, PGPSecretKey.copyWithNewPassword(key, decryptor, null))
        }
        NativePgp.Secret(ring, secret.fingerprint)
    } catch (_: Exception) {
        null
    }
}
