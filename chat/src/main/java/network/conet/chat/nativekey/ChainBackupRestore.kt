package network.conet.chat.nativekey

import java.nio.ByteBuffer
import java.nio.charset.CharacterCodingException
import java.nio.charset.CodingErrorAction

/**
 * The chain-backup candidate of the recovery . Read-only: it takes the backup the account stored on the chain and opens it
 * with the account's wallet key, in any of the six key-string forms a legacy backup may have been sealed with. It is only a candidate: whether the key
 * is the registered one is decided by [RecoveryChallengeGate] (a fresh challenge signed by the candidate and verified with the registered public key),
 * and nothing is written before that.
 *
 * Every failure is a reason, never a key. A chain or backup read that fails is [Candidate.Unreadable], not "no backup".
 */
internal object ChainBackupRestore {
    sealed class Candidate {
        /** The chain holds no backup for the account. */
        object NoBackup : Candidate()

        /** The chain cannot be read, or the wallet key is not available. */
        object Unreadable : Candidate()

        /** A backup exists but this account's key does not open it. */
        object Undecryptable : Candidate()

        /** The backup opens with this account's key but holds no private key block (iOS invalid_private, J751 A2). */
        object InvalidPrivate : Candidate()

        /** Unsupported or malformed encoding cannot authorize a replacement. */
        object InvalidFormat : Candidate()

        /** The decrypted private key block. It stays inside the native layer. */
        class Present(val armor: String) : Candidate()
    }

    fun candidate(chain: PgpRestoreChain, passwordForms: () -> List<String>?): Candidate {
        val readable = try { chain.chainReadable() && chain.backupReadable() } catch (_: Exception) { false }
        if (!readable) return Candidate.Unreadable
        val backup = try { chain.backupText() } catch (_: Exception) { return Candidate.Unreadable }
        if (backup.isEmpty()) return Candidate.NoBackup
        val forms = try { passwordForms() } catch (_: Exception) { null } ?: return Candidate.Unreadable
        // The historical reader accepts only ASCII SP, HT, CR and LF between base64 characters.
        val normalized = backup.filterNot { it == ' ' || it == '\t' || it == '\r' || it == '\n' }
        val bytes = when (val decoded = NativePgpBackup.decryptClassified(forms, normalized)) {
            is NativePgpBackup.Decode.Plain -> decoded.bytes
            is NativePgpBackup.Decode.AuthFailed -> return Candidate.Undecryptable
            is NativePgpBackup.Decode.InvalidFormat -> return Candidate.InvalidFormat
            is NativePgpBackup.Decode.Unavailable -> return Candidate.Unreadable
        }
        return try {
            // J751 D304 p4 (J832 condition 1): strict UTF-8, as iOS String(data:encoding:.utf8). Bytes that are not well-formed UTF-8 are an
            // invalid format (retry, never a rotation class), not a backup without a private key block.
            val armor = strictUtf8(bytes) ?: return Candidate.InvalidFormat
            if (armor.contains("BEGIN PGP PRIVATE KEY")) Candidate.Present(armor) else Candidate.InvalidPrivate
        } finally {
            bytes.fill(0)
        }
    }

    /** The bytes as UTF-8, or null when they are not well-formed UTF-8 (a lenient decode would turn them into U+FFFD and go on). */
    private fun strictUtf8(bytes: ByteArray): String? = try {
        Charsets.UTF_8.newDecoder()
            .onMalformedInput(CodingErrorAction.REPORT)
            .onUnmappableCharacter(CodingErrorAction.REPORT)
            .decode(ByteBuffer.wrap(bytes))
            .toString()
    } catch (_: CharacterCodingException) {
        null
    }
}
