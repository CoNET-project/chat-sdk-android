package network.conet.chat.nativekey

import org.json.JSONObject
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * The pwaWalletSync decision (SPEC-v2 §2, D116; Peter's ruling J389, 2026-12-06).
 *
 * The account is the one the phrase derives. The request's `eoa` and `seq` are not read (守则「冷启动唯一变量」第 2 条). A plaintext phrase is written as
 * the PLAIN record of its account. A cipher object is opened in memory with the passcode and written as the UI sent it: what arrives is what is
 * stored, and the preread returns that same form. A V3 envelope is opened read-only (its AAD binds the envelope's `eoa`, which is not compared with the
 * derived account); a V4 envelope is opened with the account-free AAD ([MnemonicCipherV4]).
 *
 * Every refusal happens before anything is written: nothing is stored, the current set and the session do not change. A qualified phrase whose
 * write fails is still [Decision.Applied] (not committed, with the reason), so the caller initialises the SDK in memory either way (step 7).
 *
 * The decision reads and writes only the [MnemonicSetStore] it is given. The passcode and the keys are held in memory and are never logged.
 */
internal object PwaSyncCipher {

    /** The two request forms: a plaintext phrase, or a cipher object opened with the passcode. */
    enum class Form { PLAIN, CIPHER }

    sealed class Decision {
        /** Refused before anything is written. [code] is an answer of the closed set: bad_request, unlock_failed or verify_failed. */
        class Refused(val code: String) : Decision()

        /**
         * A qualified phrase: [eoa] is the account it derives and [key] is that account's key, which the caller uses for the in-memory initialisation
         * and then zeroes. [outcome] is UPDATED or IDEMPOTENT when the write committed; it is null, with [writeReason] set, when the write failed
         * ([committed] false). The initialisation runs in both cases.
         */
        class Applied(
            val eoa: String,
            val form: Form,
            val key: ByteArray,
            val outcome: NativeWalletVault.SyncOutcome?,
            val committed: Boolean,
            val writeReason: String?,
        ) : Decision()
    }

    /** The account address shape of a V3 envelope's `eoa` (it rebuilds the AAD only). */
    private val EOA_SHAPE = Regex("0x[0-9a-fA-F]{40}")

    /** The outcome of opening a cipher object in memory. */
    private sealed class Opened {
        class Ok(val eoa: String, val key: ByteArray) : Opened()
        class Refused(val code: String) : Opened()
    }

    /** Decides one pwaWalletSync request against [store]. See the class comment for the rules. */
    fun decide(store: MnemonicSetStore, body: JSONObject): Decision {
        // SPEC-v2 §1.2 / §2 step 2: a `phrase` that is present must be a string, whichever form the request takes.
        if (body.has("phrase") && body.opt("phrase") !is String) return Decision.Refused(NativeSyncAck.BAD_REQUEST)
        if (!body.has("cipher")) return plain(store, body)
        // One form per request: a phrase next to a cipher object is a shape error.
        if (body.has("phrase")) return Decision.Refused(NativeSyncAck.BAD_REQUEST)
        return cipher(store, body)
    }

    /** A plaintext phrase: it must derive a key (the qualified rule of [MnemonicDerivation]); the account is that key's address. */
    private fun plain(store: MnemonicSetStore, body: JSONObject): Decision {
        val phrase = (body.opt("phrase") as? String)?.takeIf { it.isNotBlank() }
            ?: return Decision.Refused(NativeSyncAck.BAD_REQUEST)
        val key = MnemonicDerivation.deriveKey(phrase) ?: return Decision.Refused(NativeSyncAck.BAD_REQUEST)
        val eoa = WalletAddress.fromPrivateKey(key)?.lowercase()
        val text = MnemonicDerivation.canonicalPhrase(phrase)
        if (eoa == null || text == null) {
            key.fill(0)
            return Decision.Refused(NativeSyncAck.BAD_REQUEST)
        }
        return write(store, Form.PLAIN, eoa, key) { store.stagePlain(eoa, text) }
    }

    /** A cipher object: the passcode is required, the object is opened in memory, and only the opened account's set is written. */
    private fun cipher(store: MnemonicSetStore, body: JSONObject): Decision {
        val cipher = body.opt("cipher") as? JSONObject ?: return Decision.Refused(NativeSyncAck.BAD_REQUEST)
        // A phrase nested in the cipher object is never stored: it is a shape error.
        if (cipher.has("phrase")) return Decision.Refused(NativeSyncAck.BAD_REQUEST)
        if (body.has("passcode") && body.opt("passcode") !is String) return Decision.Refused(NativeSyncAck.BAD_REQUEST)
        if (!body.has("passcode")) return Decision.Refused(NativeSyncAck.UNLOCK_FAILED)
        val passcode = body.opt("passcode") as String
        return when (val opened = open(cipher, passcode)) {
            is Opened.Refused -> Decision.Refused(opened.code)
            is Opened.Ok -> write(store, Form.CIPHER, opened.eoa, opened.key) { store.stageCipher(opened.eoa, cipher) }
        }
    }

    /**
     * Opens a cipher object in memory in the order of SPEC-v2 §1.3: the version and the parameters first (bad_request), then the AES-GCM decryption
     * with the AAD of that version (unlock_failed), then the phrase, which must be qualified and derive an address (verify_failed). The account is the
     * derived one; a V3 `eoa` is used only to rebuild its AAD and is not compared with the derived address.
     */
    private fun open(cipher: JSONObject, passcode: String): Opened {
        val version = cipher.opt("v") as? Int ?: return Opened.Refused(NativeSyncAck.BAD_REQUEST)
        if (version != MnemonicCipherV3.VERSION && version != MnemonicCipherV4.VERSION) return Opened.Refused(NativeSyncAck.BAD_REQUEST)
        if (cipher.opt("mode") != MnemonicCipherV3.MODE || cipher.opt("kdf") != MnemonicCipherV3.KDF || cipher.opt("alg") != MnemonicCipherV3.ALG) {
            return Opened.Refused(NativeSyncAck.BAD_REQUEST)
        }
        val aad: ByteArray = if (version == MnemonicCipherV3.VERSION) {
            val eoa = cipher.opt("eoa") as? String ?: return Opened.Refused(NativeSyncAck.BAD_REQUEST)
            if (!EOA_SHAPE.matches(eoa)) return Opened.Refused(NativeSyncAck.BAD_REQUEST)
            MnemonicCipherV3.aad(eoa)
        } else {
            MnemonicCipherV4.aad()
        }
        val salt = bytesOf(cipher, "salt") ?: return Opened.Refused(NativeSyncAck.BAD_REQUEST)
        val iv = bytesOf(cipher, "iv") ?: return Opened.Refused(NativeSyncAck.BAD_REQUEST)
        val ct = bytesOf(cipher, "ct") ?: return Opened.Refused(NativeSyncAck.BAD_REQUEST)
        if (salt.size != MnemonicCipherV3.SALT_BYTES || iv.size != MnemonicCipherV3.IV_BYTES || ct.size < MnemonicCipherV3.TAG_BITS / 8) {
            return Opened.Refused(NativeSyncAck.BAD_REQUEST)
        }
        val kdfKey = MnemonicCipherV3.deriveKey(passcode, salt)
        val plain: ByteArray = try {
            val c = Cipher.getInstance("AES/GCM/NoPadding")
            c.init(Cipher.DECRYPT_MODE, SecretKeySpec(kdfKey, "AES"), GCMParameterSpec(MnemonicCipherV3.TAG_BITS, iv))
            c.updateAAD(aad)
            c.doFinal(ct)
        } catch (_: Exception) {
            return Opened.Refused(NativeSyncAck.UNLOCK_FAILED)
        } finally {
            kdfKey.fill(0)
        }
        val phrase = String(plain, Charsets.UTF_8)
        plain.fill(0)
        val accountKey = MnemonicDerivation.deriveKey(phrase) ?: return Opened.Refused(NativeSyncAck.VERIFY_FAILED)
        val eoa = WalletAddress.fromPrivateKey(accountKey)?.lowercase()
        if (eoa == null || MnemonicDerivation.canonicalPhrase(phrase) == null) {
            accountKey.fill(0)
            return Opened.Refused(NativeSyncAck.VERIFY_FAILED)
        }
        return Opened.Ok(eoa, accountKey)
    }

    /** A base64 field of a cipher object, decoded; null when the field is missing, not a string, or not base64. */
    private fun bytesOf(cipher: JSONObject, field: String): ByteArray? {
        val text = cipher.opt(field) as? String ?: return null
        return try {
            java.util.Base64.getDecoder().decode(text)
        } catch (_: IllegalArgumentException) {
            null
        }
    }

    /**
     * Writes the staged [stage] of [eoa] and builds the decision. The label (UPDATED or IDEMPOTENT) is read against the current set before the write; the
     * current set never refuses a write. A failed stage or commit is an un-committed [Decision.Applied] with its reason; the current set is not switched.
     */
    private fun write(store: MnemonicSetStore, form: Form, eoa: String, key: ByteArray, stage: () -> MnemonicSetStore.Stage): Decision {
        val before = store.current()
        return when (val st = stage()) {
            is MnemonicSetStore.Stage.Ready -> {
                val staged = st.staged
                val pointerMoves = !(before is MnemonicSetStore.Current.Found &&
                    "${before.eoa.lowercase()}|${before.kind.tag}|${before.version}" == staged.pointerValue)
                val outcome = if (staged.isNew || pointerMoves) NativeWalletVault.SyncOutcome.UPDATED else NativeWalletVault.SyncOutcome.IDEMPOTENT
                when (staged.commitOutcome()) {
                    MnemonicSetStore.Commit.OK -> Decision.Applied(eoa, form, key, outcome, committed = true, writeReason = null)
                    MnemonicSetStore.Commit.READBACK_MISMATCH -> {
                        staged.abort()
                        Decision.Applied(eoa, form, key, null, committed = false, writeReason = NativeSyncAck.INTERNAL_STATE)
                    }
                    MnemonicSetStore.Commit.WRITE_FAILED -> {
                        staged.abort()
                        Decision.Applied(eoa, form, key, null, committed = false, writeReason = NativeSyncAck.STORAGE_WRITE)
                    }
                }
            }
            is MnemonicSetStore.Stage.Refused -> {
                key.fill(0)
                Decision.Refused(NativeSyncAck.BAD_REQUEST)
            }
            is MnemonicSetStore.Stage.Failed ->
                Decision.Applied(eoa, form, key, null, committed = false, writeReason = failedReason(st.reason))
        }
    }

    /** The write-failure reason of a failed stage: a read-back mismatch is an unknown state; any other write error is a plain write failure. */
    internal fun failedReason(stageReason: String): String =
        if (stageReason == "readback_mismatch") NativeSyncAck.INTERNAL_STATE else NativeSyncAck.STORAGE_WRITE
}
