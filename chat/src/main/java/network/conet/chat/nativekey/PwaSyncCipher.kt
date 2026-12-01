package network.conet.chat.nativekey

import org.json.JSONObject

/**
 * The pwaWalletSync cipher sync (step (2)). Pure: the caller gives the cipher object, the account the request names (or null), the passcode (or
 * none) and a stage function for the two-state store; this function decides and writes nothing else.
 *
 * r8 (owner decisions 9, 10): the shell checks only the source. The cipher object is stored as the UI sent it, under the request's account (or the
 * envelope's `eoa` when the request names none). A passcode is tried only to open the phrase for this call. A passcode that does not open it, an
 * incomplete envelope and an envelope whose phrase belongs to another account are not refusals: the object is stored with decrypted=false and no
 * session. The write: the stage writes a new version and reads it back; the pointer moves only at commit. A failed stage or commit is a write
 * failure and the current set is not switched; the older sets stay. The passcode is used in memory only, never logged.
 */
internal object PwaSyncCipher {

    /** The outcome: ok with decrypted (and the phrase when the passcode opened it), or a failure code (the envelope error of the ack). */
    sealed class Outcome {
        /** [eoa] is the account the object was stored under; [phrase] is set only when the passcode opened the envelope and the object was written. */
        class Ok(val eoa: String, val decrypted: Boolean, val phrase: String? = null) : Outcome()
        class Fail(val code: String, val reason: String? = null) : Outcome()
    }

    /** The plain staging of the phrase branch: a ready staged write (the pointer not yet moved), or the answer code. */
    sealed class PlainStart {
        class Ready(val staged: MnemonicSetStore.Staged) : PlainStart()
        class Fail(val code: String, val reason: String? = null) : PlainStart()
    }

    /**
     * Stages the plaintext [text] of the account [eoa] in [store] before the vault write (owner decisions 1, 4, 9). The store refuses only a key
     * that cannot name a file (bad_request); every other state is written over.
     */
    fun startPlain(store: MnemonicSetStore, eoa: String, text: String): PlainStart =
        when (val st = store.stagePlain(eoa, text)) {
            is MnemonicSetStore.Stage.Ready -> PlainStart.Ready(st.staged)
            is MnemonicSetStore.Stage.Refused -> PlainStart.Fail(NativeSyncAck.BAD_REQUEST)
            is MnemonicSetStore.Stage.Failed -> PlainStart.Fail(NativeSyncAck.WRITE_FAILED, failedReason(st.reason))
        }

    /** The write-failure reason of a failed stage: a read-back mismatch is an unknown state; any other write error is a plain write failure. */
    internal fun failedReason(stageReason: String): String =
        if (stageReason == "readback_mismatch") NativeSyncAck.INTERNAL_STATE else NativeSyncAck.STORAGE_WRITE

    /** The envelope of the request's `cipher` object, or null when a field is missing. Used only to open the phrase for this call. */
    fun envelopeOf(c: JSONObject?): MnemonicCipherV3.Envelope? {
        if (c == null) return null
        return try {
            MnemonicCipherV3.Envelope(
                c.getInt("v"), c.getString("mode"), c.getString("eoa"), c.getString("kdf"),
                c.getString("salt"), c.getString("iv"), c.getString("alg"), c.getString("ct"),
            )
        } catch (_: Exception) {
            null
        }
    }

    /**
     * The cipher sync decision and write (see the class comment). [requestEoa] is the request's `eoa` (null when none); [passcode] is null when none was
     * sent. The account is the request's, else the envelope's; with neither there is nothing to store under and the answer is bad_request.
     */
    fun run(
        cipher: JSONObject,
        requestEoa: String?,
        passcode: String?,
        stage: (eoa: String, cipher: JSONObject) -> MnemonicSetStore.Stage,
    ): Outcome {
        val eoa = (requestEoa?.takeIf { it.isNotEmpty() } ?: cipher.optString("eoa", "").takeIf { it.isNotEmpty() })?.lowercase()
            ?: return Outcome.Fail(NativeSyncAck.BAD_REQUEST)
        var decrypted = false
        var phrase: String? = null
        if (passcode != null) {
            val env = envelopeOf(cipher)
            if (env != null && MnemonicCipherV3.formatOk(env)) {
                val opened = runCatching { MnemonicCipherV3.open(env, passcode) }.getOrNull()
                if (opened != null && opened.code == MnemonicCipherV3.CODE_OK) {
                    decrypted = true
                    phrase = opened.phrase
                }
            }
        }
        return when (val st = stage(eoa, cipher)) {
            is MnemonicSetStore.Stage.Ready -> when (st.staged.commitOutcome()) {
                MnemonicSetStore.Commit.OK -> Outcome.Ok(eoa, decrypted, phrase)
                MnemonicSetStore.Commit.READBACK_MISMATCH -> {
                    st.staged.abort()
                    Outcome.Fail(NativeSyncAck.WRITE_FAILED, NativeSyncAck.INTERNAL_STATE)
                }
                MnemonicSetStore.Commit.WRITE_FAILED -> {
                    st.staged.abort()
                    Outcome.Fail(NativeSyncAck.WRITE_FAILED, NativeSyncAck.STORAGE_WRITE)
                }
            }
            is MnemonicSetStore.Stage.Refused -> Outcome.Fail(NativeSyncAck.BAD_REQUEST)
            is MnemonicSetStore.Stage.Failed -> Outcome.Fail(NativeSyncAck.WRITE_FAILED, failedReason(st.reason))
        }
    }
}
