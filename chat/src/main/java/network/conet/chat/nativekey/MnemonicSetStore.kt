package network.conet.chat.nativekey

import org.json.JSONObject
import java.io.File
import java.io.IOException

/**
 * The two-state mnemonic store (2026-11-22, step (2)). One directory of the app's private
 * no-backup area; no device-protection key. Two kinds of record, decided by PWA:
 *  - `plain`: a validated phrase of a passcode-less account, in the set of its EOA. The same phrase again is idempotent; a different phrase for
 *    the same EOA is refused (a mnemonic of one EOA does not change).
 *  - `v3`: the v3 envelope of a passcode-protected account, kept as the original ciphertext (never decrypted here). A passcode change writes a new
 *    version beside the older ones; the same envelope again is idempotent.
 * Each set is a file per EOA and kind and version: `set.<eoa>.plain.<n>.v1`, `set.<eoa>.v3.<n>.v1`. The `current` pointer names the set in use:
 * `eoa|plain|n` or `eoa|v3|n`. Switching the kind of one EOA (plain → v3 → plain) writes the new version and moves the pointer; the older sets stay.
 *
 * A write is staged: a temp file is written and read back (stage); the pointer moves only at commit, after the caller has done its own write
 * (for the phrase path, the vault). An abort removes only the temp file. Old sets are never removed or rewritten.
 */
internal class MnemonicSetStore(private val dir: File) {

    companion object {
        /** The store's directory under the app's no-backup files area. */
        const val DIRECTORY = "mnemonic_sets_v1"

        /**
         * The identity_cleared marker of the store: written when an identity clear completes. It holds no
         * secret and deletes no set. While it is present the store answers as absent (no automatic re-adoption, no pointer write); it is removed only
         * by an explicit write of a new set (a restore, an import or a sync), after that write commits.
         */
        const val IDENTITY_CLEARED = "identity_cleared.v1"

        /**
         * The reason of [Current.Unknown] when a set file is on disk but the `current` pointer is not: a version was written and the pointer move did
         * not finish. It is not an empty store: it answers unknown (read_error), blocks account creation, and a repeat of the same sync repairs it.
         */
        const val POINTER_MISSING = "pointer_missing"

        /** Writes [value] to a temp file beside [target], reads it back, and renames it over [target] (the pointer move). */
        internal fun writeVerified(target: File, value: String) {
            val tmp = File(target.parentFile, target.name + ".tmp")
            tmp.writeText(value, Charsets.UTF_8)
            if (tmp.readText(Charsets.UTF_8) != value) {
                tmp.delete()
                throw ReadbackMismatch("readback mismatch")
            }
            if (!tmp.renameTo(target)) {
                tmp.delete()
                throw IOException("rename failed")
            }
        }
    }

    /** A read-back that did not equal what was written: an unknown state (`internal_state`), as opposed to an ordinary write error (`storage_write`). */
    class ReadbackMismatch(message: String) : IOException(message)

    /** How a commit ended: it succeeded, an ordinary write error stopped it (`storage_write`), or a read-back mismatch did (`internal_state`). */
    enum class Commit { OK, WRITE_FAILED, READBACK_MISMATCH }

    enum class Kind(val tag: String) { PLAIN("plain"), V3("v3") }

    /** The current set: the EOA, the kind, the version, and the value (the phrase for PLAIN, the envelope JSON for V3). */
    sealed class Current {
        object Absent : Current()
        class Found(val eoa: String, val kind: Kind, val value: String, val version: Int = 0) : Current()
        class Unknown(val reason: String) : Current()
    }

    sealed class Write {
        class Stored(val eoa: String, val kind: Kind, val version: Int = 0) : Write()
        object Refused : Write()
        class Failed(val reason: String) : Write()
    }

    /** A staged write: the new version is written and read back, but the pointer has not moved. [commit] moves it; [abort] removes the temp file. */
    class Staged internal constructor(
        val eoa: String,
        val kind: Kind,
        val version: Int,
        private val tmp: File?,
        private val target: File,
        /** The pointer text this write moves `current` to: `<eoa>|<kind>|<n>`. */
        val pointerValue: String,
        private val pointer: File,
        /** What the set file must hold: the independent read-back after the file is in place compares it before the pointer moves. */
        private val expected: String,
    ) {
        /** True when this staged write adds a new file (a new phrase or a new envelope version); false when the same content already exists. */
        val isNew: Boolean get() = tmp != null

        /** Moves the file into place (when it is new) and then the pointer; false when either cannot be done (nothing else is changed). */
        fun commit(): Boolean = commitOutcome() == Commit.OK

        /** [commit] with the reason a failure is told by: an ordinary write error, or a read-back that did not match. */
        fun commitOutcome(): Commit {
            return try {
                if (tmp != null) {
                    if (target.exists()) return Commit.WRITE_FAILED
                    if (!tmp.renameTo(target)) return Commit.WRITE_FAILED
                }
                // Independent read-back of the set the pointer is about to name: only a set that reads back equal becomes current. A mismatch
                // moves nothing and deletes nothing (the older current and the older sets stay).
                if (target.readText(Charsets.UTF_8) != expected) return Commit.READBACK_MISMATCH
                writeVerified(pointer, pointerValue)
                // An explicit write of a new set releases the identity_cleared state (the explicit restore or import).
                runCatching { File(pointer.parentFile, IDENTITY_CLEARED).delete() }
                Commit.OK
            } catch (_: ReadbackMismatch) {
                Commit.READBACK_MISMATCH
            } catch (_: IOException) {
                Commit.WRITE_FAILED
            }
        }

        /** Removes the temp file of this staged write. The pointer and the older sets are not touched. */
        fun abort() {
            tmp?.delete()
        }
    }

    /**
     * The result of staging: a staged write, a refusal (a key that cannot name a file; r8 removed every other refusal), or a failure.
     * r7 (owner decisions 1, 2, 4): the state of the stored record and any saved v3 set never refuse a write.
     */
    sealed class Stage {
        class Ready(val staged: Staged) : Stage()
        object Refused : Stage()
        class Failed(val reason: String) : Stage()
    }

    private fun plainFile(eoa: String, n: Int) = File(dir, "set.${eoa.lowercase()}.plain.$n.v1")
    private fun v3File(eoa: String, n: Int) = File(dir, "set.${eoa.lowercase()}.v3.$n.v1")
    private val currentFile get() = File(dir, "current.v1")

    /**
     * Whether any v3 set of [eoa] is saved, current or not. null when the directory cannot be read (unknown, never "no set"). A plaintext sync for an
     * account that has a v3 set must not replace its protection, so the caller asks this before it stages a plaintext set.
     */
    fun hasV3Set(eoa: String): Boolean? {
        if (!dir.exists()) return false
        val names = dir.list() ?: return null
        val prefix = "set.${eoa.lowercase()}.v3."
        return names.any { it.startsWith(prefix) && it.endsWith(".v1") }
    }

    /** Whether any set file (`set.*.v1`, plain or v3, any account) is on disk. null when the directory cannot be read (unknown). Read only. */
    internal fun hasAnySetFile(): Boolean? {
        if (!dir.exists()) return false
        val names = dir.list() ?: return null
        return names.any { it.startsWith("set.") && it.endsWith(".v1") }
    }

    /**
     * Whether a set file is newer than the identity_cleared marker (written after the clear). null when the marker's time or the directory cannot be
     * read (unknown). Sets retained by the clear are older than the marker. Read only.
     */
    private fun setWrittenAfterClear(): Boolean? {
        val clearedAt = File(dir, IDENTITY_CLEARED).lastModified()
        if (clearedAt == 0L) return null
        val files = dir.listFiles() ?: return null
        return files.any { it.name.startsWith("set.") && it.name.endsWith(".v1") && it.lastModified() > clearedAt }
    }

    /** The newest version of [eoa] for [kind] on disk, or 0. */
    private fun newest(eoa: String, kind: Kind): Int {
        val prefix = "set.${eoa.lowercase()}.${kind.tag}."
        return (dir.list() ?: return 0).mapNotNull { name ->
            if (!name.startsWith(prefix) || !name.endsWith(".v1")) return@mapNotNull null
            name.removePrefix(prefix).removeSuffix(".v1").toIntOrNull()
        }.maxOrNull() ?: 0
    }

    /**
     * Stages the plaintext [phrase] for the account [eoa] (r8, owner decisions 9, 11). The account key is the one the UI sent; the text is stored
     * as it was given, and the phrase is not checked against the key. Only a key that cannot name a file ([keyOk]) is refused. Text byte-identical
     * to a stored version of the same account (current or older) adds no file: the pointer moves to that version. Any other text is written as a
     * new version beside the older ones; older sets are never removed.
     */
    fun stagePlain(eoa: String, phrase: String): Stage {
        val e = eoa.lowercase()
        if (!keyOk(e)) return Stage.Refused
        return try {
            if (!dir.exists() && !dir.mkdirs()) return Stage.Failed("dir_unavailable")
            reuse(e, Kind.PLAIN, phrase)?.let { return Stage.Ready(it) }
            Stage.Ready(stageNew(e, Kind.PLAIN, newest(e, Kind.PLAIN) + 1, phrase) { plainFile(e, it) })
        } catch (_: ReadbackMismatch) {
            Stage.Failed("readback_mismatch")
        } catch (_: IOException) {
            Stage.Failed("write_failed")
        }
    }

    /**
     * Stages the v3 envelope [env] (owner decisions 1, 2, 4): the envelope's own fields, as the UI sent them. See [stageCipher].
     */
    fun stageEnvelope(env: MnemonicCipherV3.Envelope): Stage = stageCipher(
        env.eoa,
        JSONObject().put("v", env.v).put("mode", env.mode).put("eoa", env.eoa).put("kdf", env.kdf)
            .put("salt", env.saltB64).put("iv", env.ivB64).put("alg", env.alg).put("ct", env.ctB64),
    )

    /**
     * Stages the cipher object [cipher] for the account [eoa], as the UI sent it (r8, owner decisions 9, 11). The fields are stored in their canonical
     * order ([canonicalCipherJson]); a field that is missing is not invented. Byte-identical to a v3 version of the same account (current or older)
     * adds no file: the pointer moves to that version. Any other object is written as a new version; older sets are never removed. The shell does not
     * check a passcode or the envelope here: the UI is responsible for them.
     */
    fun stageCipher(eoa: String, cipher: JSONObject): Stage {
        val e = eoa.lowercase()
        if (!keyOk(e)) return Stage.Refused
        val json = canonicalCipherJson(cipher)
        return try {
            if (!dir.exists() && !dir.mkdirs()) return Stage.Failed("dir_unavailable")
            reuse(e, Kind.V3, json)?.let { return Stage.Ready(it) }
            Stage.Ready(stageNew(e, Kind.V3, newest(e, Kind.V3) + 1, json) { v3File(e, it) })
        } catch (_: ReadbackMismatch) {
            Stage.Failed("readback_mismatch")
        } catch (_: IOException) {
            Stage.Failed("write_failed")
        }
    }

    /** The cipher fields in their canonical order; any other field follows, sorted by name. */
    private val CIPHER_FIELDS = listOf("v", "mode", "eoa", "kdf", "salt", "iv", "alg", "ct")

    /** A key that can name a file: a 0x address of 40 lowercase hex digits. */
    private val SAFE_KEY = Regex("^0x[0-9a-f]{40}$")

    private fun keyOk(e: String): Boolean = SAFE_KEY.matches(e)

    /** The canonical text of a cipher object: the canonical fields that are present, in order, then the other fields sorted. Values are kept as sent. */
    internal fun canonicalCipherJson(cipher: JSONObject): String {
        val out = JSONObject()
        for (k in CIPHER_FIELDS) if (cipher.has(k)) out.put(k, cipher.get(k))
        for (k in cipher.keys().asSequence().filter { it !in CIPHER_FIELDS }.sorted()) out.put(k, cipher.get(k))
        return out.toString()
    }

    /**
     * The staged write that makes [value] the current set of [kind] for [e] without adding a file, or null when no stored version holds exactly
     * [value]. The current version is preferred, then the newest equal version. A file that cannot be read is not a match.
     */
    private fun reuse(e: String, kind: Kind, value: String): Staged? {
        val cur = current()
        if (cur is Current.Found && cur.kind == kind && cur.eoa == e && cur.value == value) {
            return Staged(e, kind, cur.version, null, fileOf(kind, e, cur.version), "$e|${kind.tag}|${cur.version}", currentFile, value)
        }
        val v = versionsOf(e, kind).firstOrNull { n -> runCatching { fileOf(kind, e, n).readText(Charsets.UTF_8) == value }.getOrDefault(false) }
            ?: return null
        return Staged(e, kind, v, null, fileOf(kind, e, v), "$e|${kind.tag}|$v", currentFile, value)
    }

    private fun fileOf(kind: Kind, e: String, n: Int): File = if (kind == Kind.PLAIN) plainFile(e, n) else v3File(e, n)

    /** The versions of [kind] of [e] on disk, newest first. */
    private fun versionsOf(e: String, kind: Kind): List<Int> {
        val prefix = "set.$e.${kind.tag}."
        return (dir.list() ?: emptyArray()).mapNotNull { name ->
            if (!name.startsWith(prefix) || !name.endsWith(".v1")) return@mapNotNull null
            name.removePrefix(prefix).removeSuffix(".v1").toIntOrNull()
        }.sortedDescending()
    }

    private fun stageNew(eoa: String, kind: Kind, n: Int, value: String, file: (Int) -> File): Staged {
        val target = file(n)
        val tmp = File(target.parentFile, target.name + ".tmp")
        tmp.writeText(value, Charsets.UTF_8)
        if (tmp.readText(Charsets.UTF_8) != value) {
            tmp.delete()
            throw ReadbackMismatch("readback mismatch")
        }
        return Staged(eoa, kind, n, tmp, target, "$eoa|${kind.tag}|$n", currentFile, value)
    }

    /** Stages and commits a plain phrase in one step (no other write to order). */
    fun writePlain(eoa: String, phrase: String): Write = when (val s = stagePlain(eoa, phrase)) {
        is Stage.Refused -> Write.Refused
        is Stage.Failed -> Write.Failed(s.reason)
        is Stage.Ready -> if (s.staged.commit()) Write.Stored(s.staged.eoa, Kind.PLAIN, s.staged.version) else Write.Failed("write_failed")
    }

    /** Stages and commits a v3 envelope in one step. */
    fun writeEnvelope(env: MnemonicCipherV3.Envelope): Write = when (val s = stageEnvelope(env)) {
        is Stage.Refused -> Write.Refused
        is Stage.Failed -> Write.Failed(s.reason)
        is Stage.Ready -> if (s.staged.commit()) Write.Stored(s.staged.eoa, Kind.V3, s.staged.version) else Write.Failed("write_failed")
    }

    /** The current set, read back from the pointer and the set file. Any read failure is Unknown (never Absent). */
    /** Writes the identity_cleared marker (no secret, no set and no pointer changed). True when the marker is written. */
    fun markIdentityCleared(): Boolean = try {
        if (!dir.exists() && !dir.mkdirs()) false
        else {
            writeVerified(File(dir, IDENTITY_CLEARED), "cleared")
            true
        }
    } catch (_: IOException) {
        false
    }

    /** True while the identity_cleared marker is present. Unreadable counts as present (fail closed). */
    fun identityCleared(): Boolean = try {
        File(dir, IDENTITY_CLEARED).exists()
    } catch (_: Exception) {
        true
    }

    fun current(): Current {
        // After an identity clear the retained sets are not re-adopted automatically; the store answers as absent. The marker is store-wide and is
        // removed only after a write commits, so a set file written after it (a write whose pointer move did not finish) is not a retained set: it is
        // unknown, never hidden by the marker. A store that cannot be listed or a marker that cannot be read is unknown too.
        if (identityCleared()) {
            return when (setWrittenAfterClear()) {
                false -> Current.Absent
                true -> Current.Unknown(POINTER_MISSING)
                null -> Current.Unknown("store_unreadable")
            }
        }
        val ptr = try {
            if (!currentFile.exists()) {
                // A set file with no pointer is a write whose pointer move did not finish, not an empty store (never Absent). A directory that
                // cannot be listed is unknown too.
                return when (hasAnySetFile()) {
                    false -> Current.Absent
                    true -> Current.Unknown(POINTER_MISSING)
                    null -> Current.Unknown("store_unreadable")
                }
            }
            currentFile.readText(Charsets.UTF_8).trim()
        } catch (_: IOException) {
            return Current.Unknown("pointer_unreadable")
        }
        val parts = ptr.split("|")
        if (parts.size != 3) return Current.Unknown("pointer_invalid")
        val eoa = parts[0]
        if (!Regex("^0x[0-9a-f]{40}$").matches(eoa)) return Current.Unknown("pointer_invalid")
        val kind = Kind.values().firstOrNull { it.tag == parts[1] } ?: return Current.Unknown("pointer_invalid")
        val n = parts[2].toIntOrNull()?.takeIf { it >= 1 } ?: return Current.Unknown("pointer_invalid")
        val f = if (kind == Kind.PLAIN) plainFile(eoa, n) else v3File(eoa, n)
        return try {
            if (!f.exists()) return Current.Unknown("set_missing")
            Current.Found(eoa, kind, f.readText(Charsets.UTF_8), n)
        } catch (_: IOException) {
            Current.Unknown("set_unreadable")
        }
    }

}
