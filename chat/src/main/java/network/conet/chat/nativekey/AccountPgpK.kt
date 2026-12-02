package network.conet.chat.nativekey

import android.content.Context
import androidx.security.crypto.EncryptedSharedPreferences
import androidx.security.crypto.MasterKey
import org.json.JSONObject

/**
 * The storage of one encrypted entry, the backend of [AccountPgpK]. A read or a list that cannot be done throws; there is no plain fallback.
 */
internal interface AccountPgpKBackend {
    /** The value of [name], or null when there is none. Throws when the store cannot be read. */
    fun get(name: String): String?

    /** Stores [value] under [name]. False when the write did not complete. */
    fun put(name: String, value: String): Boolean

    /** The names in the store. Throws when the store cannot be read. */
    fun names(): Set<String>

    /** Removes [name]. False when the removal did not complete; the caller reports it, it is never silent. */
    fun remove(name: String): Boolean
}

/** The outcome of a write that must not overwrite (§25.52Y.1 第 6 项): written, an item already there (not overwritten), or failed (rolled back). */
internal enum class AccountPgpKWrite {
    WRITTEN,
    EXISTS,

    /** The write failed and what was written was removed: the device holds no K for it. */
    FAILED,

    /** The write failed and its removal failed too: a half item may remain. The caller must not treat the account as created, and must report it. */
    FAILED_RESIDUE,
}

/**
 * K (§25.52Y.1): the SDK account PGP item. One item per account and workspace, in the encrypted SDK store, separate from L (the legacy copy,
 * `beamio_chat_pgp_v1`). Its body is UTF-8 JSON with `eoa` (lower case), `workspace`, `keyId`, `publicKeyArmor`, `privateKeyArmor` and `createdAt`.
 * It holds a PGP private key: it is never stored in a plain file and never returned over the bridge.
 */
internal class AccountPgpK(private val backend: AccountPgpKBackend) {

    sealed class ImportCandidate {
        class Valid(val armor: String) : ImportCandidate()
        object InvalidRetained : ImportCandidate()
        object Unknown : ImportCandidate()
    }

    /** Read the original encrypted K item and validate its owner, public ring and signing key before first registration. */
    fun candidateForFirstIdentity(eoa: String, workspace: String): ImportCandidate {
        val name = itemName(eoa, workspace)
        val raw = try { backend.get(name) } catch (_: Exception) { return ImportCandidate.Unknown }
            ?: return ImportCandidate.Unknown // names() reported K, but the item disappeared: retry the decision.
        val item = try { JSONObject(raw) } catch (_: Exception) { return retainInvalid(name, raw) }
        if (item.optString("eoa") != eoa.lowercase() || item.optString("workspace") != workspace) return retainInvalid(name, raw)
        val armor = item.optString("privateKeyArmor")
        val publicArmor = item.optString("publicKeyArmor")
        val keyId = item.optString("keyId")
        if (armor.isBlank()) return retainInvalid(name, raw)
        return when (val checked = LocalPgpImportCheck.check(armor)) {
            is LocalPgpImportCheck.Result.Valid -> {
                val derivedPublic = NativePgpKeyGen.publicArmorOf(armor) ?: return ImportCandidate.Unknown
                if (publicArmor == derivedPublic && keyId.equals(checked.identity.subkeyKeyId, ignoreCase = true))
                    ImportCandidate.Valid(armor)
                else {
                    // The encrypted private key is authoritative. Preserve the old item before repairing its public metadata.
                    if (retainInvalid(name, raw) !is ImportCandidate.InvalidRetained) return ImportCandidate.Unknown
                    val repaired = JSONObject(item.toString()).put("publicKeyArmor", derivedPublic)
                        .put("keyId", checked.identity.subkeyKeyId).toString()
                    try {
                        if (!backend.put(name, repaired) || backend.get(name) != repaired) return ImportCandidate.Unknown
                    } catch (_: Exception) { return ImportCandidate.Unknown }
                    ImportCandidate.Valid(armor)
                }
            }
            is LocalPgpImportCheck.Result.Invalid -> retainInvalid(name, raw)
            is LocalPgpImportCheck.Result.Unknown -> ImportCandidate.Unknown
        }
    }

    private fun retainInvalid(name: String, raw: String): ImportCandidate {
        val digest = java.security.MessageDigest.getInstance("SHA-256").digest(raw.toByteArray(Charsets.UTF_8))
            .joinToString("") { "%02x".format(it.toInt() and 0xff) }
        val backup = "retained.invalid.$name.$digest"
        return try {
            val prior = backend.get(backup)
            if ((prior == raw || (prior == null && backend.put(backup, raw))) && backend.get(backup) == raw)
                ImportCandidate.InvalidRetained else ImportCandidate.Unknown
        } catch (_: Exception) { ImportCandidate.Unknown }
    }

    /** Replace a definitively invalid old item only after an exact encrypted-store backup has been read back. */
    fun replaceRetainingInvalid(eoa: String, workspace: String, keyId: String,
                               publicArmor: String, privateArmor: String, createdAt: Long): Boolean {
        val name = itemName(eoa, workspace)
        val oldRaw = try { backend.get(name) } catch (_: Exception) { null } ?: return false
        if (candidateForFirstIdentity(eoa, workspace) !is ImportCandidate.InvalidRetained) return false
        if (retainInvalid(name, oldRaw) !is ImportCandidate.InvalidRetained) return false
        val written = runCatching { write(eoa, workspace, keyId, publicArmor, privateArmor, createdAt) }.getOrDefault(false)
        val confirmed = if (written) runCatching {
            read(eoa, workspace)?.let { it.optString("keyId") == keyId && it.optString("privateKeyArmor") == privateArmor } == true
        }.getOrDefault(false) else false
        if (confirmed) return true
        runCatching { backend.put(name, oldRaw) && backend.get(name) == oldRaw }
        return false
    }

    /** The item name of [eoa] in [workspace]: it contains both, and it begins with the K prefix, so it never equals an L key. */
    fun itemName(eoa: String, workspace: String): String = PREFIX + eoa.lowercase() + "|" + workspace

    /**
     * Writes the item and reads it back (§25.52Y.1 第 6 项): the key ID and the public armor must match. Returns false when the write or the read-back
     * does not match; the caller then removes what it wrote (never a silent overwrite of another account's item).
     */
    fun write(eoa: String, workspace: String, keyId: String, publicArmor: String, privateArmor: String, createdAt: Long): Boolean {
        val lower = eoa.lowercase()
        val body = JSONObject()
            .put("eoa", lower)
            .put("workspace", workspace)
            .put("keyId", keyId)
            .put("publicKeyArmor", publicArmor)
            .put("privateKeyArmor", privateArmor)
            .put("createdAt", createdAt)
        val name = itemName(lower, workspace)
        if (!backend.put(name, body.toString())) return false
        val back = read(lower, workspace) ?: return false
        return back.optString("keyId") == keyId && back.optString("publicKeyArmor") == publicArmor
    }

    /**
     * The item of [eoa] in [workspace], or null when there is none. Throws when the store cannot be read (never null for that), and returns null
     * only when the store is readable and has no item.
     */
    fun read(eoa: String, workspace: String): JSONObject? {
        val raw = backend.get(itemName(eoa, workspace)) ?: return null
        val json = JSONObject(raw)
        // The item must be the one it is named for; any other content is treated as unreadable by the caller.
        if (json.optString("eoa") != eoa.lowercase() || json.optString("workspace") != workspace) throw IllegalStateException("K item mismatch")
        return json
    }

    /**
     * Writes the item only when none exists (§25.52Y.1 第 6 项: an existing item is never overwritten). A write that does not read back is removed
     * again, so no half item is left; a failed removal is reported as FAILED too, and the caller must not treat the account as created.
     */
    fun writeIfAbsent(eoa: String, workspace: String, keyId: String, publicArmor: String, privateArmor: String, createdAt: Long): AccountPgpKWrite {
        if (existsFor(eoa, workspace)) return AccountPgpKWrite.EXISTS
        val name = itemName(eoa, workspace)
        // Any exception in the write or its read-back is a failed write too: the same removal and outcome apply (never a half item left silently).
        val written = try {
            write(eoa, workspace, keyId, publicArmor, privateArmor, createdAt)
        } catch (_: Exception) {
            false
        }
        if (written) return AccountPgpKWrite.WRITTEN
        val removed = try {
            backend.remove(name)
        } catch (_: Exception) {
            false
        }
        return if (removed) AccountPgpKWrite.FAILED else AccountPgpKWrite.FAILED_RESIDUE
    }

    /** Keeps a readable encrypted copy of the old private key before replacing a verified registration's K mirror. */
    fun replaceRetainingOld(eoa: String, workspace: String, expectedOldKeyId: String, keyId: String,
                            publicArmor: String, privateArmor: String, createdAt: Long): Boolean {
        val name = itemName(eoa, workspace)
        val oldRaw = backend.get(name) ?: return false
        val old = read(eoa, workspace) ?: return false
        if (!old.optString("keyId").equals(expectedOldKeyId, ignoreCase = true) ||
            NativePgp.parseSecret(old.optString("privateKeyArmor")) == null) return false
        val digest = java.security.MessageDigest.getInstance("SHA-256").digest(oldRaw.toByteArray(Charsets.UTF_8))
            .joinToString("") { "%02x".format(it.toInt() and 0xff) }
        val backupName = "retained.$name.$digest"
        val retained = backend.get(backupName)
        if (retained != null && retained != oldRaw) return false
        if (retained == null && !backend.put(backupName, oldRaw)) return false
        if (backend.get(backupName) != oldRaw) return false
        val written = runCatching { write(eoa, workspace, keyId, publicArmor, privateArmor, createdAt) }.getOrDefault(false)
        val confirmed = if (written) runCatching {
            val current = read(eoa, workspace) ?: return@runCatching false
            current.optString("keyId").equals(keyId, ignoreCase = true) &&
                current.optString("privateKeyArmor") == privateArmor
        }.getOrDefault(false) else false
        if (confirmed) return true
        // The old encrypted value remains available under backupName even if this rollback cannot be completed now.
        runCatching { backend.put(name, oldRaw) && backend.get(name) == oldRaw }
        return false
    }

    /**
     * Removes the item of [eoa] in [workspace] (a local key that was never registered on the chain; the first-identity coordinator calls it only after
     * the chain read confirmed no record). True when the item is gone afterwards.
     */
    fun discard(eoa: String, workspace: String): Boolean {
        val name = itemName(eoa, workspace)
        return try {
            backend.remove(name) && !backend.names().contains(name)
        } catch (_: Exception) {
            false
        }
    }

    /** True when the item of [eoa] in [workspace] exists. Throws when the store cannot be read. */
    fun existsFor(eoa: String, workspace: String): Boolean = backend.names().contains(itemName(eoa, workspace))

    /** True when any K item exists (§25.48.4, the tag path). Throws when the store cannot be read. */
    fun existsAny(): Boolean = backend.names().any { it.startsWith(PREFIX) }

    companion object {
        /** The prefix of every K item name. */
        const val PREFIX = "K.v1|"

        /** The encrypted file of the K items. Distinct from L's file (`beamio_chat_pgp_v1`). */
        const val PREFS = "beamio_sdk_account_pgp_k_v1"

        /**
         * The production store: EncryptedSharedPreferences with a master key. If it cannot be opened, every read and list throws (unreadable): there is
         * no plain fallback for a private key.
         */
        fun forDevice(context: Context): AccountPgpK = AccountPgpK(EncryptedBackend(context.applicationContext))

        /** The same production backend, for the account cleanup (25.52Y.91): it lists and removes the K items; it never writes a new one. */
        fun cleanupBackend(context: Context): AccountPgpKBackend = EncryptedBackend(context.applicationContext)
    }

    private class EncryptedBackend(private val app: Context) : AccountPgpKBackend {
        private fun prefs() = EncryptedSharedPreferences.create(
            app,
            PREFS,
            MasterKey.Builder(app).setKeyScheme(MasterKey.KeyScheme.AES256_GCM).build(),
            EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,
            EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM,
        )

        override fun get(name: String): String? = prefs().getString(name, null)

        override fun put(name: String, value: String): Boolean = prefs().edit().putString(name, value).commit()

        override fun names(): Set<String> = prefs().all.keys.toSet()

        override fun remove(name: String): Boolean = prefs().edit().remove(name).commit()
    }
}

/**
 * The local sources of the binding lookup from the device (HH.2, §25.52Y.1, §25.48.4, §25.52Z.3 第 7 项), as a pure function so the decision can be
 * tested. [kActive] and [kNonActive] say whether the account's K is in the ACTIVE slot or another slot. [kUnreadable] is a K that cannot be read.
 *  - EOA path: the wallet key, an ACTIVE K or a non-ACTIVE K is a positive source (BL-54).
 *  - Tag path: a non-ACTIVE K counts in kPresent (BL-53), so with a zero registry answer it is lookup_unavailable, never a create.
 *  - An unreadable keychain or K is an unreadable source (fail closed).
 */
internal object BindingLocalSources {
    fun of(
        keyReady: Boolean,
        vaultUnreadable: Boolean,
        kActive: Boolean,
        kNonActive: Boolean,
        kUnreadable: Boolean,
        kPresent: Boolean = false,
    ): Pair<LocalSource, BindingDevice> {
        // [kPresent] is "any K exists on the device" (§25.48.4); it can hold a K whose slot is not classified (BL-50, BL-51).
        val anyK = kActive || kNonActive || kPresent
        val local = when {
            keyReady || anyK -> LocalSource.POSITIVE
            vaultUnreadable || kUnreadable -> LocalSource.UNREADABLE
            else -> LocalSource.NONE
        }
        // kPresent is unknown (null), not false, when the K store could not be read and nothing else shows a K (Y.104).
        val kPresentKnown: Boolean? = when {
            keyReady || anyK -> true
            kUnreadable -> null
            else -> false
        }
        return local to BindingDevice(kPresent = kPresentKnown, walletRecord = keyReady)
    }
}
