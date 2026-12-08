package network.conet.chat.nativekey

import network.conet.chat.BeamioChatPgpStore
import java.security.SecureRandom

/**
 * The automatic recovery of the account's own chat key, for an account whose native PGP vault is empty. Order, with nothing written
 * before the key has passed [RecoveryChallengeGate]:
 *
 *  1. The ACTIVE slot of the native PGP vault must be strictly empty ([NativePgpVault.State.NoKey]). A locked slot is left alone (retry); a ready
 *     one is the caller's own path.
 *  2. The registered public key of the account is read ([PgpRestoreChain.registeredKey], both endpoints at one block). Unreadable or absent: stop.
 *  3. Candidates, in this order: the key an older build left in the SDK store, then the chain backup. Each goes through the gate; the first that
 *     verifies is used. A candidate that does not verify is dropped without a trace on disk.
 *  4. The verified key is written to the ACTIVE slot (the empty slot only, with the vault's read-back and rollback), then mirrored to K_pgp. A failed
 *     mirror keeps the vault key (it is verified) and reports a retry; the next run finds it through the vault and completes the mirror.
 *
 * Any refusal is the existing `pgp_migration_retry`; the reason code goes to the SDK log only. Nothing is registered, generated or written to the chain,
 * and no old file is changed or removed.
 */
internal object AutoRecovery {
    /**
     * The result and the reason code (for the SDK log only; it never reaches the page). [definitive] (0.2.34): the chain holds a registration of this
     * account that this device cannot recover after every local source and the chain backup have been classified. A read or cryptographic execution
     * fault, unsupported format, lock, or write fault is never definitive. [target] binds the result to the registered identity.
     */
    class Outcome(
        val expect: KpgpPolicy.Expect,
        val logCode: String,
        val definitive: Boolean = false,
        val target: PgpIdentity? = null,
        val sources: Map<String, String> = emptyMap(),
    )

    /** The gate refusals that decide a candidate (the key is not this account's, or is not the registered one). They never make a source unresolved. */
    private val DECIDED_REFUSALS = setOf(
        RecoveryChallengeGate.Failure.ACCOUNT_MISMATCH,
        RecoveryChallengeGate.Failure.IDENTITY_MISMATCH,
    )

    /**
     * J751 A2 (iOS ca41b50 recoverOrRotate): the states of the chain backup that are one of the four rotation classes. absent is backup_missing,
     * auth_failed is backup_undecryptable, invalid_private is invalid_private, and identity_mismatch is fingerprint_mismatch. Nothing else rotates.
     */
    private val ROTATE_CHAIN_STATES = setOf("absent", "auth_failed", "invalid_private", "identity_mismatch")

    /** The local source states that are decided and do not block a rotation: absent, a foreign account's copy, or a key that is not the registered one. */
    private val LOCAL_DECIDED = setOf("absent", "account_mismatch", "identity_mismatch")

    /**
     * J751 A2: an outcome decides a replacement only when nothing is unresolved, the chain backup is one of the four classes, and every local source
     * is decided. Any other outcome is a retry; nothing is rotated and nothing is written.
     */
    private fun rotationDecided(unresolved: Boolean, sources: Map<String, String>): Boolean =
        !unresolved && (sources["chain_backup"] ?: "") in ROTATE_CHAIN_STATES &&
            sources.all { (name, state) -> name == "chain_backup" || state == "absent" || state in LOCAL_DECIDED }

    /** `registration_unavailable`, with the sub-reason of the chain read when it has one (the SDK log only, never the bridge). */
    private fun unavailableCode(chain: PgpRestoreChain): String =
        RecoveryChallengeGate.Failure.REGISTRATION_UNAVAILABLE.wire + (chain.registeredKeyFailure()?.let { ":$it" } ?: "")

    private fun retry(code: String, definitive: Boolean = false, target: PgpIdentity? = null, sources: Map<String, String> = emptyMap()) =
        Outcome(KpgpPolicy.decide(KpgpPolicy.Input(kind = "upgrade")), code, definitive, target, sources)

    fun recover(
        eoa: String,
        activeVault: NativePgpVault,
        k: AccountPgpK,
        chain: PgpRestoreChain,
        legacy: BeamioChatPgpStore.LegacyCopy?,
        passwordForms: () -> List<String>?,
        nowSec: Long,
        random: SecureRandom = SecureRandom(),
        signer: RecoveryChallengeGate.ChallengeSigner? = null,
        legacyReadable: Boolean = true,
        pendingArmor: () -> String? = { null },
        /** The lock of the account's key now (the passcode): checked again right before the vault write, after the chain read and the gate. */
        lock: () -> LockState = { LockState.UNLOCKED },
    ): Outcome {
        when (try { activeVault.state() } catch (_: Exception) { return retry("vault_unreadable") }) {
            is NativePgpVault.State.NoKey -> Unit
            is NativePgpVault.State.Locked -> return retry("vault_locked")
            is NativePgpVault.State.Ready -> return retry("vault_ready")
        }
        val registered = try { chain.registeredKey() } catch (_: Exception) { return retry("registration_unavailable") }
        when (registered) {
            is RegisteredKeyRead.Unknown -> return retry(unavailableCode(chain))
            is RegisteredKeyRead.Absent -> return retry(RecoveryChallengeGate.Failure.REGISTRATION_MISSING.wire)
            is RegisteredKeyRead.Present -> Unit
        }
        if (!registered.key.account.equals(eoa, ignoreCase = true) ||
            registered.key.chainId != AddressPgpChain.CONET_CHAIN_ID ||
            !registered.key.contract.equals(AddressPgpConfig.default.contract, ignoreCase = true) ||
            registered.key.source !in setOf(RegisteredPgpKey.Source.AGREED, RegisteredPgpKey.Source.SINGLE))
            return retry("registration_unavailable")
        var lastReason = "no_candidate"
        var verified: VerifiedRecoveryKey? = null
        val sources = linkedMapOf<String, String>()
        var unresolved = !legacyReadable
        val target = PgpIdentity(registered.key.fingerprint, registered.key.subkeyKeyId)
        fun tryGate(origin: RecoveryChallengeGate.Origin, armor: String): Boolean {
            // 0.2.34: the registration may come from one node (SINGLE) or from two agreeing ones (AGREED); both are a verified chain read.
            val allowed = setOf(RegisteredPgpKey.Source.AGREED, RegisteredPgpKey.Source.SINGLE)
            val r = try { RecoveryChallengeGate.verify(eoa, RecoveryChallengeGate.Purpose.AUTO_RECOVERY, origin, armor, registered, allowed, random, signer) }
                catch (_: Exception) { unresolved = true; lastReason = "${origin.wire}:gate_unavailable"; sources[origin.wire] = "gate_unavailable"; return false }
            return when (r) {
                is RecoveryChallengeGate.Result.Verified -> {
                    verified = r.key
                    sources[origin.wire] = "verified"
                    true
                }
                is RecoveryChallengeGate.Result.Refused -> {
                    lastReason = "${origin.wire}:${r.reason.wire}"
                    sources[origin.wire] = r.reason.wire
                    if (r.reason !in DECIDED_REFUSALS) unresolved = true
                    false
                }
            }
        }
        val localK = try { k.read(eoa, PgpMigrationPolicy.WORKSPACE) } catch (_: Exception) {
            unresolved = true
            sources["k_pgp"] = "unreadable"
            null
        }
        if (localK == null && "k_pgp" !in sources) sources["k_pgp"] = "absent"
        if (localK != null) {
            val armor = localK.optString("privateKeyArmor")
            if (armor.isBlank()) {
                unresolved = true
                sources["k_pgp"] = "unreadable"
            } else tryGate(RecoveryChallengeGate.Origin.K_PGP, armor)
        }
        val local = try {
            LegacyArmorRestore.candidate(eoa, legacy)
        } catch (_: Exception) {
            unresolved = true
            LegacyArmorRestore.Candidate.None
        }
        if (verified == null && local is LegacyArmorRestore.Candidate.Present) tryGate(RecoveryChallengeGate.Origin.LEGACY_STORE, local.armor)
        else if (local is LegacyArmorRestore.Candidate.None) sources["legacy_store"] = if (legacyReadable) "absent" else "unreadable"
        else if (local is LegacyArmorRestore.Candidate.ForeignAccount) sources["legacy_store"] = "account_mismatch"
        else if (local is LegacyArmorRestore.Candidate.UnknownFormat) {
            unresolved = true
            sources["legacy_store"] = "invalid_format"
        }
        if (verified == null) {
            val armor = try { pendingArmor() } catch (_: Exception) { unresolved = true; null }
            if (armor != null) tryGate(RecoveryChallengeGate.Origin.PENDING, armor)
            else sources["pending"] = if (unresolved) "unreadable_or_absent" else "absent"
        }
        if (verified == null) {
            when (val c = ChainBackupRestore.candidate(chain, passwordForms)) {
                is ChainBackupRestore.Candidate.Present -> tryGate(RecoveryChallengeGate.Origin.CHAIN_BACKUP, c.armor)
                // A readable registration with no backup, or a backup this account's key does not open, is decided (0.2.34).
                is ChainBackupRestore.Candidate.NoBackup -> {
                    sources["chain_backup"] = "absent"
                    if (lastReason == "no_candidate") lastReason = "backup_missing"
                }
                is ChainBackupRestore.Candidate.Unreadable -> { unresolved = true; sources["chain_backup"] = "unreadable"; lastReason = "backup_unreadable" }
                is ChainBackupRestore.Candidate.Undecryptable -> {
                    sources["chain_backup"] = "auth_failed"
                    lastReason = "backup_undecryptable"
                }
                // J751 A2: the backup opens with this account's key but holds no private key block (iOS invalid_private).
                is ChainBackupRestore.Candidate.InvalidPrivate -> {
                    sources["chain_backup"] = "invalid_private"
                    lastReason = "invalid_private"
                }
                is ChainBackupRestore.Candidate.InvalidFormat -> {
                    unresolved = true
                    sources["chain_backup"] = "invalid_format"
                    lastReason = "backup_invalid_format"
                }
            }
        }
        val key = verified ?: return retry(lastReason, rotationDecided(unresolved, sources), target, sources)
        // The chain read and the gate took time: a lock since then writes nothing (passcode_not_provided, or not_ready when it cannot be told).
        when (lock()) {
            LockState.UNLOCKED -> Unit
            LockState.LOCKED -> return retry("passcode_not_provided")
            LockState.UNKNOWN -> return retry("not_ready")
        }
        return when (val put = VerifiedPgpActivation.write(activeVault, key)) {
            NativePgpVault.Put.OK -> mirror(k, eoa, key, nowSec)
            NativePgpVault.Put.EXISTS -> retry("vault_exists")
            // The put's own code is the sub-reason (log only).
            else -> retry("vault_write_failed:${put.code}")
        }
    }

    /**
     * The mirror of a key the vault already holds (a Ready slot) into K_pgp, when K_pgp is missing. The vault key is held to the
     * same gate as a recovered one: it must sign a fresh challenge that the registered public key verifies (both endpoints, one block) before K_pgp is
     * written from it. A refusal writes nothing (the vault key is untouched either way) and is the existing retry state; K_pgp that already exists is
     * never reached (the caller keeps it without reading the chain).
     */
    fun mirrorVault(
        eoa: String,
        record: KpgpUpgrade.LRecord,
        k: AccountPgpK,
        chain: PgpRestoreChain,
        nowSec: Long,
        random: SecureRandom = SecureRandom(),
        signer: RecoveryChallengeGate.ChallengeSigner? = null,
        lock: () -> LockState = { LockState.UNLOCKED },
    ): Outcome {
        val registered = chain.registeredKey()
        when (registered) {
            is RegisteredKeyRead.Unknown -> return retry(unavailableCode(chain))
            is RegisteredKeyRead.Absent -> return retry(RecoveryChallengeGate.Failure.REGISTRATION_MISSING.wire)
            is RegisteredKeyRead.Present -> Unit
        }
        val gate = RecoveryChallengeGate.verify(
            eoa, RecoveryChallengeGate.Purpose.AUTO_RECOVERY, RecoveryChallengeGate.Origin.VAULT_RECORD, record.privateArmor,
            registered, setOf(RegisteredPgpKey.Source.AGREED, RegisteredPgpKey.Source.SINGLE), random, signer,
        )
        if (gate is RecoveryChallengeGate.Result.Refused) return retry("vault_record:${gate.reason.wire}")
        when (lock()) {
            LockState.UNLOCKED -> Unit
            LockState.LOCKED -> return retry("passcode_not_provided")
            LockState.UNKNOWN -> return retry("not_ready")
        }
        // K gets the registered public armor, the same bytes the recovery path writes (the fingerprint matches by the gate, the bytes then do too).
        val verified = (gate as RecoveryChallengeGate.Result.Verified).key
        val existing = try { k.read(eoa, PgpMigrationPolicy.WORKSPACE) } catch (_: Exception) { return retry("k_unreadable") }
        if (existing != null) {
            val same = existing.optString("keyId").equals(verified.subkeyKeyId, ignoreCase = true) &&
                existing.optString("publicKeyArmor") == verified.publicArmor && existing.optString("privateKeyArmor") == verified.privateArmor
            val ok = same || runCatching { k.replaceRetainingOld(eoa, PgpMigrationPolicy.WORKSPACE,
                existing.optString("keyId"), verified.subkeyKeyId, verified.publicArmor, verified.privateArmor, nowSec) }.getOrDefault(false)
            return if (ok) Outcome(KpgpPolicy.Expect("keep_existing", emptyList(), emptyList(), "keep_existing"), "mirrored:vault_record")
                else retry("k_mirror_failed")
        }
        val expect = KpgpUpgrade.upgrade(k, eoa, record, userClick = false, nowSec = nowSec, registeredPublicArmor = verified.publicArmor)
        return Outcome(expect, if (expect.action == "pgp_migration_retry") "k_mirror_failed" else "mirrored:vault_record")
    }

    private fun mirror(k: AccountPgpK, eoa: String, key: VerifiedRecoveryKey, nowSec: Long): Outcome {
        val written = try {
            k.writeIfAbsent(eoa, PgpMigrationPolicy.WORKSPACE, key.subkeyKeyId, key.publicArmor, key.privateArmor, nowSec)
        } catch (_: Exception) {
            null
        }
        val ok = written == AccountPgpKWrite.WRITTEN ||
            (written == AccountPgpKWrite.EXISTS && runCatching {
                val existing = k.read(eoa, PgpMigrationPolicy.WORKSPACE) ?: return@runCatching false
                (existing.optString("keyId").equals(key.subkeyKeyId, ignoreCase = true) &&
                    existing.optString("publicKeyArmor") == key.publicArmor &&
                    existing.optString("privateKeyArmor") == key.privateArmor) ||
                    k.replaceRetainingOld(eoa, PgpMigrationPolicy.WORKSPACE, existing.optString("keyId"), key.subkeyKeyId,
                        key.publicArmor, key.privateArmor, nowSec)
            }.getOrDefault(false))
        val fromLegacy = key.origin == RecoveryChallengeGate.Origin.LEGACY_STORE
        val expect = if (ok && written == AccountPgpKWrite.EXISTS)
            KpgpPolicy.Expect("keep_existing", emptyList(), emptyList(), "keep_existing") else KpgpPolicy.decide(
            KpgpPolicy.Input(
                kind = "upgrade",
                kPgpExists = false,
                writeOk = ok,
                readbackOk = ok,
                lPresent = fromLegacy,
                lValid = fromLegacy,
                chainBackupPresent = !fromLegacy,
                chainVerify = !fromLegacy,
            ),
        )
        return Outcome(expect, if (ok) "recovered:${key.origin.wire}" else "k_mirror_failed")
    }
}
