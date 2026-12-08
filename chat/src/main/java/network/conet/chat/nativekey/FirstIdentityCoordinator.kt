package network.conet.chat.nativekey

import java.security.SecureRandom
import java.util.Base64
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import androidx.annotation.VisibleForTesting

/**
 * The first identity is on in every build (decision of 2026-12-02, 0.2.34): generation, registration, recovery and rotation run without a switch and
 * without a quiet period. The SDK keeps no kill switch; a regression is fixed by a new build.
 */
internal const val FIRST_IDENTITY: Boolean = true

/**
 * The label of the native OpenPGP key generation for a new account, on the confirmed-no-record branch only. It is a
 * log label, not a switch: the global flag [PgpMigrationPolicy.OPENPGP_APPROVED] stays false and nothing else generates a key.
 */
internal const val FIRST_IDENTITY_APPROVAL = "confirmed-no-record"

/** The kind of a pending key's metadata: a key generated for a first identity (no registration on the chain). */
internal const val PENDING_KIND_FIRST = "first"

/** The kind of a pending key's metadata: a key generated to replace a registration the device cannot recover (0.2.34 rotation). */
internal const val PENDING_KIND_ROTATE = "rotate"

internal data class RotationPermit(val target: PgpIdentity, val backupDigest: String)

/**
 * The route a first identity was registered on and read back: `identityPublic` gives the route armor only from a route that
 * was read back. The coordinator records the route key id here once the readback matched; the armor is the roster node's public key of that id.
 */
internal object FirstIdentityRegistered {
    @VisibleForTesting internal val routeOf = java.util.concurrent.ConcurrentHashMap<String, String>()

    fun record(eoa: String, routeKeyId: String) {
        routeOf[eoa.lowercase()] = routeKeyId
    }

    /** The public armor of the route [eoa] was registered on, from [roster] (route key id to armor); null when none was recorded or it is not in the roster. */
    fun routeArmor(eoa: String, roster: List<Pair<String, String>>): String? {
        val id = routeOf[eoa.lowercase()] ?: return null
        return roster.firstOrNull { it.first.equals(id, ignoreCase = true) }?.second?.takeIf { it.contains("BEGIN PGP PUBLIC KEY BLOCK") }
    }
}

/** The mailbox node the SDK registers the account on: one that AddressPGP and GuardianNodesInfoV6 both record, none, or a check that failed. */
internal sealed class RouteChoice {
    class Ok(val routeKeyId: String) : RouteChoice()
    object None : RouteChoice()
    object Unreadable : RouteChoice()
}

/**
 * Whether the material the account's key needs is available now. [LOCKED] is only "the passcode package is not provided" (a store v3 set the session has
 * no key for); [UNKNOWN] is a storage state that cannot be read. No UI lock or application lock is a state here, and none is read.
 */
internal enum class LockState { UNLOCKED, LOCKED, UNKNOWN }

/**
 * The first identity of an account (0.2.34). Order of the decision, each step read-only until it writes:
 *
 *  S0 local. An active key is reconciled with the same key. A pending key with metadata resumes; an incomplete slot is preserved.
 *  S1 chain. One read of AddressPGP on the one CoNET public node. Unknown retries. A registration goes to recovery. Trusted absence may generate
 *     only when no existing private-key source needs preservation; a readable orphan pending key is reused.
 *  S2 generate (only here, after S1 said not registered, or in [Mode.ROTATE] after S1 said registered and the recovery failed): the key is put in
 *     the pending slot (record, read back, marker) and its metadata is written last.
 *  S3 before submit: reread the chain and the bound rotation target. An unrelated key returns to recovery with pending preserved.
 *  S4 the registering marker, then the submission (one in flight per account).
 *  S5 read back (bounded poll) the key and the route.
 *  S6 activate (pending to active), mirror K, clear the marker and the pending key.
 *
 * The status events: see [statusOf] and [retryStatus] (the silence bound, two retries, identity_pending, the debounce).
 */
internal class FirstIdentityCoordinator(
    private val eoa: String,
    private val dev: PgpRestoreDevice,
    private val k: AccountPgpK,
    /** The authoritative read of the registered key (one node). */
    private val readKey: () -> RegisteredKeyRead,
    /** The chain identity (key and route) for the readback. */
    private val readIdentity: () -> ChainIdentityRead,
    /** True when an older build left a private key for this account in the SDK store, null when that cannot be read. */
    private val legacyKeyPresent: () -> Boolean?,
    /** A usable legacy private key with an explicit matching account owner. Null leaves an ambiguous legacy source untouched. */
    private val legacyArmor: () -> String? = { null },
    private val legacyPublicArmor: () -> String? = { null },
    /** The owner label of the legacy key (the account it names). Null when it has none. Only selects the candidate; never proof alone ([LegacyAdoptionProof]). */
    private val legacyCandidateEoa: () -> String? = { null },
    /** The account that passed the wallet gate in this run (the valid-phrase account). Null when it cannot be read now (unknown, retried). */
    private val legacyGateEoa: () -> String? = { null },
    private val generate: () -> NativePgpKeyGen.Generated = { NativePgpKeyGen.generate(eoa, SecureRandom()) },
    /** The mailbox node the SDK picks (read-only precheck done), memoized by the caller so one run uses one route. */
    private val chooseRoute: () -> RouteChoice,
    /** The account key (the wallet key or the store account's key); the caller zeroes nothing, the coordinator zeroes its copy. */
    private val eoaKey: () -> ByteArray?,
    private val bases: List<String>,
    private val poster: ChatRouteSubmit.Poster,
    private val sleep: (Long) -> Boolean = { Thread.sleep(it); true },
    private val pollDelaysMs: LongArray = RegistrationReadback.POLL_DELAYS_MS,
    private val nowMs: () -> Long = { System.currentTimeMillis() },
    private val newIdemKey: () -> String = { UUID.randomUUID().toString() },
    private val flightEnter: (String) -> Boolean = IdentityRegisterFlight::tryEnter,
    private val flightExit: (String) -> Unit = IdentityRegisterFlight::exit,
    private val log: (String) -> Unit = {},
    /** Status events (registering, registered, retry_later, identity_pending, failed), with their reason, attempt and retry delay. */
    private val emit: (FirstIdentityStatus) -> Unit = {},
    private val submitTimeoutMs: Int = 12_000,
    /** The lock of the account's key now. Checked before every generation, decision, submission and activation write. */
    private val lockState: () -> LockState = { LockState.UNLOCKED },
    /** What this run may do. [Mode.FULL] is the first-identity machine; [Mode.RECONCILE_ONLY] reconciles an active key only (no generation, no pending
     *  key, no K-only discard, no activation); [Mode.ROTATE] replaces a registration this device cannot recover (see [AutoRecovery.Outcome.definitive]). */
    private val mode: Mode = Mode.FULL,
    private val rotationPermit: RotationPermit? = null,
    private val readRotationPermit: () -> RotationPermit? = { null },
    private val recheckRecovery: () -> Boolean = { false },
    /** J782 registration-missing guard: true when the chain still holds a backup for this account. Read only when the registry shows no key. */
    private val chainBackupPresent: () -> Boolean = { false },
) {
    /**
     * [FULL]: every step below (S0 to S6). [RECONCILE_ONLY]: only an active key's registration is reconciled with the same key. [ROTATE]: the
     * registration a device cannot recover is replaced by a new key (S1 must show a registration; a missing one is the normal generation).
     */
    enum class Mode { FULL, RECONCILE_ONLY, ROTATE }

    sealed class Result(val code: String) {
        /** Not this coordinator's case: the vault already holds an active key, or the chain holds a registration (the recovery takes over). */
        class Recovery(code: String) : Result(code)
        class NotApplicable : Result("not_applicable")
        class RetryLater(val reason: String) : Result("retry_later:$reason")
        object Registered : Result("registered")
        object Conflict : Result("conflict")
        class Failed(val reason: String) : Result("failed:$reason")
    }

    private val account = eoa.lowercase()

    /** This run did first-identity work (a registering was sent, or a key was activated): only then does the run send `registered`. */
    private var announced = false

    /** This run replaces a registration the device could not recover: the `registered` carries the reason rotated. */
    private var rotated = false

    /** null when the account is unlocked; otherwise the retry answer (nothing may be generated, written or submitted). */
    private fun notUnlocked(): Result.RetryLater? = when (lockState()) {
        LockState.UNLOCKED -> null
        LockState.LOCKED -> Result.RetryLater("passcode_not_provided")
        LockState.UNKNOWN -> Result.RetryLater("not_ready")
    }

    fun run(): Result {
        val result = try {
            if (!flightEnter(account)) Result.RetryLater("busy") else try { runLocked() } finally { flightExit(account) }
        } catch (e: Exception) {
            Result.RetryLater("exception:" + e.javaClass.simpleName)
        }
        log(result.code)
        val status = when (result) {
            is Result.Registered -> {
                clearCounters(account)
                if (announced) FirstIdentityStatus("registered", if (rotated) "rotated" else null) else null
            }
            is Result.Conflict -> retryStatus(account, "recovery_required", nowMs())
            is Result.Failed -> if (result.reason == "chain_refused") FirstIdentityStatus("failed", "submit_4xx") else retryStatus(account, result.reason, nowMs())
            is Result.RetryLater -> retryStatus(account, result.reason, nowMs())
            else -> null
        }
        status?.let { publish(account, it, emit) }
        return result
    }

    private fun runLocked(): Result {
        if (mode == Mode.RECONCILE_ONLY) return runReconcileOnly()
        // ---- 0.2.34 performance: an account with no pending artifact is reconciled from the public snapshot (no StrongBox decrypt when it is valid).
        if (!pendingArtifactsPresent()) {
            activeIdentityFromSnapshot()?.let { return reconcileActive(it.fingerprint, it) }
            val read = dev.active.readOnce(wantArmor = false)
            PublicIdentitySnapshot.store(dev.active.account, read)
            when (val st = read.state) {
                is NativePgpVault.State.Ready -> return reconcileActive(st.fingerprint, read.identity ?: return Result.RetryLater("active_unreadable"))
                is NativePgpVault.State.Locked -> return Result.RetryLater("vault_locked")
                is NativePgpVault.State.NoKey -> Unit
            }
        }
        // ---- S0: the local state --------------------------------------------------------------------------------------------------------------
        val active = dev.active.state()
        val pendingState = dev.pending.state()
        if (active is NativePgpVault.State.Ready) {
            // An interrupted S6 (the active key is written, the cleanup is not): finish it. Anything else is the existing flows' case.
            val meta = try { dev.pendingMeta() } catch (_: Exception) { return Result.RetryLater("pending_meta_unreadable") }
            if (pendingState is NativePgpVault.State.Ready && meta != null && active.fingerprint.equals(pendingFingerprint(), ignoreCase = true)) {
                notUnlocked()?.let { return it }
                return finish(meta)
            }
            return reconcileActive(active.fingerprint)
        }
        if (active is NativePgpVault.State.Locked) return Result.RetryLater("vault_locked")
        // The pending slot. A usable key with its metadata resumes; an unusable one is judged against the chain before it is erased.
        var dead: String? = null
        when (pendingState) {
            is NativePgpVault.State.Locked -> {
                if (pendingState.reason == "unreadable") {
                    // Possibly transient: counted across starts, and dead only when the wrapping key is confirmed gone (0.2.34).
                    val runs = dev.pendingUnreadableRuns() + 1
                    dev.setPendingUnreadableRuns(runs)
                    if (runs < UNREADABLE_RUNS_BEFORE_DEAD || dev.wrapKeyPresent() != false) return Result.RetryLater("local_key_unreadable")
                }
                dead = pendingState.reason
            }
            is NativePgpVault.State.Ready -> {
                dev.clearPendingUnreadableRuns()
                // A pending key without its metadata is an orphan (a failed erase, or a crash before the metadata): never submitted, judged at S1.
                val meta = try { dev.pendingMeta() } catch (_: Exception) { return Result.RetryLater("pending_meta_unreadable") }
                if (meta != null) {
                    if (dev.pendingDisabled()) return Result.RetryLater("pending_disabled")
                    return submitFlow(meta, resume = true)
                }
                dead = "orphan"
            }
            is NativePgpVault.State.NoKey -> dev.clearPendingUnreadableRuns()
        }

        // ---- S1: the authoritative chain read (one node) --------------------------------------------------------------------------------------
        val kOnly = try { k.existsFor(account, PgpMigrationPolicy.WORKSPACE) } catch (_: Exception) { return Result.RetryLater("k_unreadable") }
        val chain = readKey()
        if (chain is RegisteredKeyRead.Unknown) return Result.RetryLater(if (dead != null) "dead_slot_chain_unknown" else "chain_unreadable")
        if (chain is RegisteredKeyRead.Present && mode != Mode.ROTATE) return Result.Recovery("registered")
        // J782 (iOS ca41b50 isRegistered + backup): a backup with no registration is a registration_missing. Nothing is generated, written or
        // submitted; the run waits and the next run decides again. A failing backup read counts as present (fail closed).
        if (chain is RegisteredKeyRead.Absent && (try { chainBackupPresent() } catch (_: Exception) { true })) return Result.RetryLater("registration_missing")
        // A readable private key is never erased merely because its metadata is missing or the registry is absent.
        if (dead != null && dead != "orphan") return Result.RetryLater("local_key_unreadable")
        val rotating = chain is RegisteredKeyRead.Present
        if (rotating) {
            val permit = rotationPermit ?: return Result.RetryLater("rotation_unbound")
            val current = readRotationPermit() ?: return Result.RetryLater("chain_unreadable")
            val registered = (chain as RegisteredKeyRead.Present).key
            if (permit != current || !permit.target.fingerprint.equals(registered.fingerprint, ignoreCase = true) ||
                !permit.target.subkeyKeyId.equals(registered.subkeyKeyId, ignoreCase = true) || !recheckRecovery())
                return Result.Recovery("recovery_recheck")
        }
        notUnlocked()?.let { return it }
        val trustedK = if (kOnly && !rotating) when (val candidate = k.candidateForFirstIdentity(account, PgpMigrationPolicy.WORKSPACE)) {
            is AccountPgpK.ImportCandidate.Valid -> candidate.armor
            is AccountPgpK.ImportCandidate.InvalidRetained -> null // keep the original encrypted item and its retained copy.
            is AccountPgpK.ImportCandidate.Unknown -> return Result.RetryLater("k_import_unconfirmed")
        } else null
        val trustedLegacy = if (!rotating) {
            // An older build's key in the SDK store is adopted only when the three proofs pass. A refusal (including a run with no gate
            // account) takes nothing from it and the identity is generated; the legacy copy stays in its store. An unknown verdict or an
            // unreadable legacy key waits (RetryLater) and generates nothing.
            when (legacyKeyPresent()) {
                null -> return Result.RetryLater("legacy_unreadable")
                true -> {
                    val armor = legacyArmor() ?: return Result.RetryLater("legacy_key_present")
                    // R3 (2026-12-08): the three proofs run before any write; a label alone is not proof. A refusal adopts nothing and writes nothing
                    // from the legacy key, and the original copy stays in its store.
                    val onChain = (chain as? RegisteredKeyRead.Present)?.key?.fingerprint
                    when (val verdict = LegacyAdoptionProof.verify(armor, legacyPublicArmor(), legacyCandidateEoa(), legacyGateEoa(), eoa, onChain)) {
                        is LegacyAdoptionProof.Verdict.Adopt -> verdict.armor
                        is LegacyAdoptionProof.Verdict.Refuse -> null
                        is LegacyAdoptionProof.Verdict.Unknown -> return Result.RetryLater("legacy_key_unconfirmed")
                    }
                }
                false -> null
            }
        } else null
        val route = when (val chosen = chooseRoute()) {
            is RouteChoice.Ok -> chosen.routeKeyId
            is RouteChoice.None -> return Result.RetryLater("no_route")
            is RouteChoice.Unreadable -> return Result.RetryLater("route_check_failed")
        }

        if (dead == "orphan") {
            if (dev.pendingDisabled()) return Result.RetryLater("pending_disabled")
            val identity = pendingIdentity() ?: return Result.RetryLater("pending_unreadable")
            val permit = if (rotating) rotationPermit else null
            val meta = PendingMeta(newIdemKey(), 0L, if (rotating) PENDING_KIND_ROTATE else PENDING_KIND_FIRST, version = 2,
                oldFingerprint = permit?.target?.fingerprint, oldSubkeyKeyId = permit?.target?.subkeyKeyId,
                backupDigest = permit?.backupDigest,
                newFingerprint = identity.fingerprint, newSubkeyKeyId = identity.subkeyKeyId, routeKeyId = route)
            try {
                dev.writePendingMeta(meta)
                if (dev.pendingMeta() != meta) return Result.RetryLater("pending_meta_write_failed")
            } catch (_: Exception) { return Result.RetryLater("pending_meta_write_failed") }
            return submitFlow(meta, resume = true)
        }

        // ---- S2: generate (only here) --------------------------------------------------------------------------------------------------------
        notUnlocked()?.let { return it }
        val armor = trustedK ?: trustedLegacy ?: generate().privateArmor
        if (trustedK == null && trustedLegacy == null) log("generate approval=$FIRST_IDENTITY_APPROVAL" + if (rotating) " rotate" else "")
        val put = dev.pending.put(account, armor, "")
        if (put != NativePgpVault.Put.OK) return Result.RetryLater("pending_put_" + put.code)
        val identity = pendingIdentity() ?: return Result.RetryLater("pending_unreadable")
        val permit = rotationPermit
        val newMeta = PendingMeta(newIdemKey(), 0L, if (rotating) PENDING_KIND_ROTATE else PENDING_KIND_FIRST,
            version = 2, oldFingerprint = if (rotating) permit?.target?.fingerprint else null,
            oldSubkeyKeyId = if (rotating) permit?.target?.subkeyKeyId else null,
            backupDigest = if (rotating) permit?.backupDigest else null,
            newFingerprint = identity.fingerprint, newSubkeyKeyId = identity.subkeyKeyId, routeKeyId = route)
        try {
            dev.writePendingMeta(newMeta)
        } catch (_: Exception) {
            return Result.RetryLater("pending_meta_write_failed")
        }
        if (rotating) log("rotate: the chain holds a registration that cannot be recovered; a new key replaces it")
        return submitFlow(newMeta, resume = false)
    }

    /** True when any pending artifact is on disk (a record, its metadata, the unreadable count, or a registering marker): that account takes the full path. */
    private fun pendingArtifactsPresent(): Boolean = try {
        dev.pending.hasRecord() || dev.pendingMetaPresent() || dev.registeringMarked() || dev.pendingUnreadableRuns() > 0
    } catch (_: Exception) {
        true
    }

    /**
     * The default build's whole run: read the active slot and reconcile its key, or do nothing. The slot was opened twice
     * for this (`state()`, then `identity()`: two StrongBox decrypts, ~4 s each on the S25). Now: the public identity snapshot when it has a valid entry
     * (the record and marker files still have the signature they had when it was read: no decrypt at all), else ONE read ([NativePgpVault.readOnce]),
     * which also fills the snapshot. A snapshot entry without both the fingerprint and the key id, or one that does not say READY, is not used. Only
     * public values are taken from it; signing a registration (a missing route) still opens the key, as before.
     */
    private fun runReconcileOnly(): Result {
        activeIdentityFromSnapshot()?.let { return reconcileActive(it.fingerprint, it) }
        val read = dev.active.readOnce(wantArmor = false)
        PublicIdentitySnapshot.store(dev.active.account, read)
        val state = read.state
        if (state !is NativePgpVault.State.Ready) return Result.NotApplicable()
        val identity = read.identity ?: return Result.RetryLater("active_unreadable")
        return reconcileActive(state.fingerprint, identity)
    }

    /** The active key's identity from a valid READY snapshot entry that holds both the fingerprint and the key id; null otherwise (never a decrypt). */
    private fun activeIdentityFromSnapshot(): PgpIdentity? {
        val signature = dev.active.fileSignature() ?: return null
        val hit = PublicIdentitySnapshot.lookup(dev.active.account, signature) as? PublicIdentitySnapshot.Lookup.Hit ?: return null
        val facts = hit.facts
        if (facts.kind != PublicIdentitySnapshot.Kind.READY) return null
        val fingerprint = facts.fingerprint?.takeIf { it.isNotEmpty() } ?: return null
        val keyId = facts.keyId?.takeIf { it.isNotEmpty() } ?: return null
        return PgpIdentity(fingerprint, keyId)
    }

    /**
     * S0 for an active key: the same key's registration is reconciled, never replaced. Done = our key and a route on the chain (no event: nothing was
     * done). A missing route or no record submits this key once; another key is a conflict (nothing written). The lock is checked before the decision
     * and before the submission.
     */
    private fun reconcileActive(activeFingerprint: String, known: PgpIdentity? = null): Result {
        val identity = known ?: (try { dev.active.identity() } catch (_: Exception) { null }) ?: return Result.RetryLater("active_unreadable")
        if (!identity.fingerprint.equals(activeFingerprint, ignoreCase = true)) return Result.RetryLater("active_unreadable")
        notUnlocked()?.let { return it }
        val read = readIdentity()
        var route: String? = null
        when (read) {
            is ChainIdentityRead.Unknown -> return Result.RetryLater("chain_unreadable")
            is ChainIdentityRead.Absent -> Unit
            is ChainIdentityRead.Present -> {
                val v = read.view
                if (!v.fingerprint.equals(identity.fingerprint, ignoreCase = true) || !v.subkeyKeyId.equals(identity.subkeyKeyId, ignoreCase = true)) {
                    // Another key is registered: nothing is written from here (the page or the recovery decides).
                    return Result.Conflict
                }
                if (!v.routeKeyId.isNullOrBlank()) {
                    FirstIdentityRegistered.record(account, v.routeKeyId)
                    return Result.Registered
                }
                route = null
            }
        }
        val persisted = try { dev.reconcileRoute(identity) } catch (_: Exception) { return Result.RetryLater("route_unreadable") }
        val routeKeyId = route ?: persisted ?: when (val c = chooseRoute()) {
            is RouteChoice.Ok -> c.routeKeyId
            is RouteChoice.None -> return Result.RetryLater("no_route")
            is RouteChoice.Unreadable -> return Result.RetryLater("route_check_failed")
        }
        if (persisted == null) try { dev.writeReconcileRoute(identity, routeKeyId) } catch (_: Exception) {
            return Result.RetryLater("route_write_failed")
        }
        val expected = RegistrationReadback.Expected(identity.fingerprint, identity.subkeyKeyId, routeKeyId)
        notUnlocked()?.let { return it }
        run {
            announce(null)
            val key = eoaKey() ?: return Result.RetryLater("account_key_unavailable")
            val outcome = try {
                submit(key, identity, routeKeyId, expected, dev.active)
            } finally {
                key.fill(0)
            }
            return when (outcome) {
                is ChatRouteSubmit.Outcome.Submitted -> { FirstIdentityRegistered.record(account, routeKeyId); Result.Registered }
                is ChatRouteSubmit.Outcome.Conflict -> Result.Conflict
                is ChatRouteSubmit.Outcome.UnverifiedSubmit -> Result.RetryLater("not_confirmed_in_window")
                is ChatRouteSubmit.Outcome.NetworkUnavailable -> Result.RetryLater("network_unavailable")
                is ChatRouteSubmit.Outcome.Refused -> if (outcome.definitive) Result.Failed(outcome.code) else Result.RetryLater(outcome.code)
            }
        }
    }

    private fun pendingFingerprint(): String? = try {
        (dev.pending.state() as? NativePgpVault.State.Ready)?.fingerprint
    } catch (_: Exception) {
        null
    }

    /** The registering status: this run has begun a registration, so a `registered` after it is this run's. */
    private fun announce(reason: String?) {
        announced = true
        emit(FirstIdentityStatus("registering", reason))
    }

    // ---- S3 to S5 ----------------------------------------------------------------------------------------------------------------------------
    private fun submitFlow(meta: PendingMeta, resume: Boolean): Result {
        notUnlocked()?.let { return it }
        val pendingIdentity = pendingIdentity() ?: return Result.RetryLater("pending_unreadable")
        if (meta.version >= 2 && (meta.newFingerprint != pendingIdentity.fingerprint || meta.newSubkeyKeyId != pendingIdentity.subkeyKeyId))
            return Result.RetryLater("pending_meta_mismatch")
        val routeKeyId = meta.routeKeyId ?: when (val c = chooseRoute()) {
            is RouteChoice.Ok -> c.routeKeyId
            is RouteChoice.None -> return Result.RetryLater("no_route")
            is RouteChoice.Unreadable -> return Result.RetryLater("route_check_failed")
        }
        val rotating = meta.kind == PENDING_KIND_ROTATE
        if (rotating && (meta.version < 2 || meta.oldFingerprint == null || meta.oldSubkeyKeyId == null || meta.backupDigest == null))
            return Result.RetryLater("rotation_unbound")
        val durableMeta = if (meta.routeKeyId == null) meta.copy(routeKeyId = routeKeyId) else meta
        if (durableMeta != meta) try { dev.writePendingMeta(durableMeta) } catch (_: Exception) {
            return Result.RetryLater("pending_meta_write_failed")
        }
        val expected = RegistrationReadback.Expected(pendingIdentity.fingerprint, pendingIdentity.subkeyKeyId, routeKeyId,
            if (rotating) meta.oldFingerprint else null, if (rotating) meta.oldSubkeyKeyId else null)
        if (rotating && !rotationStillAuthorized(durableMeta)) return Result.Recovery("rotation_target_changed")
        // S3: read again before signing.
        when (RegistrationReadback.verdict(expected, readIdentity())) {
            ChainState.UNKNOWN -> return Result.RetryLater("chain_unreadable")
            ChainState.CONFLICT -> return conflict()
            ChainState.MATCH -> { FirstIdentityRegistered.record(account, routeKeyId); return activate(durableMeta) }
            ChainState.ABSENT -> Unit
        }
        // The reads took time: the lock is checked again before the marker and the submission.
        notUnlocked()?.let { return it }
        run {
            // S4: the registering marker is written before the submission and cleared only after the active key is written.
            runCatching { dev.markRegistering(null); check(dev.registeringMarked()) }.onFailure { return Result.RetryLater("marker_write_failed") }
            val intent = durableMeta.copy(phase = "intent")
            try { dev.writePendingMeta(intent) } catch (_: Exception) { return Result.RetryLater("submit_intent_write_failed") }
            if (rotating && !rotationStillAuthorized(intent)) return Result.Recovery("rotation_target_changed")
            when (RegistrationReadback.verdict(expected, readIdentity())) {
                ChainState.UNKNOWN -> return Result.RetryLater("chain_unreadable")
                ChainState.CONFLICT -> return conflict()
                ChainState.MATCH -> return activate(intent)
                ChainState.ABSENT -> Unit
            }
            // A key generated in this run follows a confirmed no-record read; a resumed key does not say so, and neither does a rotation.
            announce(if (resume || rotating) null else "no_record_confirmed")
            val key = eoaKey() ?: return Result.RetryLater("account_key_unavailable")
            val outcome = try {
                submit(key, pendingIdentity, routeKeyId, expected, beforeAttempt = { !rotating || rotationStillAuthorized(intent) })
            } finally {
                key.fill(0)
            }
            return when (outcome) {
                is ChatRouteSubmit.Outcome.Submitted -> { FirstIdentityRegistered.record(account, routeKeyId); activate(intent) }
                is ChatRouteSubmit.Outcome.Conflict -> conflict()
                is ChatRouteSubmit.Outcome.UnverifiedSubmit -> Result.RetryLater("not_confirmed_in_window")
                is ChatRouteSubmit.Outcome.NetworkUnavailable -> Result.RetryLater("network_unavailable")
                is ChatRouteSubmit.Outcome.Refused -> if (outcome.definitive) Result.Failed(outcome.code) else Result.RetryLater(outcome.code)
            }
        }
    }

    private fun rotationStillAuthorized(meta: PendingMeta): Boolean {
        val permit = readRotationPermit() ?: return false
        return permit.target.fingerprint.equals(meta.oldFingerprint, ignoreCase = true) &&
            permit.target.subkeyKeyId.equals(meta.oldSubkeyKeyId, ignoreCase = true) &&
            permit.backupDigest == meta.backupDigest && recheckRecovery()
    }

    private fun pendingIdentity(): PgpIdentity? {
        val bytes = dev.pending.armorForMove() ?: return null
        return try {
            NativePgpKeyGen.publicArmorOf(String(bytes, Charsets.UTF_8))?.let { PgpPublicIdentity.parse(it) }
        } finally {
            bytes.fill(0)
        }
    }

    private fun submit(
        accountKey: ByteArray,
        identity: PgpIdentity,
        routeKeyId: String,
        expected: RegistrationReadback.Expected,
        vault: NativePgpVault = dev.pending,
        beforeAttempt: () -> Boolean = { true },
    ): ChatRouteSubmit.Outcome {
        val armor = vault.armorForMove() ?: return ChatRouteSubmit.Outcome.Refused("no_pgp_key")
        val publicArmor = try {
            NativePgpKeyGen.publicArmorOf(String(armor, Charsets.UTF_8))
        } catch (_: Exception) {
            null
        }
        if (publicArmor == null) {
            armor.fill(0)
            return ChatRouteSubmit.Outcome.Refused("no_pgp_key")
        }
        val request = ChatRouteRegister.Request(
            identity.subkeyKeyId,
            Base64.getEncoder().encodeToString(publicArmor.toByteArray(Charsets.UTF_8)),
            routeKeyId,
        )
        val random = SecureRandom()
        return try {
            ChatRouteSubmit.submit(
                bases = bases,
                bodyFor = { _ ->
                    if (!beforeAttempt()) null else {
                    val nonce = "0x" + ByteArray(16).also { random.nextBytes(it) }.joinToString("") { "%02x".format(it.toInt() and 0xFF) }
                    val iv = ByteArray(12).also { random.nextBytes(it) }
                    when (val built = ChatRouteRegister.build(request, account, accountKey, armor, nowMs(), nonce, iv)) {
                        is ChatRouteRegister.Built.Ok -> ChatRouteSubmit.bodyOf(built)
                        is ChatRouteRegister.Built.Refused -> null
                    }
                    }
                },
                poster = poster,
                chain = RegistrationReadback.check(expected, readIdentity, sleep, pollDelaysMs),
                timeoutMs = submitTimeoutMs,
                pause = { sleep(it) },
            )
        } finally {
            armor.fill(0)
        }
    }

    private fun conflict(): Result {
        // A pending private key may have been used before this process; keep it until a verified replacement has a durable copy.
        return Result.Recovery("registered_elsewhere")
    }

    // ---- S6 --------------------------------------------------------------------------------------------------------------------------------------
    private fun activate(meta: PendingMeta): Result {
        notUnlocked()?.let { return it }
        val armorBytes = dev.pending.pendingArmorForActivation() ?: return Result.RetryLater("pending_unreadable")
        val armor = try {
            String(armorBytes, Charsets.UTF_8)
        } finally {
            armorBytes.fill(0)
        }
        val put = dev.active.put(account, armor, "")
        val pendingId = pendingIdentity() ?: return Result.RetryLater("pending_unreadable")
        val activeRead = dev.active.readOnce(wantArmor = true)
        val holds = (put == NativePgpVault.Put.OK || put == NativePgpVault.Put.EXISTS) &&
            activeRead.state is NativePgpVault.State.Ready && activeRead.identity?.sameAs(pendingId) == true &&
            activeRead.armor?.let { bytes -> try { String(bytes, Charsets.UTF_8) == armor } finally { bytes.fill(0) } } == true
        if (!holds) return Result.RetryLater("activate_failed")
        return finish(meta)
    }

    /** The active key is written: mirror K (a failure keeps the pending key and retries only this), then clear the marker and the pending key. */
    private fun finish(meta: PendingMeta): Result {
        notUnlocked()?.let { return it }
        val armorBytes = dev.pending.armorForMove() ?: return Result.RetryLater("pending_unreadable")
        val armor = try { String(armorBytes, Charsets.UTF_8) } finally { armorBytes.fill(0) }
        val publicArmor = NativePgpKeyGen.publicArmorOf(armor) ?: return Result.RetryLater("pending_unreadable")
        val identity = PgpPublicIdentity.parse(publicArmor) ?: return Result.RetryLater("pending_unreadable")
        val chain = readIdentity()
        val view = (chain as? ChainIdentityRead.Present)?.view
            ?: return Result.RetryLater("chain_unreadable")
        if (!view.fingerprint.equals(identity.fingerprint, ignoreCase = true) ||
            !view.subkeyKeyId.equals(identity.subkeyKeyId, ignoreCase = true)) return Result.Recovery("registration_changed")
        val confirmedRoute = view.routeKeyId?.takeIf { it.isNotBlank() } ?: return Result.RetryLater("route_unconfirmed")
        if (meta.routeKeyId != null && !confirmedRoute.equals(meta.routeKeyId, ignoreCase = true))
            return Result.RetryLater("route_unconfirmed")
        FirstIdentityRegistered.record(account, confirmedRoute)
        val existing = try { k.read(account, PgpMigrationPolicy.WORKSPACE) } catch (_: Exception) { null }
        val mirrorOk = try {
            if (existing == null && !k.existsFor(account, PgpMigrationPolicy.WORKSPACE))
                k.writeIfAbsent(account, PgpMigrationPolicy.WORKSPACE, identity.subkeyKeyId, publicArmor, armor, nowMs() / 1000L) == AccountPgpKWrite.WRITTEN
            else if (existing == null)
                k.replaceRetainingInvalid(account, PgpMigrationPolicy.WORKSPACE, identity.subkeyKeyId, publicArmor, armor, nowMs() / 1000L)
            else if (existing.optString("keyId").equals(identity.subkeyKeyId, ignoreCase = true) &&
                existing.optString("publicKeyArmor") == publicArmor && existing.optString("privateKeyArmor") == armor) true
            else k.replaceRetainingOld(account, PgpMigrationPolicy.WORKSPACE, existing.optString("keyId"), identity.subkeyKeyId,
                publicArmor, armor, nowMs() / 1000L) ||
                k.replaceRetainingInvalid(account, PgpMigrationPolicy.WORKSPACE, identity.subkeyKeyId, publicArmor, armor, nowMs() / 1000L)
        } catch (_: Exception) { false }
        if (!mirrorOk) return Result.RetryLater("k_mirror_failed")
        val back = try { k.read(account, PgpMigrationPolicy.WORKSPACE) } catch (_: Exception) { null }
        if (back?.optString("keyId") != identity.subkeyKeyId || back.optString("privateKeyArmor") != armor)
            return Result.RetryLater("k_mirror_failed")
        try { dev.setCompletedIdem(meta.idemKey); dev.clearRegisteringChecked() } catch (_: Exception) {
            return Result.RetryLater("cleanup_failed")
        }
        if (!dev.clearPending()) return Result.RetryLater("pending_clear_failed")
        announced = true
        if (meta.kind == PENDING_KIND_ROTATE) rotated = true
        return Result.Registered
    }

    companion object {
        /** After this many windows without a readback the status is identity_pending instead of retry_later. */
        const val IDENTITY_PENDING_AFTER = 3

        /** A silent wait (a passcode not provided, not ready, busy) sends nothing for this long, then one identity_pending (0.2.34: no quiet period). */
        const val SILENT_PENDING_AFTER_MS = 4 * 60_000L

        /** An unreadable pending slot is dead only after this many runs in a row, and only on a confirmed absence of its wrapping key (0.2.34). */
        const val UNREADABLE_RUNS_BEFORE_DEAD = 3

        /** The reasons that are a silent wait: nothing is sent for them until [SILENT_PENDING_AFTER_MS]. */
        private val SILENT_REASONS = setOf("passcode_not_provided", "not_ready", "busy", "vault_locked")

        @VisibleForTesting internal val attempts = ConcurrentHashMap<String, Int>()
        @VisibleForTesting internal val silentSince = ConcurrentHashMap<String, Long>()

        /** Accounts that have had their identity_pending: no retry_later follows until the registration completes (debounce). */
        @VisibleForTesting internal val pendingSent: MutableSet<String> = ConcurrentHashMap.newKeySet()

        /** Reports a retry that happened outside the coordinator (the recovery path of the module), with the same bounds. */
        internal fun reportRetry(eoa: String, reason: String, nowMs: Long, emit: (FirstIdentityStatus) -> Unit) {
            val account = eoa.lowercase()
            retryStatus(account, reason, nowMs)?.let { publish(account, it, emit) }
        }

        /**
         * The status of a retry with [reason]. A silent reason sends nothing, then one identity_pending after [SILENT_PENDING_AFTER_MS]. A counting
         * reason sends retry_later for the first [IDENTITY_PENDING_AFTER] - 1 windows (with its attempt and delay), then identity_pending. After an
         * identity_pending nothing is sent for the account (debounce).
         */
        private fun retryStatus(account: String, reason: String, nowMs: Long): FirstIdentityStatus? {
            if (reason in SILENT_REASONS) {
                val since = silentSince.putIfAbsent(account, nowMs) ?: nowMs
                return if (nowMs - since >= SILENT_PENDING_AFTER_MS && account !in pendingSent) {
                    FirstIdentityStatus("identity_pending", "awaiting_unlock")
                } else {
                    null
                }
            }
            silentSince.remove(account)
            if (account in pendingSent) return null
            val n = attempts.merge(account, 1) { a, b -> a + b } ?: 1
            val why = eventReasonOf(reason)
            return if (n >= IDENTITY_PENDING_AFTER) {
                FirstIdentityStatus("identity_pending", why, n)
            } else {
                FirstIdentityStatus("retry_later", why, n, KpgpUpgradeTrigger.delayMs(n))
            }
        }

        /** The event reason of a retry code (null: none is sent with it). */
        private fun eventReasonOf(code: String): String? = when (code) {
            "not_confirmed_in_window" -> "readback_timeout"
            "chain_unreadable", "route_check_failed" -> "read_unavailable"
            "network_unavailable" -> "submit_5xx"
            "dead_slot_chain_unknown" -> "local_key_missing"
            "local_key_unreadable" -> "local_key_unreadable"
            "recovery_required" -> "recovery_required"
            else -> null
        }

        private fun publish(account: String, status: FirstIdentityStatus, emit: (FirstIdentityStatus) -> Unit) {
            if (status.state == "identity_pending") pendingSent.add(account)
            emit(status)
        }

        private fun clearCounters(account: String) {
            attempts.remove(account)
            silentSince.remove(account)
            pendingSent.remove(account)
        }
    }
}
