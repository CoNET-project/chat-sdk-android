package network.conet.chat.nativekey

import org.json.JSONObject

/**
 * The test-side machine (D481 续 sdk3, S2b, plan A): the same constructor and public entry points as [PgpRestoreMachine], with the nine
 * restore counters kept by [PgpRestoreCounterModel] instead of the machine. Every chain write and every key generation passes through this
 * wrapper, and every step is observed by the vault slot kinds before and after it. The model reads the machine's answers, never its state.
 */
internal class PgpRestoreObservedMachine(
    chain: PgpRestoreChain,
    wallet: PgpRestoreWallet,
    keys: PgpRestoreKeys,
    /** The IV of a new backup, as for [PgpRestoreMachine]. */
    ivFor: (PgpIdentity) -> ByteArray,
    devices: Map<String, PgpRestoreDevice>,
    absence: RegisteringAbsenceRule = NO_ABSENCE_CONFIRMATION,
    shippedArmor: () -> String? = { null },
    recoveryGate: PageRecoveryGate? = null,
) {
    /** The counters of this machine, derived from what the run shows. */
    val model = PgpRestoreCounterModel()

    /** True while [externalWrite] runs: the write is another client's, so the model does not count it as the machine's. */
    private var externalWriting = false

    /** The devices whose crash flag is set. The machine no longer keeps the flag; the harness snapshot reads it from here. */
    private val crashedDevices = mutableSetOf<String>()

    /** True while a commit with crashAt = after_write runs (see [commitStep]). */
    private var crashArmed = false

    /** The identity the armed commit wrote, until the readback that follows the write. */
    private var writtenThisCall: PgpIdentity? = null

    /** The crash flag of [devId]. */
    fun crashed(devId: String): Boolean = devId in crashedDevices

    /** The test-side crash: the device's UI is reset and its flag set, as the machine did when it crashed. */
    private fun crash(devId: String) {
        crashedDevices += devId
        devices.getValue(devId).ui = PgpRestoreUi()
    }

    /** Thrown from the observed readback after the armed write. An Error, so no catch of the machine (catch Exception) takes it. */
    private class SimulatedCrash : Error("simulated crash after the write readback")

    private val observedChain: PgpRestoreChain = ObservedChain(chain)

    private val observedKeys: PgpRestoreKeys = object : PgpRestoreKeys {
        override fun newKey(deviceId: String): PgpNewKey {
            model.onKeygen()
            return keys.newKey(deviceId)
        }
    }

    private val inner = PgpRestoreMachine(observedChain, wallet, observedKeys, ivFor, devices, absence, shippedArmor, recoveryGate)

    val devices: Map<String, PgpRestoreDevice> = inner.devices

    /** The chain as the machine sees it: reads pass through; a write made by the machine is counted by the model. */
    private inner class ObservedChain(private val target: PgpRestoreChain) : PgpRestoreChain {
        override fun chainReadable(): Boolean = target.chainReadable()
        override fun backupReadable(): Boolean = target.backupReadable()
        override fun version(): Long = target.version()
        override fun identity(): PgpIdentity? = target.identity()
        override fun reread(): PgpRestoreChain {
            val read = target.reread()
            // The readback that follows the armed write. It throws only when the readback holds the written identity: the point where the
            // machine goes on to crash after its readback check. A readback that does not hold it returns normally (readback_failed stays).
            val wrote = writtenThisCall
            writtenThisCall = null
            if (crashArmed && wrote != null && (read.identityRead() as? IdentityRead.Present)?.identity?.sameAs(wrote) == true) {
                throw SimulatedCrash()
            }
            return ObservedChain(read)
        }
        override fun identityRead(): IdentityRead = target.identityRead()
        override fun registeredKey(): RegisteredKeyRead = target.registeredKey()
        override fun registeredKeyFailure(): String? = target.registeredKeyFailure()
        override fun backupText(): String = target.backupText()
        override fun headBlock(): Long? = target.headBlock()

        override fun write(identity: PgpIdentity, backupText: String) {
            // A write onto a chain that held a record is a replacement; the record is read before the write, as the model's rule needs.
            val priorHeld = runCatching { target.identity() != null || target.backupText().isNotEmpty() }.getOrDefault(false)
            target.write(identity, backupText)
            if (crashArmed) writtenThisCall = identity
            if (!externalWriting) model.onMachineWrite(priorHeld)
        }
    }

    private fun kindOf(read: () -> NativePgpVault.State): String = try {
        when (read()) {
            is NativePgpVault.State.NoKey -> "NoKey"
            is NativePgpVault.State.Ready -> "Ready"
            is NativePgpVault.State.Locked -> "Locked"
        }
    } catch (e: Exception) {
        "Error"
    }

    /** The slot kinds of every device. Reads only. */
    private fun slots(): Map<String, PgpRestoreCounterModel.Slots> = devices.mapValues { (_, d) ->
        PgpRestoreCounterModel.Slots(kindOf { d.active.state() }, kindOf { d.old.state() }, kindOf { d.pending.state() })
    }

    /** Runs one machine step, then gives the model its answer and the slots before and after. */
    private inline fun observed(op: String, devId: String?, run: () -> PgpRestoreMachine.Step): PgpRestoreMachine.Step {
        val before = slots()
        val step = run()
        model.applyStep(op, devId, step.result, step.code, before, slots())
        return step
    }

    fun evaluate(devId: String): PgpRestoreMachine.Step = observed("evaluate", devId) { inner.evaluate(devId) }

    fun restore(devId: String, crashAt: String? = null): PgpRestoreMachine.Step = observed("restore", devId) {
        val step = inner.restore(devId)
        // after_store: the active slot holds the identity after an ok restore; the crash comes after the store.
        if (crashAt == "after_store" && step.result == "ok" && devices.getValue(devId).active.identity() != null) {
            crash(devId)
            PgpRestoreMachine.Step("crashed")
        } else {
            step
        }
    }

    fun tapEntry(devId: String): PgpRestoreMachine.Step = observed("tapEntry", devId) { inner.tapEntry(devId) }

    fun cancelOrTimeout(devId: String, timeout: Boolean): PgpRestoreMachine.Step =
        observed("cancelOrTimeout", devId) { inner.cancelOrTimeout(devId, timeout) }

    fun keygen(
        devId: String,
        idemKey: String,
        nativeConfirmed: Boolean,
        confirmSource: String = "native",
        crashAt: String? = null,
    ): PgpRestoreMachine.Step = observed("keygen", devId) {
        val step = inner.keygen(devId, idemKey, nativeConfirmed, confirmSource)
        // after_keygen: the machine answers ok only after its pending write, so the crash comes after the pending key is stored.
        if (crashAt == "after_keygen" && step.result == "ok") {
            crash(devId)
            PgpRestoreMachine.Step("crashed")
        } else {
            step
        }
    }

    fun commit(devId: String, crashAt: String? = null, writeRevert: Boolean = false): PgpRestoreMachine.Step =
        observed("commit", devId) { commitStep(devId, crashAt, writeRevert) }

    /**
     * One commit with the test-side branches: writeRevert (the write_reverted answer after the checks and before any write) and after_write (the
     * crash after the write's readback). Otherwise the machine's answer stands.
     */
    private fun commitStep(devId: String, crashAt: String?, writeRevert: Boolean): PgpRestoreMachine.Step {
        if (writeRevert) {
            inner.commitChecks(devId)?.let { return it }
            val dev = devices.getValue(devId)
            dev.ui = dev.ui.copy(code = "write_reverted")
            return PgpRestoreMachine.Step("rejected", code = "write_reverted")
        }
        val armed = crashAt == "after_write"
        crashArmed = armed
        writtenThisCall = null
        try {
            val step = try {
                inner.commit(devId)
            } catch (e: SimulatedCrash) {
                crash(devId)
                return PgpRestoreMachine.Step("crashed")
            }
            // After its write phase the machine answers crashed whatever the write's result; the write phase answers only ok or undetermined.
            return if (armed && (step.result == "ok" || step.result == "undetermined")) PgpRestoreMachine.Step("crashed") else step
        } finally {
            crashArmed = false
            writtenThisCall = null
        }
    }

    /** The machine's retry answers through its commit branch, so the model reads it as a commit (its cas-conflict discard rule is the commit's). */
    fun retryWrite(devId: String): PgpRestoreMachine.Step = observed("commit", devId) { inner.retryWrite(devId) }

    fun chainIdentityRead(): IdentityRead = inner.chainIdentityRead()

    fun registerDirect(identity: PgpIdentity, backupText: String, expectedVersion: Long, nativeConfirmed: Boolean): PgpRestoreMachine.Step =
        observed("registerDirect", null) { inner.registerDirect(identity, backupText, expectedVersion, nativeConfirmed) }

    /**
     * A write by another client. It is not a step of a device: the write goes through the observed chain without being counted as the
     * machine's, and the model counts it as external once it has landed. (Moved from the machine, D481 续 sdk4, S2c.)
     */
    fun externalWrite(identity: PgpIdentity, backupText: String): PgpRestoreMachine.Step {
        externalWriting = true
        try {
            observedChain.write(identity, backupText)
        } finally {
            externalWriting = false
        }
        model.onExternalWrite()
        return PgpRestoreMachine.Step("external")
    }

    fun resume(devId: String): PgpRestoreMachine.Step = observed("resume", devId) {
        // A resume clears the device's crash flag (the machine did this before the flag moved here).
        crashedDevices.remove(devId)
        inner.resume(devId)
    }

    /**
     * The production bridge's evaluation over this machine ([PgpRestoreBridge.evaluate] takes the machine itself). The bridge makes one
     * evaluation; the rules of "evaluate" read only the slot kinds, so the step's answer is not passed on.
     */
    fun bridgeEvaluate(devId: String = PgpRestoreBridge.DEVICE, legacy: String = "unknown", chain: String = "unknown"): JSONObject =
        observedBridge("evaluate", devId) { PgpRestoreBridge.evaluate(inner, devId, legacy, chain) }

    /** The production bridge's restore over this machine; the rules of "restore" read only the slot kinds, so the answer is not passed on. */
    fun bridgeRestore(devId: String = PgpRestoreBridge.DEVICE): JSONObject =
        observedBridge("restore", devId) { PgpRestoreBridge.restore(inner, devId) }

    private inline fun <T> observedBridge(op: String, devId: String, run: () -> T): T {
        val before = slots()
        val out = run()
        model.applyStep(op, devId, result = "", code = null, pre = before, post = slots())
        return out
    }
}
