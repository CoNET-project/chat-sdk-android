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
        override fun reread(): PgpRestoreChain = ObservedChain(target.reread())
        override fun identityRead(): IdentityRead = target.identityRead()
        override fun registeredKey(): RegisteredKeyRead = target.registeredKey()
        override fun registeredKeyFailure(): String? = target.registeredKeyFailure()
        override fun backupText(): String = target.backupText()
        override fun headBlock(): Long? = target.headBlock()

        override fun write(identity: PgpIdentity, backupText: String) {
            // A write onto a chain that held a record is a replacement; the record is read before the write, as the model's rule needs.
            val priorHeld = runCatching { target.identity() != null || target.backupText().isNotEmpty() }.getOrDefault(false)
            target.write(identity, backupText)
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

    fun restore(devId: String, crashAt: String? = null): PgpRestoreMachine.Step = observed("restore", devId) { inner.restore(devId, crashAt) }

    fun tapEntry(devId: String): PgpRestoreMachine.Step = observed("tapEntry", devId) { inner.tapEntry(devId) }

    fun cancelOrTimeout(devId: String, timeout: Boolean): PgpRestoreMachine.Step =
        observed("cancelOrTimeout", devId) { inner.cancelOrTimeout(devId, timeout) }

    fun keygen(
        devId: String,
        idemKey: String,
        nativeConfirmed: Boolean,
        confirmSource: String = "native",
        crashAt: String? = null,
    ): PgpRestoreMachine.Step = observed("keygen", devId) { inner.keygen(devId, idemKey, nativeConfirmed, confirmSource, crashAt) }

    fun commit(devId: String, crashAt: String? = null, writeRevert: Boolean = false): PgpRestoreMachine.Step =
        observed("commit", devId) { inner.commit(devId, crashAt, writeRevert) }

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

    fun resume(devId: String): PgpRestoreMachine.Step = observed("resume", devId) { inner.resume(devId) }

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
