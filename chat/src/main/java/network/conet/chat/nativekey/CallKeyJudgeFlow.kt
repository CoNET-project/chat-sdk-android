package network.conet.chat.nativekey

import android.content.Context
import network.conet.chat.VoiceV4CallStage
import java.io.File
import java.util.concurrent.Executors
import java.util.concurrent.ExecutorService
import java.util.concurrent.ScheduledExecutorService
import java.util.concurrent.ThreadFactory
import java.util.concurrent.TimeUnit

/**
 * The caller key judgement of incoming calls, run once per (account, callId, sessionId). Nothing blocks: a caller passes a continuation and returns.
 *
 *  - A verdict is kept until the offer's expiry. Every later request of the same call gets that verdict; the judgement does not run again.
 *  - The first verdict recorded for a key stands. A judgement still running at [boundMs] is recorded as [CallerKeyJudge.Verdict.UNCONFIRMED]; a
 *    late result is discarded (first verdict wins).
 *  - A verdict that does not pass ends the call locally ([VoiceV4CallStage.markEnded]), and [observer] is told the first verdict of the key, pass or
 *    not, so the shell can close its call window on a refusal.
 */
internal class CallKeyJudgeFlow(
    private val boundMs: Long = BOUND_MS,
    internal val worker: ExecutorService = Executors.newSingleThreadExecutor(daemonThreads("callkey-judge")),
    private val timer: ScheduledExecutorService = Executors.newSingleThreadScheduledExecutor(daemonThreads("callkey-bound")),
    private val clock: () -> Long = { System.currentTimeMillis() },
) {
    companion object {
        /** The bound of one judgement: the iOS chain-read timeout (8 seconds). */
        const val BOUND_MS = 8_000L

        /** The replay window of an offer, 20 minutes: the same length as the iOS replay window (1200 seconds). */
        const val REPLAY_WINDOW_MS = 1_200_000L

        /**
         * The end of the window a verdict is kept: the offer's createdAt plus the replay window, or the offer's expiry when that is later. Without the
         * createdAt the base is the judgement time: the cold start of the shell's handover, an open item on both platforms.
         */
        internal fun keepUntil(offerCreatedAt: Long?, offerExpiresAt: Long?, nowMs: Long): Long {
            val base = offerCreatedAt ?: nowMs
            return maxOf(base + REPLAY_WINDOW_MS, offerExpiresAt ?: base)
        }

        /** The ring window of an incoming call (60 seconds, the shell's ring timeout): a verdict held for longer is not given to an observer. */
        const val RING_WINDOW_MS = 60_000L

        private const val MAX_SETTLED = 1000
        private const val MAX_HELD = 50
        private val EOA = Regex("^0x[0-9a-f]{40}$")

        val shared: CallKeyJudgeFlow by lazy { CallKeyJudgeFlow() }

        private fun daemonThreads(name: String): ThreadFactory = ThreadFactory { r -> Thread(r, name).apply { isDaemon = true } }

        /**
         * The judgement of one incoming call on the device: the production transport, the account store under the device's no-backup directory.
         * A malformed caller address cannot be judged and is [CallerKeyJudge.Verdict.UNCONFIRMED]. [epoch] is the local account's clear generation
         * read when the call was requested: a pin is not written if the account was cleared since.
         */
        fun incomingWork(app: Context, callerEoa: String, localEoa: String, epoch: Long): () -> CallerKeyJudge.Verdict =
            incomingWorkWith(CallKeyStore(File(app.noBackupFilesDir, CallKeyStore.DIRECTORY)), callerEoa, localEoa, epoch)

        /**
         * The judgement with its store, chain configuration and transport given. The route is the caller's own route on the chain, read by the
         * judgement at the record's block ([CallerKeyJudge.routeOf]); [config]'s primary endpoint is where the reads go, never the route.
         */
        internal fun incomingWorkWith(
            store: CallKeyStore,
            callerEoa: String,
            localEoa: String,
            epoch: Long,
            config: AddressPgpConfig = AddressPgpConfig.default,
            rpcFor: (RegistryEndpoint) -> AddressPgpRead.Rpc = { ep -> AddressPgpRead.HttpRpc(ep.url, ep.timeoutMs) },
        ): () -> CallerKeyJudge.Verdict = {
            val caller = callerEoa.lowercase()
            if (!EOA.matches(caller)) {
                CallerKeyJudge.Verdict.UNCONFIRMED
            } else {
                CallerKeyJudge.judge(
                    caller, localEoa, System.currentTimeMillis(), store,
                    config = config,
                    rpcFor = rpcFor,
                    epoch = epoch,
                )
            }
        }
    }

    private class Pending(
        val eoa: String,
        val gen: Long,
        val callId: String,
        val sessionId: String,
        val from: String,
        val expiresAt: Long,
        val onFirst: ((CallerKeyJudge.Verdict) -> Unit)?,
    )
    private class Settled(val verdict: CallerKeyJudge.Verdict, val expiresAt: Long)

    private val lock = Any()
    private val settled = LinkedHashMap<String, Settled>()
    private val waiting = HashMap<String, MutableList<(CallerKeyJudge.Verdict) -> Unit>>()

    /** Per account, the number of clears so far. A judgement records its verdict only while the account was not cleared since it started. */
    private val generation = HashMap<String, Long>()

    private class Held(val eoa: String, val callId: String, val sessionId: String, val from: String, val wire: String, val at: Long)
    private val held = LinkedHashMap<String, Held>()
    private var droppedHeld = 0
    private var observerRef: ((callId: String, sessionId: String, from: String, verdict: String) -> Unit)? = null

    /**
     * Called once per requested key with the first verdict, on the judge's thread: `(callId, sessionId, from, verdict wire value)`. A verdict that
     * comes while no observer is registered is held: one per call id (the newest), at most [MAX_HELD] (the oldest is dropped and counted).
     * Registering an observer gives it the held verdicts that arrived within [RING_WINDOW_MS], in order, once, on the registering thread; the
     * others are dropped.
     */
    var observer: ((callId: String, sessionId: String, from: String, verdict: String) -> Unit)?
        get() = synchronized(lock) { observerRef }
        set(value) {
            synchronized(lock) {
                observerRef = value
                if (value != null) {
                    val queued = held.values.toList()
                    held.clear()
                    val now = clock()
                    for (h in queued) if (now - h.at <= RING_WINDOW_MS) value(h.callId, h.sessionId, h.from, h.wire)
                }
            }
        }

    /** Verdicts held and not yet given to an observer. */
    internal val undeliveredCount: Int get() = synchronized(lock) { held.size }

    /** Held verdicts dropped at the cap, since the start. */
    internal val droppedUndelivered: Int get() = synchronized(lock) { droppedHeld }

    /** Gives one verdict to the observer, or holds it while none is registered. Called under [lock]. */
    private fun deliverLocked(eoa: String, callId: String, sessionId: String, from: String, wire: String) {
        val o = observerRef
        if (o != null) {
            o(callId, sessionId, from, wire)
            return
        }
        held.remove(callId)
        held[callId] = Held(eoa, callId, sessionId, from, wire, clock())
        while (held.size > MAX_HELD) {
            held.remove(held.keys.first())
            droppedHeld++
        }
    }

    private fun keyOf(localEoa: String, callId: String, sessionId: String): String =
        localEoa.lowercase() + "|" + callId + ":" + sessionId

    /**
     * Asks for the verdict of this call. [onDone] runs with the verdict: at once when it is already known, otherwise when the judgement settles
     * (on the judge's thread). [work] is the judgement; it runs at most once per key while the verdict is pending. [onFirst] runs once per key,
     * with the first verdict recorded for it, whichever request started the judgement.
     */
    fun request(
        localEoa: String, callId: String, sessionId: String, from: String, expiresAt: Long, nowMs: Long,
        work: () -> CallerKeyJudge.Verdict, onFirst: ((CallerKeyJudge.Verdict) -> Unit)? = null,
        onDone: (CallerKeyJudge.Verdict) -> Unit,
    ) {
        val key = keyOf(localEoa, callId, sessionId)
        val eoa = localEoa.lowercase()
        var known: CallerKeyJudge.Verdict? = null
        var start = false
        var gen = 0L
        synchronized(lock) {
            val s = settled[key]
            if (s != null && nowMs <= s.expiresAt) {
                known = s.verdict
            } else {
                settled.remove(key)
                val list = waiting[key]
                if (list != null) {
                    list.add(onDone)
                } else {
                    waiting[key] = mutableListOf(onDone)
                    start = true
                    gen = generation[eoa] ?: 0L
                }
            }
        }
        known?.let { onDone(it); return }
        if (!start) return
        val pending = Pending(eoa, gen, callId, sessionId, from, expiresAt, onFirst)
        timer.schedule({ settle(key, pending, CallerKeyJudge.Verdict.UNCONFIRMED) }, boundMs, TimeUnit.MILLISECONDS)
        worker.execute {
            val verdict = try {
                work()
            } catch (_: Exception) {
                CallerKeyJudge.Verdict.UNCONFIRMED
            }
            // The settle guards each of its callbacks itself; this outer guard only keeps the thread alive for anything else that might fail.
            try {
                settle(key, pending, verdict)
            } catch (e: Exception) {
                GuardFailureLog.warn("judgement settle failed", e)
            }
        }
    }

    /** Records [verdict] for the key when it is the first; the recorded verdict stands for every later result. Waiters get the recorded one. */
    private fun settle(key: String, pending: Pending, verdict: CallerKeyJudge.Verdict) {
        var first = false
        var final = verdict
        var waiters: List<(CallerKeyJudge.Verdict) -> Unit> = emptyList()
        synchronized(lock) {
            val existing = settled[key]
            if (existing != null) {
                final = existing.verdict
            } else if ((generation[pending.eoa] ?: 0L) != pending.gen) {
                // The account was cleared while this judgement ran: the result is not recorded and does not pass.
                final = CallerKeyJudge.Verdict.UNCONFIRMED
            } else {
                first = true
                settled[key] = Settled(verdict, pending.expiresAt)
                while (settled.size > MAX_SETTLED) settled.remove(settled.keys.first())
            }
            waiters = waiting.remove(key).orEmpty()
        }
        // Each callback runs under its own guard: a failure in one does not stop the others, and the waiters still get the recorded verdict.
        if (first) {
            if (!final.passed) guarded("markEnded") { VoiceV4CallStage.markEnded(pending.callId, pending.sessionId) }
            guarded("observer") { synchronized(lock) { deliverLocked(pending.eoa, pending.callId, pending.sessionId, pending.from, final.wire) } }
            guarded("onFirst") { pending.onFirst?.invoke(final) }
        }
        for (waiter in waiters) guarded("waiter") { waiter(final) }
    }

    /** Runs one callback of a settle; a failure is logged by its class name and does not reach the caller. [Error]s are not caught. */
    private inline fun guarded(what: String, block: () -> Unit) {
        try {
            block()
        } catch (e: Exception) {
            GuardFailureLog.warn("judgement callback $what failed", e)
        }
    }

    /** Runs [block] on the judge's single thread, after the judgements queued before it. Store read-modify-write goes through here. */
    fun serial(block: () -> Unit) {
        worker.execute {
            try {
                block()
            } catch (_: Exception) {
                // A failed store step is not a verdict; the note or pin is simply not written.
            }
        }
    }

    /** Records [verdict] for a call now, without a judgement. Used where the verdict is already known (a seeded pass in tests). */
    internal fun settleNow(localEoa: String, callId: String, sessionId: String, from: String, expiresAt: Long, verdict: CallerKeyJudge.Verdict) {
        val eoa = localEoa.lowercase()
        val gen = synchronized(lock) { generation[eoa] ?: 0L }
        settle(keyOf(localEoa, callId, sessionId), Pending(eoa, gen, callId, sessionId, from, expiresAt, null), verdict)
    }

    /**
     * Clears everything this flow holds for [localEoa]: its verdicts (kept until their expiry otherwise), the verdicts held for an observer, and any
     * judgement still running for it, whose result will not be recorded. Called when the account's call keys are cleared.
     */
    fun forget(localEoa: String) {
        val eoa = localEoa.lowercase()
        synchronized(lock) {
            generation[eoa] = (generation[eoa] ?: 0L) + 1
            settled.keys.removeAll { it.startsWith("$eoa|") }
            held.values.removeAll { it.eoa == eoa }
        }
    }

    /** The verdict of this call while it is not expired, or null when none is known. */
    fun verdict(localEoa: String, callId: String, sessionId: String, nowMs: Long): CallerKeyJudge.Verdict? {
        val (result, category) = synchronized(lock) {
            val key = keyOf(localEoa, callId, sessionId)
            val entry = settled[key]
            when {
                entry == null -> Pair<CallerKeyJudge.Verdict?, String>(null, if (waiting.containsKey(key)) "WAITING" else "ABSENT")
                nowMs > entry.expiresAt -> Pair<CallerKeyJudge.Verdict?, String>(null, "EXPIRED")
                else -> {
                    val v = entry.verdict
                    Pair<CallerKeyJudge.Verdict?, String>(
                        v,
                        when {
                            v.passed -> "PASSED"
                            v == CallerKeyJudge.Verdict.UNCONFIRMED -> "UNCONFIRMED"
                            else -> "DENIED"
                        }
                    )
                }
            }
        }
        try {
            android.util.Log.i("B197", "JUDGE " + category + " ms=" + android.os.SystemClock.elapsedRealtime())
        } catch (ignored: Throwable) {
        }
        return result
    }

    /** True when this call has a passing verdict that has not expired. The accept gate asks this and nothing else. */
    fun passed(localEoa: String, callId: String, sessionId: String, nowMs: Long): Boolean =
        verdict(localEoa, callId, sessionId, nowMs)?.passed == true
}
