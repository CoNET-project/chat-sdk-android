package network.conet.chat.nativekey

import android.content.Context
import network.conet.chat.VoiceV4CallStage
import java.io.File
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.ExecutorService
import java.util.concurrent.ScheduledExecutorService
import java.util.concurrent.ThreadFactory
import java.util.concurrent.TimeUnit

/**
 * The caller key judgement of incoming calls, run once per (account, callId, sessionId). Nothing blocks: a caller passes a continuation and returns.
 *
 *  - A pass or deny verdict is kept until the offer's expiry. Every later request of the same call gets that verdict; the judgement does not run again.
 *    An unconfirmed verdict is held, not kept (PLAN-H46-r2 5.1): it may be re-judged once (cold pull or accept).
 *  - The first verdict recorded for a key stands. A judgement still running at [boundMs] is recorded as [CallerKeyJudge.Verdict.UNCONFIRMED]; a
 *    late result is discarded (first verdict wins).
 *  - A deny verdict ([CallerKeyJudge.Verdict.DENY_MISMATCH]) ends the call locally ([VoiceV4CallStage.markEnded]). An unconfirmed verdict does not end
 *    it. [observer] is told the first verdict of the key, pass, deny or unconfirmed, so the shell can close its call window on a refusal.
 */
/**
 * One judgement's work: it gets the read budget and the commit point. [commit] moves the round from open to committed; it is false once the round is
 * closed (bound or queue cap), and then nothing may be written (plan r2 §3.2).
 */
internal typealias JudgeWork = (budgetMs: Long, commit: () -> Boolean) -> CallerKeyJudge.Verdict

internal class CallKeyJudgeFlow(
    private val boundMs: Long = BOUND_MS,
    private val queueCapMs: Long = QUEUE_CAP_MS,
    internal val worker: ExecutorService = Executors.newSingleThreadExecutor(daemonThreads("callkey-judge")),
    private val timer: ScheduledExecutorService = Executors.newSingleThreadScheduledExecutor(daemonThreads("callkey-bound")),
    private val clock: () -> Long = { System.currentTimeMillis() },
) {
    companion object {
        /**
         * The bound of one judgement, counted from the start of the judgement itself: 12 seconds, above the 11-second read budget (plan 2.1, confirmed
         * 2026-12-22). A run past it is abandoned: its late result records nothing and writes no pin.
         */
        const val BOUND_MS = 12_000L

        /**
         * The longest a judgement may wait in the queue behind others before it starts (21 seconds, plan r2 §3.2). A judgement that has not started by then is
         * abandoned as UNCONFIRMED and never runs. Queue wait is not a verdict of the call and does not count against [BOUND_MS].
         */
        const val QUEUE_CAP_MS = 21_000L

        /** The accept re-check of an unconfirmed verdict, in all, on the accept thread (CONFIRM r4 item 2). Internal: no public parameter. */
        const val ACCEPT_RECHECK_MS = 4_000L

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
        /** A round: open, committed to a write, or closed (bound, queue cap, or its result is in). */
        internal const val ROUND_OPEN = 0
        internal const val ROUND_COMMITTED = 1
        internal const val ROUND_CLOSED = 2
        private const val MAX_HELD = 50
        private val EOA = Regex("^0x[0-9a-f]{40}$")

        val shared: CallKeyJudgeFlow by lazy { CallKeyJudgeFlow() }

        private fun daemonThreads(name: String): ThreadFactory = ThreadFactory { r -> Thread(r, name).apply { isDaemon = true } }

        /**
         * The judgement of one incoming call on the device: the production transport, the account store under the device's no-backup directory.
         * A malformed caller address cannot be judged and is [CallerKeyJudge.Verdict.UNCONFIRMED]. [epoch] is the local account's clear generation
         * read when the call was requested: a pin is not written if the account was cleared since.
         */
        fun incomingWork(
            app: Context,
            callerEoa: String,
            localEoa: String,
            epoch: Long,
            offlineIdentityVerified: Boolean = false,
        ): JudgeWork =
            incomingWorkWith(
                CallKeyStore(File(app.noBackupFilesDir, CallKeyStore.DIRECTORY)), callerEoa, localEoa, epoch,
                offlineIdentityVerified = offlineIdentityVerified,
            )

        /**
         * The judgement with its store, chain configuration and transport given. The route is the caller's own route on the chain, read by the
         * judgement at the record's block ([CallerKeyJudge.routeOf]); [config]'s primary endpoint is where the reads go, never the route.
         */
        internal fun incomingWorkWith(
            store: CallKeyStore,
            callerEoa: String,
            localEoa: String,
            epoch: Long,
            config: AddressPgpConfig = AddressPgpConfig.judgement,
            rpcFor: (RegistryEndpoint) -> AddressPgpRead.Rpc = { ep -> AddressPgpRead.HttpRpc(ep.url, ep.timeoutMs) },
            offlineIdentityVerified: Boolean = false,
        ): JudgeWork = { budgetMs, commit ->
            val caller = callerEoa.lowercase()
            if (!EOA.matches(caller)) {
                CallerKeyJudge.Verdict.UNCONFIRMED
            } else {
                CallerKeyJudge.judge(
                    caller, localEoa, System.currentTimeMillis(), store,
                    config = config,
                    rpcFor = rpcFor,
                    epoch = epoch,
                    budgetMs = budgetMs,
                    commit = commit,
                    offlineIdentityVerified = offlineIdentityVerified,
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
        /** The judgement this round runs; a re-check runs it again. Null for a settled-now record that runs nothing. */
        val work: JudgeWork? = null,
    ) {
        /** Set once by whichever comes first: the worker starting the judgement, or the queue cap abandoning it. */
        val claimed = AtomicBoolean(false)

        /** The round state: [ROUND_OPEN], [ROUND_COMMITTED] (a write is under way) or [ROUND_CLOSED] (settled or abandoned). */
        val state = AtomicInteger(ROUND_OPEN)
    }
    private class Settled(val verdict: CallerKeyJudge.Verdict, val expiresAt: Long)

    /**
     * An unconfirmed verdict, held and not cached (r2 §5.1). [coldUsed] and [acceptUsed] say whether the cold pull's one re-judgement and the accept's
     * one re-check are spent; [work] is what a re-check runs.
     */
    private class Unconfirmed(
        val from: String,
        val expiresAt: Long,
        var coldUsed: Boolean,
        var acceptUsed: Boolean,
        val work: JudgeWork?,
    )

    private val lock = Any()
    private val settled = LinkedHashMap<String, Settled>()
    private val waiting = HashMap<String, MutableList<(CallerKeyJudge.Verdict) -> Unit>>()
    private val unconfirmed = LinkedHashMap<String, Unconfirmed>()

    /** The keys whose judgement was abandoned (queue cap, or the bound): a late result of these records nothing and writes no pin. Capped. */
    private val abandonedKeys = LinkedHashSet<String>()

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
        work: JudgeWork, onFirst: ((CallerKeyJudge.Verdict) -> Unit)? = null,
        recheck: Boolean = false,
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
                var u = unconfirmed[key]
                if (u != null && nowMs > u.expiresAt) {
                    unconfirmed.remove(key)
                    u = null
                }
                if (u != null && !(recheck && !u.coldUsed)) {
                    // Held without a read: the cold pull's re-judgement is spent, or this request is not a cold pull (r2 §5.2).
                    known = CallerKeyJudge.Verdict.UNCONFIRMED
                } else {
                    val list = waiting[key]
                    if (list != null) {
                        list.add(onDone)
                    } else {
                        waiting[key] = mutableListOf(onDone)
                        start = true
                        gen = generation[eoa] ?: 0L
                        if (u != null) u.coldUsed = true
                    }
                }
            }
        }
        known?.let { onDone(it); return }
        if (!start) return
        val pending = Pending(eoa, gen, callId, sessionId, from, expiresAt, onFirst, work)
        // Queue cap: a judgement not started by then is abandoned and never runs. Queue wait is not counted against the bound below.
        timer.schedule({
            if (pending.claimed.compareAndSet(false, true)) {
                pending.state.set(ROUND_CLOSED)
                abandon(key, pending)
            }
        }, queueCapMs, TimeUnit.MILLISECONDS)
        worker.execute {
            if (!pending.claimed.compareAndSet(false, true)) return@execute
            // The bound counts from the start of this judgement (plan 2.1, r2 §3.2): it closes a round that is still open. A committed round is finished.
            val runTimer = timer.schedule({
                if (pending.state.compareAndSet(ROUND_OPEN, ROUND_CLOSED)) abandon(key, pending)
            }, boundMs, TimeUnit.MILLISECONDS)
            val verdict = try {
                work(ReadSchedule.JUDGEMENT.budgetMs) { pending.state.compareAndSet(ROUND_OPEN, ROUND_COMMITTED) }
            } catch (_: Exception) {
                CallerKeyJudge.Verdict.UNCONFIRMED
            }
            runTimer.cancel(false)
            // A round already closed by the bound or the queue cap records nothing: a late result is dropped (r2 §3.2).
            val open = pending.state.compareAndSet(ROUND_OPEN, ROUND_CLOSED) || pending.state.compareAndSet(ROUND_COMMITTED, ROUND_CLOSED)
            if (!open) return@execute
            // The settle guards each of its callbacks itself; this outer guard only keeps the thread alive for anything else that might fail.
            try {
                settle(key, pending, verdict)
            } catch (e: Exception) {
                GuardFailureLog.warn("judgement settle failed", e)
            }
        }
    }

    /** Records UNCONFIRMED for an abandoned judgement and marks the key, so its late result writes nothing. */
    private fun abandon(key: String, pending: Pending) {
        synchronized(lock) {
            abandonedKeys.add(key)
            while (abandonedKeys.size > MAX_SETTLED) abandonedKeys.remove(abandonedKeys.first())
        }
        settle(key, pending, CallerKeyJudge.Verdict.UNCONFIRMED)
    }

    /** True when the judgement of this call was abandoned (queue cap or bound). Read by the judgement before it writes a pin. */
    fun wasAbandoned(localEoa: String, callId: String, sessionId: String): Boolean =
        synchronized(lock) { keyOf(localEoa, callId, sessionId) in abandonedKeys }

    /**
     * Records [verdict] for the key when it is the first; the recorded verdict stands for every later result. Waiters get the recorded one.
     * An unconfirmed verdict is not recorded as settled: it is held (r2 §5.1) and does not end the call. A re-judgement that repeats an unconfirmed
     * verdict is silent: the observer and the first-verdict callback see only a change.
     */
    private fun settle(key: String, pending: Pending, verdict: CallerKeyJudge.Verdict) {
        var first = false
        var final = verdict
        var reJudged = false
        var waiters: List<(CallerKeyJudge.Verdict) -> Unit> = emptyList()
        synchronized(lock) {
            val existing = settled[key]
            val prev = unconfirmed.remove(key)
            if (existing != null) {
                final = existing.verdict
            } else if ((generation[pending.eoa] ?: 0L) != pending.gen) {
                // The account was cleared while this judgement ran: the result is not recorded and does not pass.
                final = CallerKeyJudge.Verdict.UNCONFIRMED
            } else {
                first = true
                reJudged = prev != null
                if (verdict == CallerKeyJudge.Verdict.UNCONFIRMED) {
                    unconfirmed[key] = Unconfirmed(
                        pending.from, pending.expiresAt, prev?.coldUsed ?: false, prev?.acceptUsed ?: false, pending.work ?: prev?.work,
                    )
                    while (unconfirmed.size > MAX_SETTLED) unconfirmed.remove(unconfirmed.keys.first())
                } else {
                    settled[key] = Settled(verdict, pending.expiresAt)
                    while (settled.size > MAX_SETTLED) settled.remove(settled.keys.first())
                }
            }
            waiters = waiting.remove(key).orEmpty()
        }
        // Each callback runs under its own guard: a failure in one does not stop the others, and the waiters still get the recorded verdict.
        if (first) {
            val repeated = reJudged && final == CallerKeyJudge.Verdict.UNCONFIRMED
            if (!final.passed && final != CallerKeyJudge.Verdict.UNCONFIRMED) {
                guarded("markEnded") { VoiceV4CallStage.markEnded(pending.callId, pending.sessionId) }
            }
            if (!repeated) guarded("observer") { synchronized(lock) { deliverLocked(pending.eoa, pending.callId, pending.sessionId, pending.from, final.wire) } }
            if (!reJudged) guarded("onFirst") { pending.onFirst?.invoke(final) }
        }
        for (waiter in waiters) guarded("waiter") { waiter(final) }
    }

    /**
     * The accept gate (r2 §5.2, CONFIRM r4 item 2): a passing verdict is the answer. Otherwise, when the verdict is unconfirmed and its one accept
     * re-check is unused, the re-check runs on this thread, within [ACCEPT_RECHECK_MS] in all; an in-flight judgement is waited for within the same
     * time. Never on the main thread. Internal: no public parameter.
     */
    fun passedOrRecheckedForAccept(localEoa: String, callId: String, sessionId: String, nowMs: Long, mainThread: Boolean): Boolean {
        if (passed(localEoa, callId, sessionId, nowMs)) return true
        if (mainThread) return false
        val key = keyOf(localEoa, callId, sessionId)
        val eoa = localEoa.lowercase()
        val limit = clock() + ACCEPT_RECHECK_MS
        val inFlight = CountDownLatch(1)
        var rec: Unconfirmed? = null
        var gen = 0L
        var waitFor = false
        synchronized(lock) {
            val list = waiting[key]
            if (list != null) {
                list.add { inFlight.countDown() }
                waitFor = true
            } else {
                val u = unconfirmed[key]
                if (u == null || u.acceptUsed || nowMs > u.expiresAt || u.work == null) return false
                u.acceptUsed = true
                rec = u
                gen = generation[eoa] ?: 0L
                waiting[key] = mutableListOf()
            }
        }
        if (waitFor) {
            inFlight.await(maxOf(0L, limit - clock()), TimeUnit.MILLISECONDS)
            return passed(localEoa, callId, sessionId, nowMs)
        }
        val u = rec ?: return false
        val work = u.work ?: return false
        val pending = Pending(eoa, gen, callId, sessionId, u.from, u.expiresAt, null, work)
        val verdict = try {
            work(maxOf(0L, limit - clock())) { synchronized(lock) { (generation[eoa] ?: 0L) == gen } }
        } catch (_: Exception) {
            CallerKeyJudge.Verdict.UNCONFIRMED
        }
        try {
            settle(key, pending, verdict)
        } catch (e: Exception) {
            GuardFailureLog.warn("accept re-check settle failed", e)
        }
        return passed(localEoa, callId, sessionId, nowMs)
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
            unconfirmed.keys.removeAll { it.startsWith("$eoa|") }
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
