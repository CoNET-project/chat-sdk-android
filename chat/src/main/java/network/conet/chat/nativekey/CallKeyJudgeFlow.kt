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
 * One round's link between a judgement and the flow. Calling it is the commit point: it moves the round from open to committed, and is false once
 * the round is closed (bound or queue cap), and then nothing may be written (plan r2 §3.2). The judgement also reports here the internal fact of
 * the offline release and that it read a decodable record (ruling r4 items 2 and 3).
 */
internal class RoundGate(
    private val commit: () -> Boolean,
    private val onRecordRead: () -> Unit = {},
) : () -> Boolean {
    /** Both endpoints were tried, every failure was transport class and nothing was answered. Read by the flow when the round settles. */
    @Volatile var nodesDown = false
        private set

    override fun invoke(): Boolean = commit()

    fun reportNodesDown() {
        nodesDown = true
    }

    fun reportRecordRead() = onRecordRead()
}

/** One judgement's work: it gets the read budget and the round's gate. */
internal typealias JudgeWork = (budgetMs: Long, gate: RoundGate) -> CallerKeyJudge.Verdict

/**
 * The caller key judgement of incoming calls, run once per (account, callId, sessionId). [request] does not block: a caller passes a continuation
 * and returns. The cold pull ([admitColdPull]) and the accept gate ([passedOrRecheckedForAccept]) may wait, never on the main thread.
 *
 *  - A pass or deny verdict is kept until the offer's expiry. Every later request of the same call gets that verdict; the judgement does not run again.
 *    An unconfirmed verdict is held, not kept (PLAN-H46-r2 5.1): it may be re-judged once by the cold pull and re-checked once by the accept.
 *  - Every round and record carries its caller. Only the same caller (case ignored) joins a round, gets a kept verdict or passes the accept gate
 *    (ruling r4 item 1); another caller under the same ids gets unconfirmed.
 *  - The first verdict recorded for a key stands. A judgement still running at [boundMs] is recorded as [CallerKeyJudge.Verdict.UNCONFIRMED]; a
 *    late result is discarded (first verdict wins).
 *  - A round yields a verdict and, apart from it, the internal fact "both endpoints were tried and every failure was transport class". The offline
 *    release belongs to an entry, not to the round: only an entry that verified the offer itself brings a pin check, and it alone is released. An
 *    entry without one gets unconfirmed from a released call.
 *  - A deny verdict ([CallerKeyJudge.Verdict.DENY_MISMATCH]) ends the call locally ([VoiceV4CallStage.markEnded]). An unconfirmed verdict does not end
 *    it. [observer] is told the verdict of the key once it is decided, pass, deny or unconfirmed, so the shell can close its call window on a refusal.
 */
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

        /** With less than this left after waiting, the accept does not re-check and does not spend its re-check (ruling r4 item 6). */
        const val MIN_RECHECK_MS = 1_000L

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

        private fun storeFor(app: Context): CallKeyStore = CallKeyStore(File(app.noBackupFilesDir, CallKeyStore.DIRECTORY))

        /**
         * The judgement of one incoming call on the device: the production transport, the account store under the device's no-backup directory.
         * A malformed caller address cannot be judged and is [CallerKeyJudge.Verdict.UNCONFIRMED]. [epoch] is the local account's clear generation
         * read when the call was requested: a pin is not written if the account was cleared since.
         */
        fun incomingWork(app: Context, callerEoa: String, localEoa: String, epoch: Long): JudgeWork =
            incomingWorkWith(storeFor(app), callerEoa, localEoa, epoch)

        /**
         * The offline release of one entry (ruling A1). Only an entry that has verified, before the judgement, the envelope signature, that the
         * signer, the envelope's from and the offer's from are one address, and that the offer is to this device, may bring it. [callerEoa] is that
         * verified from; the check reads this account's pin of it and writes nothing.
         */
        fun offlinePin(app: Context, callerEoa: String, localEoa: String): () -> CallerKeyJudge.Verdict =
            offlinePinOf(storeFor(app), callerEoa, localEoa)

        internal fun offlinePinOf(store: CallKeyStore, callerEoa: String, localEoa: String): () -> CallerKeyJudge.Verdict =
            { CallerKeyJudge.offlinePass(store, localEoa, callerEoa.lowercase()) }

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
            clockMs: () -> Long = { System.nanoTime() / 1_000_000L },
            sleepMs: (Long) -> Unit = { Thread.sleep(it) },
            parallel: Boolean = true,
        ): JudgeWork = { budgetMs, gate ->
            val caller = callerEoa.lowercase()
            if (!EOA.matches(caller)) {
                CallerKeyJudge.Verdict.UNCONFIRMED
            } else {
                CallerKeyJudge.judge(
                    caller, localEoa, System.currentTimeMillis(), store,
                    config = config,
                    rpcFor = rpcFor,
                    epoch = epoch,
                    clockMs = clockMs,
                    sleepMs = sleepMs,
                    budgetMs = budgetMs,
                    commit = gate,
                    parallel = parallel,
                    onNodesDown = gate::reportNodesDown,
                    onRecordRead = gate::reportRecordRead,
                )
            }
        }
    }

    /** One request waiting on a round. [verified]: the entry brought its own offline pin check. */
    private class Waiter(val verified: Boolean, val onDone: (CallerKeyJudge.Verdict) -> Unit)

    /** One round of one call, in flight until it settles. */
    private class Round(
        val eoa: String,
        val gen: Long,
        val callId: String,
        val sessionId: String,
        val from: String,
        val expiresAt: Long,
        val onFirst: ((CallerKeyJudge.Verdict) -> Unit)?,
        /** The judgement this round runs; a re-check runs it again. Null for a settled-now record that runs nothing. */
        val work: JudgeWork?,
        /** The accept's re-check: it is never released offline (ruling r4 item 6). */
        val recheck: Boolean,
        /** A re-judgement or re-check of an unconfirmed call: a cold pull that joins it waits for its result (ruling r4 item 7). */
        val again: Boolean,
    ) {
        /** Set once by whichever comes first: the worker starting the judgement, or the queue cap abandoning it. */
        val claimed = AtomicBoolean(false)

        /** When this round is closed at the latest, on the flow's clock; null while it is queued. */
        @Volatile var deadline: Long? = null

        /** The round state: [ROUND_OPEN], [ROUND_COMMITTED] (a write is under way) or [ROUND_CLOSED] (settled or abandoned). */
        val state = AtomicInteger(ROUND_OPEN)

        /** The requests waiting on this round, the starter first. Guarded by the flow's lock. */
        val waiters = ArrayList<Waiter>()

        /** The offline pin checks of the verified entries that joined this round. Guarded by the flow's lock. */
        val pins = ArrayList<() -> CallerKeyJudge.Verdict>()
    }

    /** [offline]: the pass came from a verified entry's offline release; an entry without its own pin check does not get it. */
    private class Settled(val verdict: CallerKeyJudge.Verdict, val expiresAt: Long, val from: String, val offline: Boolean)

    /**
     * An unconfirmed verdict, held and not cached (r2 §5.1). [coldUsed] and [acceptUsed] say whether the cold pull's one re-judgement and the accept's
     * one re-check are spent; [work] is what a re-check runs; [onFirst] writes the note of a deny found later; [nodesDown] is the internal fact of
     * the last round that was not a re-check, kept for a verified entry that arrives after it (ruling r4 item 5).
     */
    private class Unconfirmed(
        val from: String,
        val expiresAt: Long,
        var coldUsed: Boolean,
        var acceptUsed: Boolean,
        val work: JudgeWork?,
        val onFirst: ((CallerKeyJudge.Verdict) -> Unit)?,
        val nodesDown: Boolean,
    )

    /** What a request got at once: a verdict it can act on, or a place in a round. */
    private sealed class Entered {
        class Known(val verdict: CallerKeyJudge.Verdict) : Entered()
        class Waiting(val round: Round) : Entered()
    }

    private val lock = Any()
    private val settled = LinkedHashMap<String, Settled>()
    private val inFlight = HashMap<String, Round>()
    private val unconfirmed = LinkedHashMap<String, Unconfirmed>()

    /** The calls of which a decodable record was read: no offline release in any later round (ruling r4 item 3). Capped. */
    private val recordRead = LinkedHashSet<String>()

    /** Per account, the number of clears so far. A judgement records its verdict only while the account was not cleared since it started. */
    private val generation = HashMap<String, Long>()

    private class Held(val eoa: String, val callId: String, val sessionId: String, val from: String, val wire: String, val at: Long)
    private val held = LinkedHashMap<String, Held>()
    private var droppedHeld = 0
    private var observerRef: ((callId: String, sessionId: String, from: String, verdict: String) -> Unit)? = null

    /**
     * Called once per requested key with the first verdict, `(callId, sessionId, from, verdict wire value)`, and again only when a later round
     * changes it. It runs on the thread that decides the verdict: the judge's thread, the accept thread for its re-check, or the requesting thread
     * (which may be the main thread) when a verified entry releases a held call. A verdict that comes while no observer is registered is held: one per call id (the newest), at most [MAX_HELD]
     * (the oldest is dropped and counted). Registering an observer gives it the held verdicts that arrived within [RING_WINDOW_MS], in order, once,
     * on the registering thread; the others are dropped.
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

    private fun sameCaller(a: String, b: String): Boolean = a.equals(b, ignoreCase = true)

    private fun pinPasses(pin: () -> CallerKeyJudge.Verdict): Boolean = try {
        pin().passed
    } catch (e: Exception) {
        GuardFailureLog.warn("offline pin check failed", e)
        false
    }

    private fun markRecordRead(key: String) {
        synchronized(lock) {
            recordRead.add(key)
            while (recordRead.size > MAX_SETTLED) recordRead.remove(recordRead.first())
        }
    }

    /**
     * Asks for the verdict of this call. [onDone] runs with the verdict: at once when it is already known, otherwise when the judgement settles
     * (on the judge's thread). [work] is the judgement; it runs at most once per key while the verdict is pending. [onFirst] runs with the first
     * verdict recorded for the key, and with a deny that a later round finds. [recheck] is the cold pull's one re-judgement of an unconfirmed
     * verdict. [offlinePin] is given only by an entry that verified the offer itself (see [offlinePin] in the companion).
     */
    fun request(
        localEoa: String, callId: String, sessionId: String, from: String, expiresAt: Long, nowMs: Long,
        work: JudgeWork, onFirst: ((CallerKeyJudge.Verdict) -> Unit)? = null,
        recheck: Boolean = false,
        offlinePin: (() -> CallerKeyJudge.Verdict)? = null,
        onDone: (CallerKeyJudge.Verdict) -> Unit,
    ) {
        val entered = enter(localEoa, callId, sessionId, from, expiresAt, nowMs, work, onFirst, recheck, offlinePin, true, onDone)
        if (entered is Entered.Known) onDone(entered.verdict)
    }

    /**
     * The cold pull of a verified offer (plan r2 §5.2, ruling r4 item 7): true when the offer may be returned for ringing. A call never judged, or
     * whose first judgement is running, rings as before. A pass rings. A deny, a spent re-judgement or another caller does not. An unconfirmed call
     * is re-judged once and waited for; a re-judgement already running is waited for. The wait is what is left of the round's [boundMs], and at most
     * [boundMs]. The main thread never waits and never re-judges.
     */
    fun admitColdPull(
        localEoa: String, callId: String, sessionId: String, from: String, expiresAt: Long, nowMs: Long,
        work: JudgeWork,
        offlinePin: (() -> CallerKeyJudge.Verdict)?,
        mainThread: Boolean,
        onFirst: ((CallerKeyJudge.Verdict) -> Unit)? = null,
    ): Boolean {
        val done = CountDownLatch(1)
        var result: CallerKeyJudge.Verdict? = null
        val entered = enter(localEoa, callId, sessionId, from, expiresAt, nowMs, work, onFirst, !mainThread, offlinePin, !mainThread) { v ->
            result = v
            done.countDown()
        }
        return when (entered) {
            is Entered.Known -> entered.verdict.passed
            is Entered.Waiting -> when {
                !entered.round.again -> true
                mainThread -> false
                else -> try {
                    done.await(remainingOf(entered.round), TimeUnit.MILLISECONDS) && result?.passed == true
                } catch (_: InterruptedException) {
                    Thread.currentThread().interrupt()
                    false
                }
            }
        }
    }

    /** What is left of the round's bound (of a re-check, of the accept's time); the whole bound while the round is queued. */
    private fun remainingOf(round: Round): Long {
        val deadline = round.deadline ?: return boundMs
        return (deadline - clock()).coerceIn(0L, boundMs)
    }

    /**
     * Joins or starts the round of this call, or answers from what is kept. [mayRelease] lets a verified entry release a held call from the fact an
     * earlier round left, without a read (ruling r4 item 5).
     */
    private fun enter(
        localEoa: String, callId: String, sessionId: String, from: String, expiresAt: Long, nowMs: Long,
        work: JudgeWork, onFirst: ((CallerKeyJudge.Verdict) -> Unit)?,
        rejudge: Boolean,
        offlinePin: (() -> CallerKeyJudge.Verdict)?,
        mayRelease: Boolean,
        onDone: (CallerKeyJudge.Verdict) -> Unit,
    ): Entered {
        val key = keyOf(localEoa, callId, sessionId)
        val eoa = localEoa.lowercase()
        val waiter = Waiter(offlinePin != null, onDone)
        var round: Round? = null
        synchronized(lock) {
            val s = settled[key]
            if (s != null && nowMs <= s.expiresAt) {
                val refused = !sameCaller(s.from, from) || (s.offline && offlinePin == null)
                return Entered.Known(if (refused) CallerKeyJudge.Verdict.UNCONFIRMED else s.verdict)
            }
            settled.remove(key)
            var u = unconfirmed[key]
            if (u != null && nowMs > u.expiresAt) {
                unconfirmed.remove(key)
                u = null
            }
            val running = inFlight[key]
            if (running != null) {
                if (!sameCaller(running.from, from)) return Entered.Known(CallerKeyJudge.Verdict.UNCONFIRMED)
                running.waiters.add(waiter)
                offlinePin?.let { running.pins.add(it) }
                return Entered.Waiting(running)
            }
            if (u != null) {
                if (!sameCaller(u.from, from)) return Entered.Known(CallerKeyJudge.Verdict.UNCONFIRMED)
                if (mayRelease && offlinePin != null && u.nodesDown && key !in recordRead && pinPasses(offlinePin)) {
                    val pass = CallerKeyJudge.Verdict.PASS_SAME
                    unconfirmed.remove(key)
                    settled[key] = Settled(pass, u.expiresAt, u.from, true)
                    guarded("observer") { deliverLocked(eoa, callId, sessionId, u.from, pass.wire) }
                    return Entered.Known(pass)
                }
                // Held without a read: the cold pull's re-judgement is spent, or this request is not a cold pull (r2 §5.2).
                if (!(rejudge && !u.coldUsed)) return Entered.Known(CallerKeyJudge.Verdict.UNCONFIRMED)
                u.coldUsed = true
            }
            val started = Round(eoa, generation[eoa] ?: 0L, callId, sessionId, from, expiresAt, onFirst, work, false, u != null)
            started.waiters.add(waiter)
            offlinePin?.let { started.pins.add(it) }
            inFlight[key] = started
            round = started
        }
        val started = round!!
        start(key, started, work)
        return Entered.Waiting(started)
    }

    private fun start(key: String, round: Round, work: JudgeWork) {
        // Queue cap: a judgement not started by then is abandoned and never runs. Queue wait is not counted against the bound below.
        timer.schedule({
            if (round.claimed.compareAndSet(false, true)) {
                round.state.set(ROUND_CLOSED)
                abandon(key, round)
            }
        }, queueCapMs, TimeUnit.MILLISECONDS)
        worker.execute {
            if (!round.claimed.compareAndSet(false, true)) return@execute
            round.deadline = clock() + boundMs
            // The bound counts from the start of this judgement (plan 2.1, r2 §3.2): it closes a round that is still open. A committed round is finished.
            val runTimer = timer.schedule({
                if (round.state.compareAndSet(ROUND_OPEN, ROUND_CLOSED)) abandon(key, round)
            }, boundMs, TimeUnit.MILLISECONDS)
            val gate = RoundGate({ round.state.compareAndSet(ROUND_OPEN, ROUND_COMMITTED) }, { markRecordRead(key) })
            val verdict = try {
                work(ReadSchedule.JUDGEMENT.budgetMs, gate)
            } catch (_: Exception) {
                CallerKeyJudge.Verdict.UNCONFIRMED
            }
            runTimer.cancel(false)
            // A round already closed by the bound or the queue cap records nothing: a late result is dropped (r2 §3.2).
            val open = round.state.compareAndSet(ROUND_OPEN, ROUND_CLOSED) || round.state.compareAndSet(ROUND_COMMITTED, ROUND_CLOSED)
            if (!open) return@execute
            // The settle guards each of its callbacks itself; this outer guard only keeps the thread alive for anything else that might fail.
            try {
                settle(key, round, verdict, gate.nodesDown)
            } catch (e: Exception) {
                GuardFailureLog.warn("judgement settle failed", e)
            }
        }
    }

    /** Records UNCONFIRMED for an abandoned judgement: its late result is not recorded (the round is closed), so nothing is written. */
    private fun abandon(key: String, round: Round) {
        settle(key, round, CallerKeyJudge.Verdict.UNCONFIRMED, false)
    }

    /**
     * Records [verdict] for the key when it is the first; the recorded verdict stands for every later result. Waiters get the recorded one.
     * An unconfirmed verdict is not recorded as settled: it is held (r2 §5.1) and does not end the call. A re-judgement that repeats an unconfirmed
     * verdict is silent: the observer and the first-verdict callback see only a change.
     *
     * [nodesDown] is the round's internal fact. A verified entry of the round then decides with its own pin before anyone is told, so the call is
     * announced once (ruling r4 item 4); waiters without a pin check get unconfirmed from such a release.
     */
    private fun settle(key: String, round: Round, verdict: CallerKeyJudge.Verdict, nodesDown: Boolean) {
        var first = false
        var final = verdict
        var reJudged = false
        var released = false
        var onFirst = round.onFirst
        var waiters: List<Waiter> = emptyList()
        synchronized(lock) {
            if (inFlight[key] === round) inFlight.remove(key)
            waiters = round.waiters.toList()
            val existing = settled[key]
            val prev = unconfirmed.remove(key)
            if (existing != null) {
                final = existing.verdict
                released = existing.offline
            } else if ((generation[round.eoa] ?: 0L) != round.gen) {
                // The account was cleared while this judgement ran: the result is not recorded and does not pass.
                final = CallerKeyJudge.Verdict.UNCONFIRMED
            } else {
                first = true
                reJudged = prev != null
                onFirst = round.onFirst ?: prev?.onFirst
                // A re-check never releases offline and leaves the fact of an earlier round as it was.
                val fact = if (round.recheck) prev?.nodesDown == true else nodesDown
                if (verdict == CallerKeyJudge.Verdict.UNCONFIRMED && !round.recheck && fact && key !in recordRead &&
                    round.pins.any { pinPasses(it) }
                ) {
                    final = CallerKeyJudge.Verdict.PASS_SAME
                    released = true
                }
                if (final == CallerKeyJudge.Verdict.UNCONFIRMED) {
                    unconfirmed[key] = Unconfirmed(
                        round.from, round.expiresAt, prev?.coldUsed ?: false, prev?.acceptUsed ?: false, round.work ?: prev?.work, onFirst, fact,
                    )
                    while (unconfirmed.size > MAX_SETTLED) unconfirmed.remove(unconfirmed.keys.first())
                } else {
                    settled[key] = Settled(final, round.expiresAt, round.from, released)
                    while (settled.size > MAX_SETTLED) settled.remove(settled.keys.first())
                }
            }
        }
        // Each callback runs under its own guard: a failure in one does not stop the others, and the waiters still get the recorded verdict.
        if (first) {
            val repeated = reJudged && final == CallerKeyJudge.Verdict.UNCONFIRMED
            val denied = final == CallerKeyJudge.Verdict.DENY_MISMATCH
            if (denied) guarded("markEnded") { VoiceV4CallStage.markEnded(round.callId, round.sessionId) }
            if (!repeated) guarded("observer") { synchronized(lock) { deliverLocked(round.eoa, round.callId, round.sessionId, round.from, final.wire) } }
            // The note of a deny is written whichever round finds it first (ruling A6).
            if (!reJudged || denied) guarded("onFirst") { onFirst?.invoke(final) }
        }
        for (waiter in waiters) {
            val given = if (released && !waiter.verified) CallerKeyJudge.Verdict.UNCONFIRMED else final
            guarded("waiter") { waiter.onDone(given) }
        }
    }

    /**
     * The accept gate (r2 §5.2, CONFIRM r4 item 2): a passing verdict of this caller is the answer. Otherwise a judgement in flight is waited for, and
     * when the call is then unconfirmed and its one accept re-check is unused, the re-check runs on this thread. All of it within
     * [ACCEPT_RECHECK_MS]; with less than [MIN_RECHECK_MS] left nothing is re-checked. Never on the main thread. Internal: no public parameter.
     */
    fun passedOrRecheckedForAccept(localEoa: String, callId: String, sessionId: String, from: String, nowMs: Long, mainThread: Boolean): Boolean {
        if (passedFor(localEoa, callId, sessionId, from, nowMs)) return true
        if (mainThread) return false
        val key = keyOf(localEoa, callId, sessionId)
        val eoa = localEoa.lowercase()
        val limit = clock() + ACCEPT_RECHECK_MS
        while (true) {
            val done = CountDownLatch(1)
            var own: Round? = null
            var budget = 0L
            var waitFor = false
            synchronized(lock) {
                val running = inFlight[key]
                if (running != null) {
                    if (!sameCaller(running.from, from)) return false
                    running.waiters.add(Waiter(false) { done.countDown() })
                    waitFor = true
                } else {
                    if (passedFor(localEoa, callId, sessionId, from, nowMs)) return true
                    val u = unconfirmed[key] ?: return false
                    budget = limit - clock()
                    if (u.acceptUsed || nowMs > u.expiresAt || u.work == null || !sameCaller(u.from, from) || budget < MIN_RECHECK_MS) return false
                    u.acceptUsed = true
                    val round = Round(eoa, generation[eoa] ?: 0L, callId, sessionId, u.from, u.expiresAt, null, u.work, true, true)
                    round.deadline = limit
                    inFlight[key] = round
                    own = round
                }
            }
            if (waitFor) {
                if (!done.await(maxOf(0L, limit - clock()), TimeUnit.MILLISECONDS)) return false
                continue
            }
            val round = own ?: return false
            val gate = RoundGate({ synchronized(lock) { (generation[eoa] ?: 0L) == round.gen } }, { markRecordRead(key) })
            var verdict = CallerKeyJudge.Verdict.UNCONFIRMED
            try {
                verdict = round.work?.invoke(budget, gate) ?: verdict
            } catch (_: Exception) {
                // A failed re-check stays unconfirmed.
            } finally {
                try {
                    settle(key, round, verdict, false)
                } catch (e: Exception) {
                    GuardFailureLog.warn("accept re-check settle failed", e)
                }
            }
            return passedFor(localEoa, callId, sessionId, from, nowMs)
        }
    }

    private fun passedFor(localEoa: String, callId: String, sessionId: String, from: String, nowMs: Long): Boolean =
        synchronized(lock) { settled[keyOf(localEoa, callId, sessionId)]?.let { sameCaller(it.from, from) } == true } &&
            passed(localEoa, callId, sessionId, nowMs)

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
        val round = Round(eoa, gen, callId, sessionId, from, expiresAt, null, null, false, false)
        settle(keyOf(localEoa, callId, sessionId), round, verdict, false)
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
            recordRead.removeAll { it.startsWith("$eoa|") }
        }
    }

    /** True when this call is kept as a deny. */
    fun denied(localEoa: String, callId: String, sessionId: String, nowMs: Long): Boolean =
        verdict(localEoa, callId, sessionId, nowMs) == CallerKeyJudge.Verdict.DENY_MISMATCH

    /** The verdict of this call while it is not expired, or null when none is known. */
    fun verdict(localEoa: String, callId: String, sessionId: String, nowMs: Long): CallerKeyJudge.Verdict? {
        val (result, category) = synchronized(lock) {
            val key = keyOf(localEoa, callId, sessionId)
            val entry = settled[key]
            when {
                entry == null -> Pair<CallerKeyJudge.Verdict?, String>(null, if (inFlight.containsKey(key)) "WAITING" else "ABSENT")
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

    /** True when this call has a passing verdict that has not expired. The accept gate asks this of the same caller. */
    fun passed(localEoa: String, callId: String, sessionId: String, nowMs: Long): Boolean =
        verdict(localEoa, callId, sessionId, nowMs)?.passed == true
}
