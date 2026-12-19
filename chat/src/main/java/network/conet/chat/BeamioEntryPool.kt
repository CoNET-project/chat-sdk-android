package network.conet.chat

import android.app.Activity
import android.app.Application
import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.os.Bundle
import android.util.Log
import java.io.File
import java.net.URL
import java.util.concurrent.Callable
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ExecutorCompletionService
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.ScheduledFuture
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

/** How a roster entry is reached. */
enum class EntryTransport { HTTP_IP, HTTPS_DOMAIN }

/** Why one send to a node failed. */
enum class EntryFailureKind { NOT_SENT, UNCERTAIN, REDIRECT, INTERCEPTED, HTTP_ERROR, BUSINESS_ERROR }

/** Why no entry could be given. */
enum class EntryUnavailableReason { ROSTER_EMPTY, ALL_EXCLUDED, ALL_UNREACHABLE }

/**
 * What a caller asks [BeamioEntryPool.acquire] for. [allowedDomains] null means any domain.
 * [liveProbe] false looks only at the warm pool and makes no network call.
 */
data class EntryAcquireRequest(
    val allowedDomains: Set<String>? = null,
    val excludeDomains: Set<String> = emptySet(),
    val excludeIps: Set<String> = emptySet(),
    val liveProbe: Boolean = true,
)

/** A checked roster entry. [transport] is the transport to try first. */
data class EntryNode(
    val ip: String,
    val domain: String,
    val armoredPublicKey: String,
    val transport: EntryTransport,
    val latencyMs: Int,
)

/** Exactly one of [entry] and [reason] is set. */
data class EntryAcquireResult(val entry: EntryNode?, val reason: EntryUnavailableReason?) {
    init {
        require((entry == null) != (reason == null)) { "exactly one of entry and reason is set" }
    }
}

/** One send's outcome, reported by the caller. [failureKind] BUSINESS_ERROR never changes the transport state. */
data class EntryOutcomeReport(
    val domain: String,
    val transport: EntryTransport,
    val ok: Boolean,
    val latencyMs: Int? = null,
    val failureKind: EntryFailureKind? = null,
)

/** A validated address to post to, with the transport it uses. */
data class EntryPostTarget(val url: URL, val transport: EntryTransport)

/** Roster snapshot for one decision: the nodes, and whether the table carries this device's verified marker. */
internal class EntryRoster(
    val nodes: List<BeamioChatPgpStore.SiNode>,
    val verified: Boolean,
    val canonical: List<BeamioChatPgpStore.SiNode>? = null,
)

/**
 * Roster read cache. The table is read and parsed again only when its generation changes: every write
 * of the table and every write of the verified marker bumps it. Reads in between cost nothing.
 */
internal class RosterCache(
    private val stamp: () -> Long,
    private val load: () -> Pair<Boolean, List<BeamioChatPgpStore.SiNode>>,
    private val canonical: (List<BeamioChatPgpStore.SiNode>) -> List<BeamioChatPgpStore.SiNode>,
) {
    private class Snapshot(val generation: Long, val roster: EntryRoster)

    @Volatile private var cached: Snapshot? = null

    fun get(): EntryRoster {
        val gen = stamp()
        cached?.let { if (it.generation == gen) return it.roster }
        synchronized(this) {
            cached?.let { if (it.generation == gen) return it.roster }
            // The stamp is read before the load, so a write in between makes the next read load again.
            val (verified, nodes) = load()
            val roster = EntryRoster(nodes, verified, canonical(nodes))
            cached = Snapshot(gen, roster)
            return roster
        }
    }
}

/**
 * Warm pool and selection, independent of Android. The clock, the HTTP
 * transport and the probe executor are injected so tests run without a network or a device.
 */
internal class EntryPoolCore(
    private val clock: () -> Long,
    private val http: EntryHttp,
    private val probes: ExecutorService,
    private val liveProbes: ExecutorService = probes,
    /** Receives a fixed reason name when plain HTTP is not used for a node, once per change. */
    private val plainLog: (String) -> Unit = {},
) : EntryOutcomeSink {
    private data class Entry(val ip: String, val domain: String, val transport: EntryTransport, val latencyMs: Int, val checkedAt: Long)

    internal val transport = EntryTransportState(clock)
    private val ready = ConcurrentHashMap<String, Entry>()
    private val ipOfDomain = ConcurrentHashMap<String, String>()
    private val reasonNoted = ConcurrentHashMap<String, String>()
    @Volatile private var lastPlainFailKind: EntryFailureKind? = null
    private val recent = ArrayDeque<String>()
    private val lock = Any()

    /** No usable network now: a failed probe then records nothing about the node. */
    @Volatile private var offline = false

    fun setOffline(value: Boolean) {
        offline = value
    }

    val readyCount: Int get() = ready.size

    /** Canonical nodes: normalized IP, valid domain, one per domain. */
    fun candidates(nodes: List<BeamioChatPgpStore.SiNode>): List<BeamioChatPgpStore.SiNode> {
        val seen = HashSet<String>()
        val out = ArrayList<BeamioChatPgpStore.SiNode>()
        for (node in nodes) {
            val ip = BeamioSiCipherPost.normalizeIp(node.ip) ?: continue
            val domain = BeamioSiEndpoint.host(node.domain) ?: continue
            if (!seen.add(domain)) continue
            ipOfDomain[domain] = ip
            out.add(node.copy(ip = ip, domain = domain))
        }
        return out
    }

    /**
     * Transports to try for [domain] at [ip] in order. Same rule as iOS: https only while the table is unverified,
     * the IP is IPv6, or the node or network is degraded. Otherwise the transport the last probe found is used,
     * and plain HTTP first when the node was never probed. A failed plain probe is not a degrade.
     */
    fun plan(domain: String, ip: String, verified: Boolean, singleAttempt: Boolean): List<EntryTransport> {
        val d = BeamioSiEndpoint.host(domain) ?: return emptyList()
        val degraded = !verified || ip.contains(':') || !transport.httpAllowed(d)
        val probedHttps = ready[d]?.transport == EntryTransport.HTTPS_DOMAIN
        val plainOk = !degraded && !probedHttps
        noteReason(d, if (plainOk) null else plainBlockReason(ip, verified, degraded))
        val all = if (plainOk) {
            listOf(EntryTransport.HTTP_IP, EntryTransport.HTTPS_DOMAIN)
        } else {
            listOf(EntryTransport.HTTPS_DOMAIN)
        }
        return if (singleAttempt) all.take(1) else all
    }

    /** Fixed name for why plain HTTP is not used now. Never carries an IP, a domain or an account. */
    private fun plainBlockReason(ip: String, verified: Boolean, degraded: Boolean): String = when {
        ip.isBlank() -> "no_ip"
        !verified -> "unverified_table"
        ip.contains(':') || !isPublicUnicastIp(ip) -> "not_public_ipv4"
        degraded && transport.globalDown() -> "global_degraded"
        degraded -> "node_degraded"
        else -> "probed_https"
    }

    /** Logs a change of the reason only; a null reason means plain HTTP is allowed. */
    private fun noteReason(d: String, reason: String?) {
        if (reason == null) {
            if (reasonNoted.remove(d) != null) plainLog("plain_allowed")
            return
        }
        if (reasonNoted.put(d, reason) != reason) plainLog(reason)
    }

    fun acquire(roster: EntryRoster, req: EntryAcquireRequest): EntryAcquireResult {
        val nodes = roster.canonical ?: candidates(roster.nodes)
        if (nodes.isEmpty()) return unavailable(EntryUnavailableReason.ROSTER_EMPTY)
        val allowed = req.allowedDomains?.mapNotNull { BeamioSiEndpoint.host(it) }?.toSet()
        val excludedDomains = req.excludeDomains.mapNotNull { BeamioSiEndpoint.host(it) }.toSet()
        val excludedIps = req.excludeIps.mapNotNull { BeamioSiCipherPost.normalizeIp(it) }.toSet()
        val pre = nodes.filter { n ->
            (allowed == null || n.domain in allowed) && n.domain !in excludedDomains && n.ip !in excludedIps
        }
        if (pre.isEmpty()) return unavailable(EntryUnavailableReason.ALL_EXCLUDED)
        val usable = pre.filter { !transport.isUnavailable(it.domain) }
        if (usable.isEmpty()) return unavailable(EntryUnavailableReason.ALL_UNREACHABLE)
        warmPick(usable, roster.verified)?.let { return EntryAcquireResult(it, null) }
        if (!req.liveProbe) return unavailable(EntryUnavailableReason.ALL_UNREACHABLE)
        return liveProbe(usable, roster.verified)
    }

    /** Warm entries only, for a call that must not probe. Returns the IP, or null. */
    fun takeIp(allowedIps: Set<String>, excludingIps: Set<String>): String? {
        val now = clock()
        val fresh = ready.values.filter {
            it.ip in allowedIps && it.ip !in excludingIps && now - it.checkedAt < ENTRY_MAX_AGE_MS &&
                !transport.isUnavailable(it.domain)
        }
        if (fresh.isEmpty()) return null
        return synchronized(lock) {
            val pick = (fresh.filter { it.domain !in recent }.ifEmpty { fresh }).random()
            remember(pick.domain)
            pick.ip
        }
    }

    fun warmIps(): Set<String> {
        val now = clock()
        return ready.values.filter { now - it.checkedAt < ENTRY_MAX_AGE_MS && !transport.isUnavailable(it.domain) }
            .map { it.ip }.toSet()
    }

    /** A send through [ip] failed on HTTPS: the node is recorded as an HTTPS failure, warm or not. */
    fun reportFailureIp(ip: String) {
        val domains = (ipOfDomain.entries.filter { it.value == ip }.map { it.key } +
            ready.values.filter { it.ip == ip }.map { it.domain }).toSet()
        domains.forEach { domain ->
            reportOutcome(EntryOutcomeReport(domain, EntryTransport.HTTPS_DOMAIN, false, null, EntryFailureKind.HTTP_ERROR))
        }
    }

    fun dropIps(ips: Set<String>) {
        ready.values.filter { it.ip in ips }.forEach { ready.remove(it.domain) }
    }

    fun isIpUnreachable(ip: String): Boolean =
        ipOfDomain.entries.any { it.value == ip && transport.isUnavailable(it.key) }

    fun networkChanged() {
        ready.clear()
        transport.clearAll()
    }

    /** Validated addresses for [domain], from a roster snapshot. Empty for a domain outside the table. */
    fun postTargets(roster: EntryRoster, domain: String, singleAttempt: Boolean): List<EntryPostTarget> {
        val d = BeamioSiEndpoint.host(domain) ?: return emptyList()
        val node = (roster.canonical ?: candidates(roster.nodes)).firstOrNull { it.domain == d } ?: return emptyList()
        return plan(d, node.ip, roster.verified, singleAttempt).mapNotNull { transport ->
            val url = when (transport) {
                EntryTransport.HTTP_IP -> httpIpUrl(node.ip, "/post")
                EntryTransport.HTTPS_DOMAIN -> BeamioSiEndpoint.postUrl(d)?.let { URL(it) }
            }
            url?.let { EntryPostTarget(it, transport) }
        }
    }

    fun reportOutcome(report: EntryOutcomeReport) {
        val d = BeamioSiEndpoint.host(report.domain) ?: return
        if (report.ok) {
            report.latencyMs?.let { latency ->
                ready[d]?.let { ready[d] = it.copy(latencyMs = latency) }
            }
            transport.noteTransport(d, report.transport)
            return
        }
        if (report.failureKind == EntryFailureKind.BUSINESS_ERROR) return
        when (report.transport) {
            EntryTransport.HTTP_IP -> {
                report.failureKind?.let { kind ->
                    if (kind != lastPlainFailKind) {
                        lastPlainFailKind = kind
                        plainLog("plain_send_failed kind=${kind.name}")
                    }
                }
                transport.markHttpDown(d)
                transport.noteTransport(d, EntryTransport.HTTPS_DOMAIN)
            }
            EntryTransport.HTTPS_DOMAIN -> {
                ready.remove(d)
                transport.markUnavailable(d)
                transport.noteTransport(d, EntryTransport.HTTPS_DOMAIN)
            }
        }
    }

    /** Background refresh: keep up to [TARGET_READY] checked entries and rotate the oldest. */
    fun refresh(roster: EntryRoster) {
        val nodes = roster.canonical ?: candidates(roster.nodes)
        val domains = nodes.map { it.domain }.toSet()
        ready.keys.filter { it !in domains }.forEach { ready.remove(it) }
        val now = clock()
        val staleDomains = ready.values.filter { now - it.checkedAt > ENTRY_MAX_AGE_MS }.map { it.domain }.toMutableSet()
        if (ready.size >= TARGET_READY) {
            ready.values.minByOrNull { it.checkedAt }?.let { oldest ->
                ready.remove(oldest.domain)
                staleDomains.remove(oldest.domain)
            }
        }
        val have = ready.keys.toSet()
        val need = (TARGET_READY - have.size + staleDomains.size).coerceAtLeast(0)
        val stale = nodes.filter { it.domain in staleDomains }
        val fresh = nodes.filter { it.domain !in have && it.domain !in staleDomains }.shuffled().take(need + 2)
        val jobs = (stale + fresh).map { node ->
            node to probes.submit(Callable { probe(node, roster.verified) })
        }
        for ((node, job) in jobs) {
            val entry = try {
                job.get(PROBE_WAIT_MS, TimeUnit.MILLISECONDS)
            } catch (_: Exception) {
                null
            }
            if (entry != null && entry.latencyMs <= MAX_LATENCY_MS) record(entry) else ready.remove(node.domain)
        }
        if (ready.size > TARGET_READY) {
            val keep = ready.values.sortedBy { it.latencyMs }.take(TARGET_READY).map { it.domain }.toSet()
            ready.keys.filter { it !in keep }.forEach { ready.remove(it) }
        }
    }

    private fun warmPick(usable: List<BeamioChatPgpStore.SiNode>, verified: Boolean): EntryNode? {
        val byDomain = usable.associateBy { it.domain }
        val now = clock()
        val fresh = ready.values.filter {
            val node = byDomain[it.domain]
            node != null && node.ip == it.ip && now - it.checkedAt < ENTRY_MAX_AGE_MS && !transport.isUnavailable(it.domain)
        }
        if (fresh.isEmpty()) return null
        val pick = synchronized(lock) {
            val chosen = (fresh.filter { it.domain !in recent }.ifEmpty { fresh }).random()
            remember(chosen.domain)
            chosen
        }
        return entryNode(byDomain.getValue(pick.domain), verified, pick.latencyMs)
    }

    private fun liveProbe(usable: List<BeamioChatPgpStore.SiNode>, verified: Boolean): EntryAcquireResult {
        val picks = usable.shuffled().take(PROBE_PARALLEL)
        val byDomain = usable.associateBy { it.domain }
        // Live probes run on their own executor, so a stuck background round cannot starve them.
        val completion = ExecutorCompletionService<Entry?>(liveProbes)
        picks.forEach { node ->
            completion.submit(Callable {
                // A live answer slower than the limit is not used, and is not kept in the warm set either.
                probe(node, verified)?.takeIf { it.latencyMs <= EntryTransportRules.MAX_LATENCY_MS }?.also { record(it) }
            })
        }
        val deadline = System.nanoTime() + PROBE_WAIT_MS * 1_000_000L
        var pending = picks.size
        while (pending > 0) {
            val leftMs = (deadline - System.nanoTime()) / 1_000_000L
            if (leftMs <= 0) break
            val done = completion.poll(leftMs, TimeUnit.MILLISECONDS) ?: break
            pending--
            val entry = try {
                done.get()
            } catch (_: Exception) {
                null
            } ?: continue
            val node = byDomain[entry.domain] ?: continue
            return EntryAcquireResult(entryNode(node, verified, entry.latencyMs), null)
        }
        return unavailable(EntryUnavailableReason.ALL_UNREACHABLE)
    }

    /**
     * Rule: `GET http://<IP>/` first when the table is verified and the domain is not degraded,
     * then `GET https://<domain>/` (2xx or 4xx passes). Returns the passing transport and its latency.
     *
     * A failed plain probe only decides the transport of this probe. It does not degrade the node and does
     * not count toward the global rule: only a real send over plain HTTP records a plain failure (as on iOS).
     */
    private fun probe(node: BeamioChatPgpStore.SiNode, verified: Boolean): Entry? {
        val d = node.domain
        if (verified && transport.httpAllowed(d) && !node.ip.contains(':')) {
            val url = httpIpUrl(node.ip, "/")
            if (url != null) {
                val started = clock()
                val code = http.get(url, EntryTransportRules.PROBE_MS)
                if (code in 200..299) {
                    return Entry(node.ip, d, EntryTransport.HTTP_IP, (clock() - started).toInt(), clock())
                }
            }
        }
        val url = BeamioSiEndpoint.probeUrl(d)
        if (url == null) {
            if (!offline) transport.markUnavailable(d)
            return null
        }
        val started = clock()
        val code = http.get(url, EntryTransportRules.PROBE_MS)
        if (code in 200..299 || code in 400..499) {
            return Entry(node.ip, d, EntryTransport.HTTPS_DOMAIN, (clock() - started).toInt(), clock())
        }
        // While offline a failed probe says nothing about the node.
        if (!offline) transport.markUnavailable(d)
        return null
    }

    private fun record(entry: Entry) {
        ready[entry.domain] = entry
        transport.noteTransport(entry.domain, entry.transport)
    }

    private fun entryNode(node: BeamioChatPgpStore.SiNode, verified: Boolean, latencyMs: Int): EntryNode {
        val first = plan(node.domain, node.ip, verified, singleAttempt = false).firstOrNull() ?: EntryTransport.HTTPS_DOMAIN
        return EntryNode(node.ip, node.domain, node.armoredPublicKey, first, latencyMs)
    }

    private fun remember(domain: String) {
        recent.addLast(domain)
        while (recent.size > RECENT_AVOID) recent.removeFirst()
    }

    private fun unavailable(reason: EntryUnavailableReason) = EntryAcquireResult(null, reason)

    override fun outcome(
        domain: String,
        transport: EntryTransport,
        ok: Boolean,
        latencyMs: Int?,
        failureKind: EntryFailureKind?,
    ) {
        reportOutcome(EntryOutcomeReport(domain, transport, ok, latencyMs, failureKind))
    }

    override fun httpRescued(domain: String) {
        BeamioSiEndpoint.host(domain)?.let { transport.rescued(it) }
    }

    companion object {
        const val TARGET_READY = 8
        const val MAX_LATENCY_MS = 1_500
        const val ENTRY_MAX_AGE_MS = 90_000L
        const val RECENT_AVOID = 3
        const val PROBE_PARALLEL = 6

        /** Two serial probes (2 s each) plus slack. */
        const val PROBE_WAIT_MS = 4_500L
    }
}

/**
 * Warm entry pool for SI POSTs and the SSE listen. Keeps up to eight roster entries
 * that answered a bare `GET` recently. Runs only while the SDK is active: an activity of the app
 * is started, or the shell holds it (ringing, dialing, in a call, push wake). A shell asks
 * [acquire] for a checked entry; a call path that must not wait asks with `liveProbe = false`.
 */
object BeamioEntryPool {
    private const val TAG = "BeamioEntryPool"
    private const val TICK_MS = 15_000L

    /** Earlier SDKs kept a 30-minute copy of the warm set here. It is removed on first start. */
    private const val LEGACY_CACHE_FILE = "conet-entry-pool.txt"

    private val lock = Any()
    private val holds = mutableSetOf<String>()

    /** Identity of the default network, as the SDK's own callback reports it. */
    private val netWatch = NetworkWatch<Network>()

    @Volatile private var app: Context? = null
    @Volatile private var startedActivities = 0
    private val attached = AtomicBoolean(false)
    private val ticking = AtomicBoolean(false)

    private val scheduler = Executors.newSingleThreadScheduledExecutor { r ->
        Thread(r, "conet-entry-pool").apply { isDaemon = true }
    }
    private val probes = Executors.newFixedThreadPool(EntryPoolCore.PROBE_PARALLEL) { r ->
        Thread(r, "conet-entry-probe").apply { isDaemon = true }
    }
    /** Live probes for a call: their own threads, apart from the background round. */
    private val liveProbes = Executors.newFixedThreadPool(EntryPoolCore.PROBE_PARALLEL) { r ->
        Thread(r, "conet-entry-live").apply { isDaemon = true }
    }
    private val core = EntryPoolCore({ System.currentTimeMillis() }, UrlEntryHttp, probes, liveProbes)
    private val warmTask = CoalescedTask(scheduler) { tick() }
    private val rosterCache = RosterCache(
        stamp = { BeamioChatPgpStore.rosterGeneration() },
        load = { loadRosterNow() },
        canonical = { core.candidates(it) },
    )
    private var future: ScheduledFuture<*>? = null

    /** Shell: once per process (Application, Activity or service context). */
    fun attach(context: Context) {
        val application = context.applicationContext as? Application ?: return
        app = application
        if (!attached.compareAndSet(false, true)) return
        runCatching { File(application.filesDir, LEGACY_CACHE_FILE).delete() }
        application.registerActivityLifecycleCallbacks(object : Application.ActivityLifecycleCallbacks {
            override fun onActivityStarted(activity: Activity) {
                startedActivities++
                activityChanged()
            }

            override fun onActivityStopped(activity: Activity) {
                startedActivities = (startedActivities - 1).coerceAtLeast(0)
                activityChanged()
            }

            override fun onActivityCreated(activity: Activity, savedInstanceState: Bundle?) {}
            override fun onActivityResumed(activity: Activity) {}
            override fun onActivityPaused(activity: Activity) {}
            override fun onActivitySaveInstanceState(activity: Activity, outState: Bundle) {}
            override fun onActivityDestroyed(activity: Activity) {}
        })
        registerNetworkWatch(application)
        // Attached from a started activity (e.g. MainActivity.onCreate → onStart follows).
        activityChanged()
    }

    private fun registerNetworkWatch(application: Application) {
        try {
            val cm = application.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager ?: return
            cm.registerDefaultNetworkCallback(object : ConnectivityManager.NetworkCallback() {
                // The first network after start only records. A switch, or a restore after a loss, clears the warm set
                // and refreshes it. Losing another network changes nothing. See NetworkWatch.
                override fun onAvailable(network: Network) {
                    val event: NetEvent
                    val offlineNow: Boolean
                    synchronized(lock) {
                        event = netWatch.onAvailable(network)
                        offlineNow = netWatch.offline
                    }
                    core.setOffline(offlineNow)
                    if (event == NetEvent.CHANGED) networkChanged()
                }

                override fun onLost(network: Network) {
                    val event: NetEvent
                    val offlineNow: Boolean
                    synchronized(lock) {
                        event = netWatch.onLost(network)
                        offlineNow = netWatch.offline
                    }
                    core.setOffline(offlineNow)
                    if (event == NetEvent.LOST) networkChanged()
                }
            })
        } catch (e: Exception) {
            // No ACCESS_NETWORK_STATE: the transport state then ages out by its own 120 s limit.
            Log.w(TAG, "network watch unavailable: ${e.javaClass.simpleName}")
        }
    }

    /** Shell: true while a call rings, dials or is up (checked on every refresh). */
    @Volatile var holdWhile: (() -> Boolean)? = null

    val isActive: Boolean
        get() = startedActivities > 0 || synchronized(lock) { holds.isNotEmpty() } ||
            (try { holdWhile?.invoke() == true } catch (_: Exception) { false })

    /** Keep warming while [reason] holds (e.g. `"call"`, `"incomingCall"`). */
    fun hold(reason: String) {
        val added = synchronized(lock) { holds.add(reason) }
        if (added) activityChanged()
    }

    fun release(reason: String) {
        val removed = synchronized(lock) { holds.remove(reason) }
        if (removed) activityChanged()
    }

    /** Refresh now (push wake, node table change). Requests made while one is queued or running become one run. */
    fun warmNow() {
        warmTask.request()
    }

    private fun activityChanged() {
        scheduler.execute {
            if (isActive) {
                if (future == null) {
                    future = scheduler.scheduleWithFixedDelay({ tick() }, 0, TICK_MS, TimeUnit.MILLISECONDS)
                }
            } else {
                future?.cancel(false)
                future = null
            }
        }
    }

    /** Network changed: forget degrade and unavailable records, empty the warm set, and refresh at once. Internal: the SDK's own callback calls it. */
    internal fun networkChanged() {
        core.networkChanged()
        warmNow()
    }

    /**
     * A warm entry inside [allowed], outside [excluding] (IP sets), preferably not one of the last few used.
     * Never probes and never returns a stale or unchecked entry.
     */
    fun take(allowed: Set<String>, excluding: Set<String>): String? = core.takeIp(allowed, excluding)

    /** A send through [ip] failed on HTTPS: drop it until a later probe brings it back. */
    fun reportFailure(ip: String) = core.reportFailureIp(ip)

    /** IPs that answered a probe lately (e.g. to prefer a live voice relay). */
    fun warmIps(): Set<String> = core.warmIps()

    /** Node table changed: removed IPs leave the pool now; new ones are probed first. */
    fun nodesChanged(removed: Set<String>) {
        core.dropIps(removed)
        warmNow()
    }

    val readyCount: Int get() = core.readyCount

    /** Blocking. Chooses a checked entry from the verified table. */
    fun acquire(request: EntryAcquireRequest): EntryAcquireResult {
        if (app == null) return EntryAcquireResult(null, EntryUnavailableReason.ROSTER_EMPTY)
        return core.acquire(rosterCache.get(), request)
    }

    /** Blocking. Same rules as [acquire], over a caller-given node list. */
    internal fun acquireFrom(nodes: List<BeamioChatPgpStore.SiNode>, request: EntryAcquireRequest): EntryAcquireResult =
        core.acquire(EntryRoster(nodes, verifiedNow()), request)

    /** Reports one send's outcome; this drives degrade, removal and the 120 s records. */
    fun reportOutcome(report: EntryOutcomeReport) = core.reportOutcome(report)

    /**
     * Validated addresses for [domain] in order (plain HTTP first when allowed).
     * [singleAttempt] true gives only the first. A domain outside the verified table gives nothing.
     */
    fun postTargets(domain: String, singleAttempt: Boolean = false): List<EntryPostTarget> =
        core.postTargets(rosterCache.get(), domain, singleAttempt)

    /** Internal: the outcome sink and the HTTP transport used by the send path. */
    internal fun outcomeSink(): EntryOutcomeSink = core
    internal fun http(): EntryHttp = UrlEntryHttp
    internal fun verifiedNow(): Boolean = rosterCache.get().verified
    internal fun isIpUnreachable(ip: String): Boolean = core.isIpUnreachable(ip)
    internal fun transportEpoch(domain: String): Long = core.transport.epoch(BeamioSiEndpoint.host(domain) ?: domain)
    internal fun plan(domain: String, ip: String, singleAttempt: Boolean): List<EntryTransport> =
        core.plan(domain, ip, verifiedNow(), singleAttempt)
    internal fun canonicalNodes(nodes: List<BeamioChatPgpStore.SiNode>): List<BeamioChatPgpStore.SiNode> =
        core.candidates(nodes)

    /** Table and verified marker as stored; read on a cache miss only. */
    private fun loadRosterNow(): Pair<Boolean, List<BeamioChatPgpStore.SiNode>> {
        val ctx = app ?: return false to emptyList()
        return BeamioGuardianNodeWatch.tableVerified(ctx) to BeamioChatPgpStore.loadSiNodes(ctx)
    }

    /** On the scheduler thread. */
    private fun tick() {
        val ctx = app ?: return
        if (!isActive) {
            activityChanged()  // stops the timer
            return
        }
        if (!ticking.compareAndSet(false, true)) return
        try {
            // The node table check rides on the same activity (no polling while inactive).
            BeamioGuardianNodeWatch.tick(ctx)
            core.refresh(rosterCache.get())
        } catch (e: Exception) {
            Log.w(TAG, "refresh failed: ${e.javaClass.simpleName}")
        } finally {
            ticking.set(false)
        }
    }
}
