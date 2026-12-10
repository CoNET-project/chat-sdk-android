package network.conet.chat

/**
 * Per-call entry pool for media frames (A-1 + B6 §4 C1 / C1a / C1b).
 *
 * Every frame still goes through a random entry, but only among a few entries
 * picked at random for this call whose post times are close to the fastest.
 * Mixing a 300 ms entry with a 700 ms one put a third of the frames out of
 * order at the peer. A new call picks a new set; the set is thrown away when
 * the call ends.
 *
 * Failure handling (C1a) no longer drops an entry on the first transport
 * failure: business JSON errors only rotate; transport failures cool for
 * [ENTRY_TRANSPORT_COOLDOWN_MS] and count only when another entry in the same
 * frame succeeded; three counted failures drop the entry for the call.
 *
 * Distinct from [BeamioEntryPool] (warm GET pool for one-shot POSTs).
 * Media uplink remains host-owned; hosts may adopt this pool without changing
 * the bridge or wire format.
 */

/** Post-time samples an entry needs before it is judged. */
const val ENTRY_BAND_MIN_SAMPLES = 3
/**
 * Kept: average ≤ fastest × ratio + slack. Narrower than one 80 ms frame, so
 * frames on different band entries rarely overtake each other.
 */
const val ENTRY_BAND_RATIO = 1.0
const val ENTRY_BAND_SLACK_MS = 50
/** Latency-band floor while warming / pairing (A-1). C1b uses a dynamic floor. */
const val ENTRY_BAND_MIN_KEEP = 2
/** Look for more candidates until this many are close to the fastest. */
const val ENTRY_BAND_WANT = 3
/** One pick in this many measures a not-yet-measured candidate. */
const val ENTRY_BAND_PROBE_EVERY = 8
/** Entries tried at the start of a call (and refilled to). */
const val ENTRY_POOL_TARGET = 6
/** Candidates tried per call at most while looking for close entries. */
const val ENTRY_POOL_MAX_TRIED = 12

/**
 * Transport-layer cooldown after a connection/RST/timeout/5xx (C1a).
 * During the window [next] will not pick that entry.
 */
const val ENTRY_TRANSPORT_COOLDOWN_MS = 3000L
/** Counted transport failures in one call before the entry is dropped (C1a). */
const val ENTRY_TRANSPORT_FAIL_LIMIT = 3
/** Soft client rate limit per entry per second (C1b; node accept cap is 20). */
const val ENTRY_MAX_POSTS_PER_SEC = 15
/**
 * When available pool entries fall below this and the try budget is spent,
 * the rest of the call falls back to full-table random among eligible entries (C1).
 */
const val ENTRY_FALLBACK_MIN_AVAILABLE = 2

private const val ENTRY_POOL_MIN = 3
private const val EWMA_KEEP = 0.7

/** Entry that carries a domain identity (IP or roster key). */
fun interface VoiceEntryNode {
    fun domain(): String
}

/**
 * How one media-frame attempt against an entry finished (B6 §4 C1a).
 * Internal only — hosts report raw HTTP / body fields via [VoiceEntryPool.record].
 */
internal enum class VoiceEntryAttemptKind {
    /** HTTP 2xx with accepted body; latency updates EWMA. */
    Success,
    /**
     * HTTP 200 with a JSON error the relay/node understands.
     * Rotate only — no drop, no cooldown, no counted failure.
     */
    Business,
    /**
     * Connection closed/RST, empty response, network/timeout, or HTTP 5xx.
     * Cool [ENTRY_TRANSPORT_COOLDOWN_MS]; count a failure only when another
     * attempt in the same frame was [Success]; three counted failures drop.
     */
    Transport,
    /**
     * Entry is no longer eligible (left the node table, became a mailbox or
     * the target relay). Remove immediately without counting a failure.
     */
    Disqualified,
}

/** One classified attempt; internal companion to [VoiceEntryAttemptKind]. */
internal data class VoiceEntryAttempt(
    val domain: String,
    val kind: VoiceEntryAttemptKind,
    /** Wall post time in ms; used only when [kind] is [VoiceEntryAttemptKind.Success]. */
    val ms: Double = 0.0,
)

/**
 * Classify a raw HTTP / body outcome into [VoiceEntryAttemptKind] (C1a).
 * Business = HTTP 200 with a non-blank JSON error code; Success = 2xx with no
 * business code; everything else is Transport.
 */
internal fun classifyVoiceEntryAttempt(
    httpStatus: Int?,
    gotResponse: Boolean,
    businessErrorCode: String?,
): VoiceEntryAttemptKind {
    val code = businessErrorCode?.trim().orEmpty()
    if (gotResponse && httpStatus == 200 && code.isNotEmpty()) {
        return VoiceEntryAttemptKind.Business
    }
    if (gotResponse && httpStatus != null && httpStatus in 200..299 && code.isEmpty()) {
        return VoiceEntryAttemptKind.Success
    }
    return VoiceEntryAttemptKind.Transport
}

/**
 * C1b dynamic band floor: max(2, ceil(callPostsPerSec / 15)).
 * Rate is the call-wide POST count in the last wall-clock second.
 */
internal fun entryRateBandMinKeep(callPostsPerSec: Int): Int {
    val rate = callPostsPerSec.coerceAtLeast(0)
    val need = kotlin.math.ceil(rate / ENTRY_MAX_POSTS_PER_SEC.toDouble()).toInt()
    return maxOf(ENTRY_BAND_MIN_KEEP, need)
}

/**
 * Entries allowed to carry the next frame. [pickIndex] counts picks in this call.
 * Warm-up (first target × min-samples picks, or fewer than two measured): all.
 */
internal fun entryLatencyBand(
    entries: List<String>,
    ewma: Map<String, Double>,
    samples: Map<String, Int>,
    pickIndex: Int,
    poolTarget: Int = ENTRY_POOL_TARGET,
): List<String> {
    if (entries.size <= ENTRY_BAND_MIN_KEEP) return entries
    val measured = entries.filter { (samples[it] ?: 0) >= ENTRY_BAND_MIN_SAMPLES }
    if (pickIndex < poolTarget * ENTRY_BAND_MIN_SAMPLES || measured.size < ENTRY_BAND_MIN_KEEP) {
        return entries
    }
    val group = closeGroup(measured, ewma)
    val keep = if (group.size >= ENTRY_BAND_MIN_KEEP) {
        group
    } else {
        sortedByTime(measured, ewma).take(ENTRY_BAND_MIN_KEEP)
    }
    val unmeasured = entries.filter { (samples[it] ?: 0) < ENTRY_BAND_MIN_SAMPLES }
    if (unmeasured.isNotEmpty() && pickIndex % ENTRY_BAND_PROBE_EVERY == ENTRY_BAND_PROBE_EVERY - 1) {
        return listOf(unmeasured[(pickIndex / ENTRY_BAND_PROBE_EVERY) % unmeasured.size])
    }
    return keep
}

private fun sortedByTime(entries: List<String>, ewma: Map<String, Double>): List<String> =
    entries.sortedBy { ewma[it] ?: Double.POSITIVE_INFINITY }

/**
 * The fastest group of entries whose times lie within the band of its first
 * (fastest) member and that has at least two members; else the fastest alone.
 * A lone fast entry does not pull a much slower partner into the band.
 */
private fun closeGroup(measured: List<String>, ewma: Map<String, Double>): List<String> {
    val sorted = sortedByTime(measured, ewma)
    for (i in sorted.indices) {
        val anchor = ewma[sorted[i]] ?: Double.POSITIVE_INFINITY
        val limit = anchor * ENTRY_BAND_RATIO + ENTRY_BAND_SLACK_MS
        val group = sorted.drop(i).filter { (ewma[it] ?: Double.POSITIVE_INFINITY) <= limit }
        if (group.size >= ENTRY_BAND_MIN_KEEP) return group
    }
    return sorted.take(1)
}

/** Measured entries in the band (the close group; one entry when none pairs up). */
internal fun entriesCloseToFastest(
    entries: List<String>,
    ewma: Map<String, Double>,
    samples: Map<String, Int>,
): List<String> {
    val measured = entries.filter { (samples[it] ?: 0) >= ENTRY_BAND_MIN_SAMPLES }
    if (measured.isEmpty()) return emptyList()
    return closeGroup(measured, ewma)
}

/** Random member of [band], not [last] when there is a choice. */
internal fun pickFromBand(
    band: List<String>,
    last: String?,
    random: () -> Double = { Math.random() },
): String? {
    if (band.isEmpty()) return null
    val choices = if (band.size > 1 && last != null) band.filter { it != last } else band
    val list = if (choices.isNotEmpty()) choices else band
    val idx = kotlin.math.floor(random() * list.size).toInt().coerceIn(0, list.lastIndex)
    return list[idx]
}

/**
 * Per-call entry pool for media frames. Holds no state beyond the call.
 *
 * [pickCandidates] returns random candidates, none in [exclude] (the SDK's
 * healthy-entry picker). Synchronous so JVM unit tests need no coroutines;
 * hosts may wrap a network picker on a background thread.
 *
 * Hosts call [record] once per attempt. Pass [VoiceEntryPool.record]'s
 * `frameHadOtherSuccess` when another entry in the same frame already succeeded.
 */
class VoiceEntryPool<N : VoiceEntryNode>(
    private val pickCandidates: (count: Int, exclude: Set<String>) -> List<N>,
    private val random: () -> Double = { Math.random() },
) {
    private val lock = Any()
    private val nodes = mutableListOf<N>()
    private val ewma = HashMap<String, Double>()
    private val samples = HashMap<String, Int>()
    private val dropped = HashSet<String>()
    private val transportFailCounts = HashMap<String, Int>()
    private val coolUntilMs = HashMap<String, Long>()
    private val postTimesMs = HashMap<String, ArrayDeque<Long>>()
    /** Call-wide POST times for C1b dynamic band floor (last 1 s window). */
    private val callPostTimesMs = ArrayDeque<Long>()
    private var last: String? = null
    private var pickIndex = 0
    private var tried = 0
    private var refilling = false
    private var fullTableFallback = false

    val size: Int get() = synchronized(lock) { nodes.size }

    /** Entry for the next frame; never one in [exclude] (relay, mailboxes, already tried). */
    fun next(exclude: Set<String>, nowMs: Long? = null): N? = synchronized(lock) {
        val now = nowMs ?: System.currentTimeMillis()
        expireCooldowns(now)
        maybeEnterFullTableFallback(exclude, now)
        if (fullTableFallback) {
            return nextFullTable(exclude, now)
        }
        if (nodes.count { selectable(it.domain(), exclude, now) } < ENTRY_POOL_MIN) {
            refill(exclude, closer = false)
        } else if (needsCloserEntries(exclude)) {
            refill(exclude, closer = true)
        }
        maybeEnterFullTableFallback(exclude, now)
        if (fullTableFallback) {
            return nextFullTable(exclude, now)
        }
        val avail = nodes.filter { selectable(it.domain(), exclude, now) }
        if (avail.isEmpty()) return null
        val availDomains = avail.map { it.domain() }
        val band = entryLatencyBand(availDomains, ewma, samples, pickIndex)
        val isProbeSlot = isProbeBand(band, availDomains)
        val rateBand = expandBandForRate(band, availDomains, now, isProbeSlot)
        // Prefer entries still under the soft per-second cap (C1b).
        val underCap = rateBand.filter { postsInLastSecond(it, now) < ENTRY_MAX_POSTS_PER_SEC }
        val pickBand = if (underCap.isNotEmpty()) underCap else rateBand
        pickIndex += 1
        val domain = pickFromBand(pickBand, last, random) ?: return null
        last = domain
        notePost(domain, now)
        return avail.firstOrNull { it.domain() == domain }
    }

    /**
     * Report one entry attempt. The 3-argument form `(domain, ms, ok)` stays
     * valid: success updates EWMA and clears cooldown; `ok == false` cools
     * without counting (no same-frame success).
     *
     * Business (rotate only): `gotResponse` and HTTP 200 and a non-blank
     * [businessError]. That wins even when [ok] is true, so a mis-reported
     * success does not move EWMA.
     * Success: not business and [ok] is true. Clears this domain's cooldown,
     * then updates EWMA when [ms] is finite and non-negative and the domain
     * is still in the pool.
     * Transport: every other `ok == false` (disconnect, empty body, 4xx, 5xx,
     * HTTP 200 with a blank business error). Cools [ENTRY_TRANSPORT_COOLDOWN_MS].
     * Counts a failure only when [frameHadOtherSuccess] is true.
     */
    fun record(
        domain: String,
        ms: Double,
        ok: Boolean,
        httpStatus: Int? = null,
        gotResponse: Boolean = false,
        businessError: String? = null,
        frameHadOtherSuccess: Boolean = false,
        nowMs: Long? = null,
    ) = synchronized(lock) {
        val code = businessError?.trim().orEmpty()
        if (gotResponse && httpStatus == 200 && code.isNotEmpty()) return
        if (ok) {
            applySuccess(domain, ms)
            return
        }
        val clock = nowMs ?: System.currentTimeMillis()
        applyTransport(domain, countFailure = frameHadOtherSuccess, atMs = clock)
    }

    /** Remove [domain] immediately (C1 “no longer eligible”); no failure count. */
    fun disqualify(domain: String) = synchronized(lock) {
        removeEntry(domain, countAsDrop = true)
    }

    private fun selectable(domain: String, exclude: Set<String>, now: Long): Boolean {
        if (domain in exclude) return false
        val until = coolUntilMs[domain]
        if (until != null && until > now) return false
        return true
    }

    private fun expireCooldowns(now: Long) {
        val done = coolUntilMs.filter { it.value <= now }.keys.toList()
        for (d in done) coolUntilMs.remove(d)
    }

    private fun maybeEnterFullTableFallback(exclude: Set<String>, now: Long) {
        if (fullTableFallback) return
        val avail = nodes.count { it.domain() !in exclude && (coolUntilMs[it.domain()] ?: 0L) <= now }
        if (tried >= ENTRY_POOL_MAX_TRIED && avail < ENTRY_FALLBACK_MIN_AVAILABLE) {
            fullTableFallback = true
        }
    }

    private fun nextFullTable(exclude: Set<String>, now: Long): N? {
        val known = HashSet<String>().apply {
            addAll(exclude)
            addAll(dropped)
            for ((domain, until) in coolUntilMs) {
                if (until > now) add(domain)
            }
        }
        val capped = HashSet<String>().apply {
            for (domain in postTimesMs.keys) {
                if (domain !in known && postsInLastSecond(domain, now) >= ENTRY_MAX_POSTS_PER_SEC) {
                    add(domain)
                }
            }
        }
        val avoidLast = last?.takeIf { it !in known }
        val attempts = ArrayList<Set<String>>(4).apply {
            add(known + capped + listOfNotNull(avoidLast))
            if (avoidLast != null && avoidLast !in capped) {
                add(known + capped)
            }
            if (capped.isNotEmpty()) {
                add(known + listOfNotNull(avoidLast))
                if (avoidLast != null) {
                    add(known)
                }
            }
        }
        return try {
            var picked: N? = null
            for (ex in attempts) {
                val candidate = pickCandidates(1, ex).firstOrNull { it.domain() !in known }
                if (candidate != null) {
                    picked = candidate
                    break
                }
            }
            val n = picked ?: return null
            last = n.domain()
            notePost(n.domain(), now)
            n
        } catch (_: Exception) {
            null
        }
    }

    private fun applySuccess(domain: String, ms: Double) {
        coolUntilMs.remove(domain)
        if (!ms.isFinite() || ms < 0.0) return
        if (nodes.none { it.domain() == domain }) return
        val prev = ewma[domain]
        ewma[domain] = if (prev == null) ms else prev * EWMA_KEEP + ms * (1.0 - EWMA_KEEP)
        samples[domain] = (samples[domain] ?: 0) + 1
    }

    private fun applyTransport(domain: String, countFailure: Boolean, atMs: Long) {
        if (domain in dropped || nodes.none { it.domain() == domain }) return
        coolUntilMs[domain] = atMs + ENTRY_TRANSPORT_COOLDOWN_MS
        if (!countFailure) return
        val n = (transportFailCounts[domain] ?: 0) + 1
        transportFailCounts[domain] = n
        if (n >= ENTRY_TRANSPORT_FAIL_LIMIT) {
            removeEntry(domain, countAsDrop = true)
        }
    }

    private fun removeEntry(domain: String, countAsDrop: Boolean) {
        nodes.removeAll { it.domain() == domain }
        ewma.remove(domain)
        samples.remove(domain)
        transportFailCounts.remove(domain)
        coolUntilMs.remove(domain)
        postTimesMs.remove(domain)
        if (countAsDrop) dropped.add(domain)
    }

    private fun notePost(domain: String, now: Long) {
        val q = postTimesMs.getOrPut(domain) { ArrayDeque() }
        q.addLast(now)
        while (q.isNotEmpty() && now - q.first() >= 1000L) q.removeFirst()
        callPostTimesMs.addLast(now)
        while (callPostTimesMs.isNotEmpty() && now - callPostTimesMs.first() >= 1000L) {
            callPostTimesMs.removeFirst()
        }
    }

    private fun postsInLastSecond(domain: String, now: Long): Int {
        val q = postTimesMs[domain] ?: return 0
        while (q.isNotEmpty() && now - q.first() >= 1000L) q.removeFirst()
        return q.size
    }

    private fun callPostsInLastSecond(now: Long): Int {
        while (callPostTimesMs.isNotEmpty() && now - callPostTimesMs.first() >= 1000L) {
            callPostTimesMs.removeFirst()
        }
        return callPostTimesMs.size
    }

    private fun isProbeBand(band: List<String>, availDomains: List<String>): Boolean {
        if (availDomains.size <= ENTRY_BAND_MIN_KEEP || band.size != 1) return false
        val measuredCount = availDomains.count { (samples[it] ?: 0) >= ENTRY_BAND_MIN_SAMPLES }
        if (pickIndex < ENTRY_POOL_TARGET * ENTRY_BAND_MIN_SAMPLES || measuredCount < ENTRY_BAND_MIN_KEEP) {
            return false
        }
        return pickIndex % ENTRY_BAND_PROBE_EVERY == ENTRY_BAND_PROBE_EVERY - 1 &&
            (samples[band[0]] ?: 0) < ENTRY_BAND_MIN_SAMPLES
    }

    /**
     * C1b: enlarge [band] so it has at least the dynamic floor
     * (max(2, ceil(callPosts/s / 15))), then keep expanding with the
     * next-fastest candidates until at least one member is still under
     * [ENTRY_MAX_POSTS_PER_SEC] in the last second. Skip the floor expansion
     * during an unthrottled probe slot so the unmeasured entry keeps its slot.
     */
    private fun expandBandForRate(
        band: List<String>,
        avail: List<String>,
        now: Long,
        isProbeSlot: Boolean = false,
    ): List<String> {
        if (band.isEmpty()) return band
        val ordered = sortedByTime(avail, ewma)
        val expanded = band.toMutableList()
        val unthrottledProbe = isProbeSlot &&
            band.size == 1 &&
            postsInLastSecond(band[0], now) < ENTRY_MAX_POSTS_PER_SEC
        if (!unthrottledProbe) {
            val minKeep = entryRateBandMinKeep(callPostsInLastSecond(now))
            while (expanded.size < minKeep) {
                val next = ordered.firstOrNull { it !in expanded } ?: break
                expanded.add(next)
            }
        }
        while (expanded.none { postsInLastSecond(it, now) < ENTRY_MAX_POSTS_PER_SEC }) {
            val next = ordered.firstOrNull { it !in expanded } ?: break
            expanded.add(next)
        }
        return expanded
    }

    /**
     * Fewer than three measured entries close to the fastest, every candidate
     * measured, and the per-call budget not used up: try two more. Entries far
     * outside the band then leave the pool so it stays small.
     */
    private fun needsCloserEntries(exclude: Set<String>): Boolean {
        if (tried >= ENTRY_POOL_MAX_TRIED) return false
        val avail = nodes.filter { it.domain() !in exclude }.map { it.domain() }
        if (avail.any { (samples[it] ?: 0) < ENTRY_BAND_MIN_SAMPLES }) return false
        if (pickIndex < ENTRY_POOL_TARGET * ENTRY_BAND_MIN_SAMPLES) return false
        return entriesCloseToFastest(avail, ewma, samples).size < ENTRY_BAND_WANT
    }

    /** Back to the target size, or ([closer]) two more after dropping far entries. */
    private fun refill(exclude: Set<String>, closer: Boolean) {
        if (refilling) return
        refilling = true
        try {
            if (closer && nodes.size >= ENTRY_POOL_TARGET) {
                val close = entriesCloseToFastest(nodes.map { it.domain() }, ewma, samples).toSet()
                val far = nodes
                    .filter {
                        it.domain() !in close && (samples[it.domain()] ?: 0) >= ENTRY_BAND_MIN_SAMPLES
                    }
                    .sortedByDescending { ewma[it.domain()] ?: 0.0 }
                val dropCount = maxOf(0, nodes.size - ENTRY_POOL_TARGET)
                for (n in far.take(dropCount)) {
                    nodes.removeAll { it === n }
                    dropped.add(n.domain())
                }
            }
            val known = HashSet<String>().apply {
                addAll(exclude)
                addAll(dropped)
                addAll(nodes.map { it.domain() })
            }
            val avail = nodes.count { it.domain() !in exclude }
            val target = if (closer) avail + 2 else ENTRY_POOL_TARGET
            val want = minOf(target - avail, ENTRY_POOL_MAX_TRIED - tried)
            if (want <= 0) return
            try {
                val fresh = pickCandidates(want, known)
                for (n in fresh) {
                    if (n.domain() in known) continue
                    nodes.add(n)
                    tried += 1
                    known.add(n.domain())
                }
            } catch (_: Exception) {
                /* keep what we have */
            }
        } finally {
            refilling = false
        }
    }
}
