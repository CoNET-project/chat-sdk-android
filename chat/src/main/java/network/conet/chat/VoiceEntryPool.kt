package network.conet.chat

/**
 * Per-call entry pool for media frames (same rules as PWA `voice-entry-pool.ts`
 * / shells' `BeamioEntryLatencyBand` when present).
 *
 * Every frame still goes through a random entry, but only among a few entries
 * picked at random for this call whose post times are close to the fastest.
 * Mixing a 300 ms entry with a 700 ms one put a third of the frames out of
 * order at the peer. A new call picks a new set; the set is thrown away when
 * the call ends.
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
/** Never fewer than this many entries in the band. */
const val ENTRY_BAND_MIN_KEEP = 2
/** Look for more candidates until this many are close to the fastest. */
const val ENTRY_BAND_WANT = 3
/** One pick in this many measures a not-yet-measured candidate. */
const val ENTRY_BAND_PROBE_EVERY = 8
/** Entries tried at the start of a call (and refilled to). */
const val ENTRY_POOL_TARGET = 6
/** Candidates tried per call at most while looking for close entries. */
const val ENTRY_POOL_MAX_TRIED = 12

private const val ENTRY_POOL_MIN = 3
private const val EWMA_KEEP = 0.7

/** Entry that carries a domain identity (IP or roster key). */
fun interface VoiceEntryNode {
    fun domain(): String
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
    private var last: String? = null
    private var pickIndex = 0
    private var tried = 0
    private var refilling = false

    val size: Int get() = synchronized(lock) { nodes.size }

    /** Entry for the next frame; never one in [exclude] (relay, mailboxes, already tried). */
    fun next(exclude: Set<String>): N? = synchronized(lock) {
        if (nodes.count { it.domain() !in exclude } < ENTRY_POOL_MIN) {
            refill(exclude, closer = false)
        } else if (needsCloserEntries(exclude)) {
            refill(exclude, closer = true)
        }
        val avail = nodes.filter { it.domain() !in exclude }
        if (avail.isEmpty()) return null
        val band = entryLatencyBand(avail.map { it.domain() }, ewma, samples, pickIndex)
        pickIndex += 1
        val domain = pickFromBand(band, last, random) ?: return null
        last = domain
        return avail.firstOrNull { it.domain() == domain }
    }

    /** One post through [domain]: its time, or a failure (the entry leaves this call's pool). */
    fun record(domain: String, ms: Double, ok: Boolean) = synchronized(lock) {
        if (!ok) {
            nodes.removeAll { it.domain() == domain }
            ewma.remove(domain)
            samples.remove(domain)
            dropped.add(domain)
            return
        }
        // Ignore non-finite or negative timings (A-1 locking / poison samples).
        if (!ms.isFinite() || ms < 0.0) return
        if (nodes.none { it.domain() == domain }) return
        val prev = ewma[domain]
        ewma[domain] = if (prev == null) ms else prev * EWMA_KEEP + ms * (1.0 - EWMA_KEEP)
        samples[domain] = (samples[domain] ?: 0) + 1
    }

    internal data class Snapshot(val domain: String, val ms: Int?, val samples: Int)

    /** Diagnostics: entries in the pool with their average post time. */
    internal fun snapshot(): List<Snapshot> = synchronized(lock) {
        nodes.map { n ->
            Snapshot(
                domain = n.domain(),
                ms = ewma[n.domain()]?.let { kotlin.math.round(it).toInt() },
                samples = samples[n.domain()] ?: 0,
            )
        }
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
