package network.conet.chat

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import kotlin.math.max

/**
 * Mirrors PWA `scripts/testVoiceEntryPool.ts` for A-1 media entry band selection.
 * Pure JVM; no Android runtime.
 */
class VoiceEntryPoolTest {

    private data class Node(val d: String) : VoiceEntryNode {
        override fun domain(): String = d
    }

    private fun ms(pairs: List<Pair<String, Double>>): Map<String, Double> = pairs.toMap()
    private fun n(pairs: List<Pair<String, Int>>): Map<String, Int> = pairs.toMap()

    private fun VoiceEntryPool<Node>.frameOk(
        domain: String,
        latencyMs: Double,
        otherSucceededInFrame: Boolean = false,
    ) {
        record(
            domain = domain,
            ms = latencyMs,
            ok = true,
            httpStatus = 200,
            gotResponse = true,
            businessError = null,
            frameHadOtherSuccess = otherSucceededInFrame,
            nowMs = clock,
        )
    }

    private fun VoiceEntryPool<Node>.frameBusiness(domain: String, code: String = "pool_full") {
        record(
            domain = domain,
            ms = 0.0,
            ok = false,
            httpStatus = 200,
            gotResponse = true,
            businessError = code,
            nowMs = clock,
        )
    }

    private fun VoiceEntryPool<Node>.frameTransport(
        domain: String,
        otherSucceededInFrame: Boolean = false,
        httpStatus: Int? = null,
        businessError: String? = null,
    ) {
        record(
            domain = domain,
            ms = 0.0,
            ok = false,
            httpStatus = httpStatus,
            gotResponse = httpStatus != null,
            businessError = businessError,
            frameHadOtherSuccess = otherSucceededInFrame,
            nowMs = clock,
        )
    }

    private fun VoiceEntryPool<Node>.nextC(exclude: Set<String> = emptySet()): Node? =
        next(exclude, nowMs = clock)

    private fun VoiceEntryPool<Node>.recordC(domain: String, ms: Double, ok: Boolean) {
        record(domain, ms, ok, nowMs = clock)
    }

    @Test
    fun warmUpKeepsAllEntriesUntilMeasured() {
        val entries = listOf("a", "b", "c", "d", "e", "f")
        assertEquals(entries, entryLatencyBand(entries, emptyMap(), emptyMap(), 0))
        assertEquals(
            entries,
            entryLatencyBand(entries, ms(listOf("a" to 300.0)), n(listOf("a" to 3)), 17),
        )
    }

    @Test
    fun afterWarmUpOnlyBandEntries() {
        val entries = listOf("a", "b", "c", "d", "e", "f")
        val ewma = ms(
            listOf(
                "a" to 300.0, "b" to 320.0, "c" to 345.0,
                "d" to 395.0, "e" to 600.0, "f" to 700.0,
            ),
        )
        val samples = n(entries.map { it to 5 })
        assertEquals(
            listOf("a", "b", "c"),
            entryLatencyBand(entries, ewma, samples, 18).sorted(),
        )

        // A lone fast entry does not pull a slow partner in: the fastest close pair wins.
        val lone = ms(
            listOf(
                "a" to 200.0, "b" to 500.0, "c" to 520.0,
                "d" to 560.0, "e" to 600.0, "f" to 700.0,
            ),
        )
        assertEquals(listOf("b", "c"), entryLatencyBand(entries, lone, samples, 18))

        // No two entries close at all: the fastest two.
        val spread = ms(
            listOf(
                "a" to 200.0, "b" to 300.0, "c" to 400.0,
                "d" to 500.0, "e" to 600.0, "f" to 700.0,
            ),
        )
        assertEquals(listOf("a", "b"), entryLatencyBand(entries, spread, samples, 18))

        // Measured entries outside the band get no frames (probe slot without unmeasured).
        assertEquals(
            listOf("a", "b", "c"),
            entryLatencyBand(entries, ewma, samples, 3 * ENTRY_BAND_PROBE_EVERY - 1).sorted(),
        )

        // A new, unmeasured candidate gets one pick in eight until it is measured.
        val grown = entries + "g"
        assertEquals(
            listOf("g"),
            entryLatencyBand(grown, ewma, samples, 3 * ENTRY_BAND_PROBE_EVERY - 1),
        )
        assertEquals(
            listOf("a", "b", "c"),
            entryLatencyBand(grown, ewma, samples, 3 * ENTRY_BAND_PROBE_EVERY).sorted(),
        )
    }

    @Test
    fun pickFromBandNeverRepeatsWhenChoiceExists() {
        // Long LCG — same formula as PWA testVoiceEntryPool.ts; Int would overflow.
        var r = 0L
        val rnd = {
            r = (r * 9301L + 49297L) % 233280L
            r / 233280.0
        }
        var last: String? = null
        val seen = mutableSetOf<String>()
        repeat(200) {
            val pick = pickFromBand(listOf("a", "b", "c"), last, rnd)
            assertNotEquals(last, pick)
            seen.add(pick!!)
            last = pick
        }
        assertEquals(listOf("a", "b", "c"), seen.sorted())
        assertEquals("a", pickFromBand(listOf("a"), "a"))
        assertNull(pickFromBand(emptyList(), null))
    }

    private val means = HashMap<String, Double>()
    private val universe = ArrayList<Node>()
    private var seed = 11L

    private fun rand(): Double {
        seed = (seed * 1103515245L + 12345L) % 2147483648L
        return seed / 2147483648.0
    }

    private fun resetUniverse() {
        means.clear()
        universe.clear()
        for (i in 0 until 25) {
            val domain = "e$i"
            universe.add(Node(domain))
            means[domain] = 300.0 + ((i * 37) % 400)
        }
    }

    private fun picker(count: Int, exclude: Set<String>): List<Node> {
        val free = universe.filter { it.domain() !in exclude }.toMutableList()
        val out = ArrayList<Node>()
        while (out.size < count && free.isNotEmpty()) {
            val idx = (rand() * free.size).toInt().coerceIn(0, free.lastIndex)
            out.add(free.removeAt(idx))
        }
        return out
    }

    @Test
    fun poolExcludesMailboxesAndRelay() {
        resetUniverse()
        seed = 11
        val pool = VoiceEntryPool(::picker, ::rand)
        val exclude = setOf("e0", "e1", "e2")
        repeat(50) {
            val node = pool.next(exclude)
            assertNotNull(node)
            assertFalse(exclude.contains(node!!.domain()))
            pool.record(node.domain(), means[node.domain()]!!, true)
        }
        assertTrue(pool.snapshot().isNotEmpty())
    }

    private var clock = 1_000_000L
    private fun advance(ms: Long) {
        clock += ms
    }

    private fun poolWithClock(): VoiceEntryPool<Node> =
        VoiceEntryPool(::picker, ::rand)

    @Test
    fun classifyMapsRawHttpToKinds() {
        assertEquals(
            VoiceEntryAttemptKind.Success,
            classifyVoiceEntryAttempt(200, true, null),
        )
        assertEquals(
            VoiceEntryAttemptKind.Business,
            classifyVoiceEntryAttempt(200, true, "session_conflict"),
        )
        assertEquals(
            VoiceEntryAttemptKind.Transport,
            classifyVoiceEntryAttempt(null, false, null),
        )
        assertEquals(
            VoiceEntryAttemptKind.Transport,
            classifyVoiceEntryAttempt(503, true, null),
        )
    }

    @Test
    fun http200BlankBusinessErrorIsTransport() {
        resetUniverse()
        seed = 11
        clock = 1_000_000L
        val pool = poolWithClock()
        val d = pool.nextC()!!.domain()
        pool.recordC(d, 300.0, true)
        val samplesBefore = pool.snapshot().single { it.domain == d }.samples
        pool.frameTransport(d, httpStatus = 200, businessError = "   ")
        assertTrue(pool.coolRemainingMs(d, clock) > 0L)
        assertEquals(0, pool.transportFailCount(d))
        assertEquals(samplesBefore, pool.snapshot().single { it.domain == d }.samples)
    }

    @Test
    fun http4xxIsTransport() {
        resetUniverse()
        seed = 11
        clock = 1_000_000L
        val pool = poolWithClock()
        val d = pool.nextC()!!.domain()
        pool.recordC(d, 300.0, true)
        pool.frameTransport(d, httpStatus = 404, businessError = "bad_request")
        assertTrue(pool.coolRemainingMs(d, clock) > 0L)
        assertEquals(0, pool.transportFailCount(d))
        assertTrue(pool.snapshot().any { it.domain == d })
    }

    @Test
    fun successClearsCooldownAndUpdatesEwma() {
        resetUniverse()
        seed = 11
        clock = 1_000_000L
        val pool = poolWithClock()
        val d = pool.nextC()!!.domain()
        pool.recordC(d, 400.0, true)
        pool.frameTransport(d)
        assertTrue(pool.coolRemainingMs(d, clock) > 0L)
        pool.recordC(d, 280.0, true)
        assertEquals(0L, pool.coolRemainingMs(d, clock))
        val row = pool.snapshot().single { it.domain == d }
        assertEquals(2, row.samples)
        assertNotNull(row.ms)
    }

    @Test
    fun businessFailureDoesNotDropOrCool() {
        resetUniverse()
        seed = 11
        clock = 1_000_000L
        val pool = poolWithClock()
        val node = pool.nextC()!!
        val d = node.domain()
        pool.recordC(d, 300.0, true)
        pool.frameBusiness(d)
        assertTrue(pool.snapshot().any { it.domain == d })
        assertEquals(0L, pool.coolRemainingMs(d, clock))
        assertEquals(0, pool.transportFailCount(d))
        var saw = false
        repeat(40) {
            val n = pool.nextC()!!
            pool.recordC(n.domain(), means[n.domain()] ?: 300.0, true)
            if (n.domain() == d) saw = true
        }
        assertTrue(saw)
    }

    @Test
    fun transportFailureCoolsThreeSecondsThenSelectable() {
        resetUniverse()
        seed = 11
        clock = 1_000_000L
        val pool = poolWithClock()
        val first = pool.nextC()!!
        val d = first.domain()
        pool.recordC(d, 300.0, true)
        // Lone transport failure: cool, do not count (no same-frame success).
        pool.frameTransport(d, otherSucceededInFrame = false)
        assertTrue(pool.snapshot().any { it.domain == d })
        assertEquals(0, pool.transportFailCount(d))
        assertTrue(pool.coolRemainingMs(d, clock) > 0L)
        repeat(30) {
            val n = pool.nextC()
            assertNotNull(n)
            assertNotEquals(d, n!!.domain())
            pool.recordC(n.domain(), means[n.domain()]!!, true)
        }
        advance(ENTRY_TRANSPORT_COOLDOWN_MS)
        var saw = false
        repeat(80) {
            val n = pool.nextC()!!
            pool.recordC(n.domain(), means[n.domain()]!!, true)
            if (n.domain() == d) saw = true
        }
        assertTrue("cooled entry should become selectable again", saw)
    }

    @Test
    fun transportCountsOnlyWhenSameFrameHasSuccessAndDropsAtThree() {
        resetUniverse()
        seed = 11
        clock = 1_000_000L
        val pool = poolWithClock()
        val a = pool.nextC()!!
        pool.recordC(a.domain(), 300.0, true)
        val b = pool.nextC(setOf(a.domain()))!!
        pool.recordC(b.domain(), 310.0, true)
        val failDomain = a.domain()
        val okDomain = b.domain()
        repeat(ENTRY_TRANSPORT_FAIL_LIMIT) { i ->
            advance(ENTRY_TRANSPORT_COOLDOWN_MS + 1)
            pool.frameTransport(failDomain, otherSucceededInFrame = true)
            pool.frameOk(okDomain, 310.0)
            if (i < ENTRY_TRANSPORT_FAIL_LIMIT - 1) {
                assertTrue(pool.snapshot().any { it.domain == failDomain })
                assertEquals(i + 1, pool.transportFailCount(failDomain))
            }
        }
        assertFalse(pool.snapshot().any { it.domain == failDomain })
    }

    @Test
    fun allTransportFailuresInFrameDoNotCount() {
        resetUniverse()
        seed = 11
        clock = 1_000_000L
        val pool = poolWithClock()
        val a = pool.nextC()!!
        pool.recordC(a.domain(), 300.0, true)
        val b = pool.nextC(setOf(a.domain()))!!
        pool.recordC(b.domain(), 310.0, true)
        pool.frameTransport(a.domain(), otherSucceededInFrame = false)
        pool.frameTransport(b.domain(), otherSucceededInFrame = false)
        assertEquals(0, pool.transportFailCount(a.domain()))
        assertEquals(0, pool.transportFailCount(b.domain()))
        assertTrue(pool.snapshot().any { it.domain == a.domain() })
        assertTrue(pool.snapshot().any { it.domain == b.domain() })
    }

    @Test
    fun disqualifiedRemovesImmediatelyWithoutCount() {
        resetUniverse()
        seed = 11
        clock = 1_000_000L
        val pool = poolWithClock()
        val n = pool.nextC()!!
        pool.recordC(n.domain(), 300.0, true)
        pool.disqualify(n.domain())
        assertFalse(pool.snapshot().any { it.domain == n.domain() })
        assertEquals(0, pool.transportFailCount(n.domain()))
    }

    @Test
    fun quotaExhaustedWithFewAvailableFallsBackToFullTableRandom() {
        resetUniverse()
        seed = 5
        clock = 1_000_000L
        means.clear()
        universe.clear()
        for (i in 0 until 4) {
            val domain = "t$i"
            universe.add(Node(domain))
            means[domain] = 300.0 + i
        }
        val pool = poolWithClock()
        val exclude = setOf("t0", "t1")
        repeat(ENTRY_POOL_MAX_TRIED + 5) {
            val n = pool.nextC(exclude)
            if (n != null) {
                pool.recordC(n.domain(), means[n.domain()]!!, true)
                pool.disqualify(n.domain())
            }
        }
        assertTrue(pool.isFullTableFallback || pool.size < ENTRY_FALLBACK_MIN_AVAILABLE)
        repeat(20) {
            val n = pool.nextC(exclude)
            if (n != null) {
                assertFalse(exclude.contains(n.domain()))
            }
        }
    }

    @Test
    fun rateLimitPrefersUnderCapAndExpandsBand() {
        resetUniverse()
        seed = 42
        clock = 1_000_000L
        val pool = poolWithClock()
        val seen = LinkedHashSet<String>()
        repeat(40) {
            val n = pool.nextC()!!
            pool.recordC(n.domain(), means[n.domain()]!!, true)
            seen.add(n.domain())
            clock += 80L
        }
        assertTrue(seen.size >= 2)
        clock += 1000L
        val counts = HashMap<String, Int>()
        repeat(ENTRY_MAX_POSTS_PER_SEC + 5) {
            val n = pool.nextC()!!
            counts[n.domain()] = (counts[n.domain()] ?: 0) + 1
            pool.recordC(n.domain(), means[n.domain()]!!, true)
        }
        assertTrue("expected multiple domains, got $counts", counts.size >= 2)
        assertTrue(
            "no single domain should monopolize past soft cap alone: $counts",
            counts.values.none { it > ENTRY_MAX_POSTS_PER_SEC },
        )
    }

    @Test
    fun dynamicBandMinKeepFormula() {
        // 10/s → max(2, ceil(10/15)) = 2
        assertEquals(2, entryRateBandMinKeep(10))
        // 16.7/s (Opus 60 ms) → max(2, ceil(16.7/15)) = 2
        assertEquals(2, entryRateBandMinKeep(17))
        assertEquals(2, entryRateBandMinKeep(16))
        // 31/s → max(2, ceil(31/15)) = 3
        assertEquals(3, entryRateBandMinKeep(31))
        assertEquals(2, entryRateBandMinKeep(0))
        assertEquals(2, entryRateBandMinKeep(15))
        // 30/s → ceil(30/15)=2 → floor 2; 31 crosses to 3
        assertEquals(2, entryRateBandMinKeep(30))
        assertEquals(4, entryRateBandMinKeep(46))
    }

    @Test
    fun dynamicBandMinExpandsAtHighRateAndShrinksWhenRateDrops() {
        resetUniverse()
        seed = 19
        clock = 1_000_000L
        val pool = poolWithClock()
        // Warm a measured pool with close latencies so A-1 band is small.
        repeat(30) {
            val n = pool.nextC()!!
            pool.recordC(n.domain(), 300.0 + (rand() * 20.0), true)
            clock += 80L
        }
        clock += 1000L
        // Drive ~31 posts in one second (≈32 ms spacing).
        val highCounts = HashMap<String, Int>()
        repeat(31) {
            val n = pool.nextC()!!
            highCounts[n.domain()] = (highCounts[n.domain()] ?: 0) + 1
            pool.recordC(n.domain(), 300.0, true)
            clock += 32L
        }
        assertTrue(
            "high rate should spread across ≥3 domains, got $highCounts",
            highCounts.size >= 3,
        )
        // Let the 1 s window empty, then post slowly (~10/s → floor 2).
        clock += 1200L
        val lowCounts = HashMap<String, Int>()
        repeat(10) {
            val n = pool.nextC()!!
            lowCounts[n.domain()] = (lowCounts[n.domain()] ?: 0) + 1
            pool.recordC(n.domain(), 300.0, true)
            clock += 100L
        }
        assertTrue("low rate still works: $lowCounts", lowCounts.isNotEmpty())
        // Floor formula itself drops back to 2 at 10/s.
        assertEquals(2, entryRateBandMinKeep(10))
    }

    @Test
    fun newConstantsMatchC1aC1b() {
        assertEquals(3000L, ENTRY_TRANSPORT_COOLDOWN_MS)
        assertEquals(3, ENTRY_TRANSPORT_FAIL_LIMIT)
        assertEquals(15, ENTRY_MAX_POSTS_PER_SEC)
        assertEquals(2, ENTRY_FALLBACK_MIN_AVAILABLE)
    }

    private fun outOfOrder(useBand: Boolean, callSeed: Long): Double {
        seed = callSeed
        resetUniverse()
        clock = 1_000_000L
        val pool = VoiceEntryPool(::picker, ::rand)
        val arrivals = ArrayList<Pair<Double, Int>>()
        for (seq in 0 until 750) {
            val domain: String
            if (useBand) {
                val node = pool.next(emptySet(), nowMs = clock)!!
                domain = node.domain()
            } else {
                domain = universe[(rand() * universe.size).toInt()].domain()
            }
            val post = means[domain]!! + (rand() * 40.0 - 20.0)
            if (useBand) pool.record(domain, post, true, nowMs = clock)
            arrivals.add((seq * 80.0 + post) to seq)
            clock += 80L
        }
        arrivals.sortBy { it.first }
        var ooo = 0
        var maxSeq = -1
        for ((_, seq) in arrivals) {
            if (seq < maxSeq) ooo += 1
            maxSeq = max(maxSeq, seq)
        }
        return ooo.toDouble() / arrivals.size
    }

    @Test
    fun bandReducesOutOfOrderVersusFullTableRandom() {
        resetUniverse()
        var sumOld = 0.0
        var sumNew = 0.0
        val seeds = listOf(3L, 5L, 7L, 9L, 11L, 13L)
        for (s in seeds) {
            val oldOoo = outOfOrder(false, s)
            val newOoo = outOfOrder(true, s)
            assertTrue("old ooo $oldOoo", oldOoo > 0.2)
            assertTrue("seed $s: new ooo $newOoo old $oldOoo", newOoo < oldOoo / 2.0)
            sumOld += oldOoo
            sumNew += newOoo
        }
        assertTrue(
            "avg new ${sumNew / seeds.size} old ${sumOld / seeds.size}",
            sumNew / seeds.size < sumOld / seeds.size / 3.0,
        )
    }

    @Test
    fun eachCallStartsFreshPool() {
        resetUniverse()
        seed = 99
        val a = VoiceEntryPool(::picker, ::rand)
        a.next(emptySet())
        val b = VoiceEntryPool(::picker, ::rand)
        b.next(emptySet())
        assertNotEquals(
            a.snapshot().map { it.domain }.sorted(),
            b.snapshot().map { it.domain }.sorted(),
        )
    }

    @Test
    fun poolSizeStaysAtMostTargetPlusTwoAndTriedBudget() {
        resetUniverse()
        seed = 21
        val pool = VoiceEntryPool(::picker, ::rand)
        var maxSize = 0
        repeat(600) {
            val node = pool.next(emptySet())!!
            pool.record(node.domain(), means[node.domain()]!! + (rand() * 40.0 - 20.0), true)
            maxSize = max(maxSize, pool.size)
        }
        assertTrue("pool grew to $maxSize", maxSize <= 8)
    }

    @Test
    fun constantsMatchPwaByteForByteNamesAndValues() {
        assertEquals(6, ENTRY_POOL_TARGET)
        assertEquals(12, ENTRY_POOL_MAX_TRIED)
        assertEquals(3, ENTRY_BAND_MIN_SAMPLES)
        assertEquals(1.0, ENTRY_BAND_RATIO, 0.0)
        assertEquals(50, ENTRY_BAND_SLACK_MS)
        assertEquals(2, ENTRY_BAND_MIN_KEEP)
        assertEquals(3, ENTRY_BAND_WANT)
        assertEquals(8, ENTRY_BAND_PROBE_EVERY)
        assertEquals(18, ENTRY_POOL_TARGET * ENTRY_BAND_MIN_SAMPLES)
    }

    @Test
    fun neverReuseSameEntryTwiceInBandWhenAlternativesExist() {
        resetUniverse()
        seed = 42
        val pool = VoiceEntryPool(::picker, ::rand)
        var last: String? = null
        repeat(40) {
            val node = pool.next(emptySet())!!
            pool.record(node.domain(), means[node.domain()]!!, true)
            last = node.domain()
        }
        var lastBand: String? = null
        repeat(100) {
            val pick = pickFromBand(listOf("x", "y", "z"), lastBand) { Math.random() }
            assertNotEquals(lastBand, pick)
            lastBand = pick
        }
    }

    @Test
    fun callEndDropsStateByDiscardingPoolInstance() {
        resetUniverse()
        seed = 7
        val pool = VoiceEntryPool(::picker, ::rand)
        repeat(30) {
            val n = pool.next(emptySet())!!
            pool.record(n.domain(), means[n.domain()]!!, true)
        }
        assertTrue(pool.size > 0)
        val nextCall = VoiceEntryPool(::picker, ::rand)
        assertEquals(0, nextCall.size)
        assertTrue(nextCall.snapshot().isEmpty())
    }

    @Test
    fun recordIgnoresNonFiniteAndNegativeLatency() {
        resetUniverse()
        seed = 3
        val pool = VoiceEntryPool(::picker, ::rand)
        val node = pool.next(emptySet())!!
        pool.record(node.domain(), Double.NaN, true)
        pool.record(node.domain(), Double.POSITIVE_INFINITY, true)
        pool.record(node.domain(), -1.0, true)
        val poisoned = pool.snapshot().single { it.domain == node.domain() }
        assertNull("poison samples must not set ewma", poisoned.ms)
        assertEquals(0, poisoned.samples)
        pool.record(node.domain(), 310.0, true)
        val ok = pool.snapshot().single { it.domain == node.domain() }
        assertEquals(310, ok.ms)
        assertEquals(1, ok.samples)
    }
}
