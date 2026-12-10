package network.conet.chat

import kotlin.math.max

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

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
    }

    private var clock = 1_000_000L
    private fun advance(ms: Long) {
        clock += ms
    }

    private fun poolWithClock(): VoiceEntryPool<Node> =
        VoiceEntryPool(::picker, ::rand)

    @Test
    fun businessResponseRotatesThroughTheProductPoolWithoutCoolingOrDropping() {
        val entries = (0 until 6).map { Node("classify$it") }
        val pool = VoiceEntryPool(
            pickCandidates = { count, ex -> entries.filterNot { it.domain() in ex }.take(count) },
            random = { 0.0 },
        )
        clock = 1_000_000L

        assertEquals("classify0", pool.next(emptySet(), nowMs = clock)?.domain())
        pool.record(
            domain = "classify0",
            ms = 100.0,
            ok = false,
            httpStatus = 200,
            gotResponse = true,
            businessError = "session_conflict",
            nowMs = clock,
        )
        assertEquals("classify0", pool.next(entries.drop(1).map { it.domain() }.toSet(), nowMs = clock)?.domain())
    }

    @Test
    fun http200BlankBusinessErrorIsTransport() {
        val localUniverse = (0 until 6).map { Node("b$it") }
        val pool = VoiceEntryPool(
            pickCandidates = { count, ex -> localUniverse.filter { it.domain() !in ex }.take(count) },
            random = ::rand,
        )
        clock = 1_000_000L
        assertNotNull(pool.next(emptySet(), nowMs = clock))
        for (d in listOf("b0", "b1")) {
            repeat(ENTRY_BAND_MIN_SAMPLES) { pool.record(d, 100.0, true, nowMs = clock) }
        }
        for (d in listOf("b2", "b3", "b4", "b5")) {
            repeat(ENTRY_BAND_MIN_SAMPLES) { pool.record(d, 500.0, true, nowMs = clock) }
        }
        val othersExceptB0 = setOf("b1", "b2", "b3", "b4", "b5")

        // HTTP 200 with blank business error is Transport: cools for 3000 ms, does not drop without other success, does not move EWMA.
        pool.record(
            domain = "b0",
            ms = 10_000.0,
            ok = false,
            httpStatus = 200,
            gotResponse = true,
            businessError = "   ",
            frameHadOtherSuccess = false,
            nowMs = clock,
        )
        assertNull(pool.next(othersExceptB0, nowMs = clock + ENTRY_TRANSPORT_COOLDOWN_MS - 1L))
        clock += ENTRY_TRANSPORT_COOLDOWN_MS
        assertEquals("b0", pool.next(othersExceptB0, nowMs = clock)!!.domain())

        // Advance past warm-up: b0 stayed in the 100 ms fast band (10_000 ms poison was not applied).
        repeat(18) {
            pool.next(emptySet(), nowMs = clock)
            clock += 100L
        }
        val picks = (0 until 12).map { pool.next(emptySet(), nowMs = clock)!!.domain().also { clock += 100L } }
        assertTrue("b0 should remain in the fast band, got $picks", "b0" in picks)
    }

    @Test
    fun http4xxIsTransport() {
        val localUniverse = (0 until 6).map { Node("f$it") }
        val pool = VoiceEntryPool(
            pickCandidates = { count, ex -> localUniverse.filter { it.domain() !in ex }.take(count) },
            random = ::rand,
        )
        clock = 1_000_000L
        val d = pool.next(emptySet(), nowMs = clock)!!.domain()
        val others = localUniverse.map { it.domain() }.filter { it != d }.toSet()

        pool.record(d, 0.0, ok = false, httpStatus = 404, gotResponse = true, businessError = "bad_request", frameHadOtherSuccess = false, nowMs = clock)
        assertNull(pool.next(others, nowMs = clock + ENTRY_TRANSPORT_COOLDOWN_MS - 1L))
        clock += ENTRY_TRANSPORT_COOLDOWN_MS
        assertEquals(d, pool.next(others, nowMs = clock)!!.domain())

        repeat(ENTRY_TRANSPORT_FAIL_LIMIT) {
            clock += ENTRY_TRANSPORT_COOLDOWN_MS
            pool.record(d, 0.0, ok = false, httpStatus = 404, gotResponse = true, businessError = "bad_request", frameHadOtherSuccess = true, nowMs = clock)
        }
        assertNull(pool.next(others, nowMs = clock + ENTRY_TRANSPORT_COOLDOWN_MS + 1000L))
    }

    @Test
    fun successClearsCooldownAndUpdatesEwma() {
        val localUniverse = listOf(Node("a"), Node("b"), Node("c"), Node("d"), Node("e"), Node("f"))
        val pool = VoiceEntryPool(
            pickCandidates = { count, ex -> localUniverse.filter { it.domain() !in ex }.take(count) },
            random = ::rand,
        )
        clock = 1_000_000L
        assertNotNull(pool.next(emptySet(), nowMs = clock))
        val othersExceptD = setOf("a", "b", "c", "e", "f")

        // Transport failure cools d; immediate ok=true clears cooldown before 3000 ms elapses.
        pool.record("d", 0.0, ok = false, nowMs = clock)
        assertNull(pool.next(othersExceptD, nowMs = clock))
        pool.record("d", 500.0, ok = true, nowMs = clock)
        assertEquals("d", pool.next(othersExceptD, nowMs = clock)!!.domain())

        // Verify EWMA (0.7 * prev + 0.3 * ms) through band membership:
        // a, b at 100 ms; c, e, f at 500 ms; d starts at 500, 100, 100 -> EWMA = 296 ms (> 150 ms, outside [a, b]).
        for (x in listOf("a", "b")) repeat(ENTRY_BAND_MIN_SAMPLES) { pool.record(x, 100.0, true, nowMs = clock) }
        for (x in listOf("c", "e", "f")) repeat(ENTRY_BAND_MIN_SAMPLES) { pool.record(x, 500.0, true, nowMs = clock) }
        repeat(2) { pool.record("d", 100.0, true, nowMs = clock) }
        repeat(18) {
            pool.next(emptySet(), nowMs = clock)
            clock += 100L
        }
        val beforePull = (0 until 15).map { pool.next(emptySet(), nowMs = clock)!!.domain().also { clock += 100L } }
        assertFalse("d at EWMA 296 ms must stay outside [100..150] band, got $beforePull", "d" in beforePull)

        // Four more 100 ms samples pull EWMA from 296 -> 237.2 -> 196.04 -> 167.23 -> 147.06 (<= 150 ms).
        repeat(4) { pool.record("d", 100.0, true, nowMs = clock) }
        val afterPull = (0 until 20).map { pool.next(emptySet(), nowMs = clock)!!.domain().also { clock += 100L } }
        assertTrue("d at EWMA 147.06 ms must enter fast band, got $afterPull", "d" in afterPull)
    }

    @Test
    fun businessFailureDoesNotDropOrCool() {
        val localUniverse = (0 until 6).map { Node("u$it") }
        val pool = VoiceEntryPool(
            pickCandidates = { count, ex -> localUniverse.filter { it.domain() !in ex }.take(count) },
            random = ::rand,
        )
        clock = 1_000_000L
        val d = pool.next(emptySet(), nowMs = clock)!!.domain()
        val others = localUniverse.map { it.domain() }.filter { it != d }.toSet()
        pool.record(d, 300.0, true, nowMs = clock)
        repeat(5) {
            pool.record(
                domain = d,
                ms = 0.0,
                ok = false,
                httpStatus = 200,
                gotResponse = true,
                businessError = "pool_full",
                frameHadOtherSuccess = true,
                nowMs = clock,
            )
        }
        assertEquals(d, pool.next(others, nowMs = clock)!!.domain())
    }

    @Test
    fun transportFailureCoolsThreeSecondsThenSelectable() {
        val localUniverse = (0 until 6).map { Node("t$it") }
        val pool = VoiceEntryPool(
            pickCandidates = { count, ex -> localUniverse.filter { it.domain() !in ex }.take(count) },
            random = ::rand,
        )
        clock = 1_000_000L
        val d = pool.next(emptySet(), nowMs = clock)!!.domain()
        val others = localUniverse.map { it.domain() }.filter { it != d }.toSet()
        pool.record(d, 300.0, true, nowMs = clock)
        // Lone transport failure: cool 3000 ms, do not drop.
        pool.record(d, 0.0, ok = false, frameHadOtherSuccess = false, nowMs = clock)
        assertNull(pool.next(others, nowMs = clock))
        assertNull(pool.next(others, nowMs = clock + ENTRY_TRANSPORT_COOLDOWN_MS - 1L))
        repeat(30) {
            val n = pool.next(emptySet(), nowMs = clock)
            assertNotNull(n)
            assertNotEquals(d, n!!.domain())
            pool.record(n.domain(), 300.0, true, nowMs = clock)
        }
        advance(ENTRY_TRANSPORT_COOLDOWN_MS)
        assertEquals("cooled entry should become selectable again", d, pool.next(others, nowMs = clock)!!.domain())
    }

    @Test
    fun transportCountsOnlyWhenSameFrameHasSuccessAndDropsAtThree() {
        val localUniverse = (0 until 6).map { Node("k$it") }
        val pool = VoiceEntryPool(
            pickCandidates = { count, ex -> localUniverse.filter { it.domain() !in ex }.take(count) },
            random = ::rand,
        )
        clock = 1_000_000L
        val failDomain = pool.next(emptySet(), nowMs = clock)!!.domain()
        val okDomain = pool.next(setOf(failDomain), nowMs = clock)!!.domain()
        val othersExceptFail = localUniverse.map { it.domain() }.filter { it != failDomain }.toSet()

        repeat(ENTRY_TRANSPORT_FAIL_LIMIT) { i ->
            advance(ENTRY_TRANSPORT_COOLDOWN_MS + 1L)
            pool.record(failDomain, 0.0, ok = false, frameHadOtherSuccess = true, nowMs = clock)
            pool.record(okDomain, 310.0, ok = true, nowMs = clock)
            if (i < ENTRY_TRANSPORT_FAIL_LIMIT - 1) {
                advance(ENTRY_TRANSPORT_COOLDOWN_MS)
                assertEquals(failDomain, pool.next(othersExceptFail, nowMs = clock)!!.domain())
            }
        }
        assertNull(pool.next(othersExceptFail, nowMs = clock + 10_000L))
    }

    @Test
    fun allTransportFailuresInFrameDoNotCount() {
        val localUniverse = (0 until 6).map { Node("m$it") }
        val pool = VoiceEntryPool(
            pickCandidates = { count, ex -> localUniverse.filter { it.domain() !in ex }.take(count) },
            random = ::rand,
        )
        clock = 1_000_000L
        val a = pool.next(emptySet(), nowMs = clock)!!.domain()
        val b = pool.next(setOf(a), nowMs = clock)!!.domain()
        val othersExceptA = localUniverse.map { it.domain() }.filter { it != a }.toSet()
        val othersExceptB = localUniverse.map { it.domain() }.filter { it != b }.toSet()

        repeat(ENTRY_TRANSPORT_FAIL_LIMIT + 2) {
            advance(ENTRY_TRANSPORT_COOLDOWN_MS + 1L)
            pool.record(a, 0.0, ok = false, frameHadOtherSuccess = false, nowMs = clock)
            pool.record(b, 0.0, ok = false, frameHadOtherSuccess = false, nowMs = clock)
        }
        advance(ENTRY_TRANSPORT_COOLDOWN_MS)
        assertEquals(a, pool.next(othersExceptA, nowMs = clock)!!.domain())
        assertEquals(b, pool.next(othersExceptB, nowMs = clock)!!.domain())
    }

    @Test
    fun disqualifiedRemovesImmediatelyWithoutCount() {
        val localUniverse = (0 until 6).map { Node("q$it") }
        val pool = VoiceEntryPool(
            pickCandidates = { count, ex -> localUniverse.filter { it.domain() !in ex }.take(count) },
            random = ::rand,
        )
        clock = 1_000_000L
        val d = pool.next(emptySet(), nowMs = clock)!!.domain()
        val others = localUniverse.map { it.domain() }.filter { it != d }.toSet()
        pool.record(d, 300.0, true, nowMs = clock)
        pool.disqualify(d)
        assertNull(pool.next(others, nowMs = clock))
        assertNull(pool.next(others, nowMs = clock + 10_000L))
    }

    @Test
    fun quotaExhaustedWithFewAvailableFallsBackToFullTableRandom() {
        resetUniverse()
        seed = 11
        clock = 1_000_000L
        val handed = ArrayList<String>()
        val pool = VoiceEntryPool(
            pickCandidates = { count, ex ->
                picker(count, ex).also { picked -> handed.addAll(picked.map { it.domain() }) }
            },
            random = ::rand,
        )
        val exclude = setOf("e0", "e1")

        // Spend all 12 tried quota slots across a 25-node universe, leaving 1 cooled node in nodes.
        pool.next(exclude, nowMs = clock)!!
        for (i in 0 until 5) pool.disqualify(handed[i])
        pool.next(exclude, nowMs = clock)!!
        for (i in 6 until 11) pool.disqualify(handed[i])
        pool.next(exclude, nowMs = clock)!!
        pool.disqualify(handed[5])
        val disqualified = (0..10).map { handed[it] }.toSet()
        val cooled = handed[11]
        pool.record(cooled, 0.0, ok = false, nowMs = clock)

        val fallbackPicks = HashSet<String>()
        repeat(30) {
            val n = pool.next(exclude, nowMs = clock)
            assertNotNull("full-table fallback must return an eligible entry", n)
            val dom = n!!.domain()
            assertFalse("must respect exclude", dom in exclude)
            assertFalse("must exclude disqualified entry", dom in disqualified)
            assertNotEquals("must exclude cooling entry", cooled, dom)
            fallbackPicks.add(dom)
        }
        assertTrue("fallback should draw from multiple remaining entries: $fallbackPicks", fallbackPicks.size >= 2)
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
        val seenA = (0 until 12).map { a.next(emptySet())!!.domain() }.toSet()
        val b = VoiceEntryPool(::picker, ::rand)
        val seenB = (0 until 12).map { b.next(emptySet())!!.domain() }.toSet()
        assertNotEquals(seenA.sorted(), seenB.sorted())
    }

    @Test
    fun repeatedPicksStayWithinTheMeasuredEntryBand() {
        val fast = listOf(Node("near0"), Node("near1"), Node("near2"))
        val slow = listOf(Node("slow0"), Node("slow1"), Node("slow2"))
        val entries = fast + slow
        val latency = mapOf(
            "near0" to 100.0,
            "near1" to 110.0,
            "near2" to 120.0,
            "slow0" to 500.0,
            "slow1" to 600.0,
            "slow2" to 700.0,
        )
        var randomIndex = 0
        val pool = VoiceEntryPool(
            pickCandidates = { count, exclude ->
                entries.filterNot { it.domain() in exclude }.take(count)
            },
            random = { (randomIndex++ % entries.size) / entries.size.toDouble() },
        )
        clock = 1_000_000L

        // Prime the pool, then measure every candidate three times without rate pressure.
        assertNotNull(pool.next(emptySet(), nowMs = clock))
        repeat(ENTRY_BAND_MIN_SAMPLES) {
            for (entry in entries) {
                clock += 1_000L
                val exclude = entries.map { it.domain() }.filter { it != entry.domain() }.toSet()
                assertEquals(entry.domain(), pool.next(exclude, nowMs = clock)?.domain())
                pool.record(entry.domain(), latency.getValue(entry.domain()), true, nowMs = clock)
            }
        }

        val warmPicks = mutableListOf<String>()
        repeat(60) {
            clock += 1_000L
            val node = pool.next(emptySet(), nowMs = clock)!!
            warmPicks.add(node.domain())
            pool.record(node.domain(), latency.getValue(node.domain()), true, nowMs = clock)
        }

        assertTrue("positive control: expected a near-latency entry", warmPicks.any { it in fast.map(Node::domain) })
        assertTrue("all post-warm-up picks must stay in the near-latency band: $warmPicks", warmPicks.all { it in fast.map(Node::domain) })
        assertFalse("negative control: an explicit slow candidate must fail band membership", "slow0" in warmPicks)
        // The public behavior does not prove a simultaneous capacity ceiling of eight; do not assert it here.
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
        val nextCall = VoiceEntryPool(::picker, ::rand)
        val priorDomain = pool.next(emptySet())!!.domain()
        pool.disqualify(priorDomain)
        assertEquals(priorDomain, nextCall.next(universe.map { it.domain() }.filterNot { it == priorDomain }.toSet())!!.domain())
    }

    @Test
    fun recordIgnoresNonFiniteAndNegativeLatency() {
        val localUniverse = (0 until 6).map { Node("p$it") }
        val pool = VoiceEntryPool(
            pickCandidates = { count, ex -> localUniverse.filter { it.domain() !in ex }.take(count) },
            random = ::rand,
        )
        clock = 1_000_000L
        assertNotNull(pool.next(emptySet(), nowMs = clock))
        for (d in listOf("p0", "p1")) {
            repeat(ENTRY_BAND_MIN_SAMPLES) { pool.record(d, 100.0, true, nowMs = clock) }
        }
        for (d in listOf("p3", "p4", "p5")) {
            repeat(ENTRY_BAND_MIN_SAMPLES) { pool.record(d, 500.0, true, nowMs = clock) }
        }
        // Leave p2 at 2 samples (100 ms), then feed poison latencies.
        repeat(2) { pool.record("p2", 100.0, true, nowMs = clock) }
        pool.record("p2", Double.NaN, true, nowMs = clock)
        pool.record("p2", Double.POSITIVE_INFINITY, true, nowMs = clock)
        pool.record("p2", Double.NEGATIVE_INFINITY, true, nowMs = clock)
        pool.record("p2", -1.0, true, nowMs = clock)

        // Also feed poison values to p0 (measured at 100 ms) and -1.0 to p3 (measured at 500 ms).
        pool.record("p0", Double.NaN, true, nowMs = clock)
        pool.record("p0", Double.POSITIVE_INFINITY, true, nowMs = clock)
        pool.record("p0", -1.0, true, nowMs = clock)
        repeat(5) { pool.record("p3", -1.0, true, nowMs = clock) }

        // Advance pickIndex to 23 (probe slot): p2 must still be unmeasured (samples == 2 < 3).
        repeat(22) {
            pool.next(setOf("p2"), nowMs = clock)
            clock += 100L
        }
        assertEquals("p2", pool.next(emptySet(), nowMs = clock)!!.domain())

        // Non-probe picks must keep p0 in fast band and never let poisoned p3 sneak into [p0, p1].
        val bandPicks = (0 until 14).map { pool.next(setOf("p2"), nowMs = clock)!!.domain().also { clock += 100L } }
        assertTrue("p0 should stay healthy after ignored poison records: $bandPicks", "p0" in bandPicks)
        assertFalse("p3 must not enter fast band via negative latency: $bandPicks", "p3" in bandPicks)

        // One valid 100 ms sample completes p2's 3 samples and promotes p2 into the fast band.
        pool.record("p2", 100.0, true, nowMs = clock)
        val afterValid = (0 until 18).map { pool.next(emptySet(), nowMs = clock)!!.domain().also { clock += 100L } }
        assertTrue("p2 should join fast band after valid 3rd sample: $afterValid", "p2" in afterValid)
    }

    @Test
    fun allEntriesAtRateCapFallBackToBandInsteadOfNull() {
        val localUniverse = (0 until 6).map { Node("c$it") }
        val pool = VoiceEntryPool(
            pickCandidates = { count, exclude ->
                localUniverse.filter { it.domain() !in exclude }.take(count)
            },
            random = ::rand,
        )
        seed = 17
        clock = 1_000_000L
        // Warm up all 6 entries so latency band logic engages.
        repeat(18) {
            val n = pool.next(emptySet(), nowMs = clock)!!
            pool.record(n.domain(), 100.0, true, nowMs = clock)
            clock += 100L
        }
        // Disqualify 4 so only c0 and c1 remain; no more candidates exist in localUniverse.
        for (i in 2 until 6) pool.disqualify("c$i")
        clock += 1200L

        // Drive both remaining entries to 15 POST/s within the 1 s window.
        val burstCounts = HashMap<String, Int>()
        repeat(ENTRY_MAX_POSTS_PER_SEC * 2) {
            val n = pool.next(emptySet(), nowMs = clock)
            assertNotNull(n)
            burstCounts[n!!.domain()] = (burstCounts[n.domain()] ?: 0) + 1
            clock += 1L
        }
        assertEquals(15, burstCounts["c0"])
        assertEquals(15, burstCounts["c1"])

        // Every entry in the band has reached 15 POST/s: must fall back to band, never null.
        repeat(10) {
            val n = pool.next(emptySet(), nowMs = clock)
            assertNotNull("all-capped band must still return an entry", n)
            assertTrue(n!!.domain() == "c0" || n.domain() == "c1")
            clock += 1L
        }

        // Cooldown is still respected even when all remaining entries are at cap.
        pool.record("c0", 0.0, false, nowMs = clock)
        repeat(5) {
            val n = pool.next(emptySet(), nowMs = clock)
            assertNotNull(n)
            assertEquals("c1", n!!.domain())
        }

        // Only when literally no eligible non-cooling node exists should next() return null.
        assertNull(pool.next(setOf("c1"), nowMs = clock))
    }

    @Test
    fun fullTableFallbackEngagesImmediatelyAfterRefillSpendsLastQuota() {
        resetUniverse()
        seed = 11
        clock = 1_000_000L
        data class PickerCall(val count: Int, val excluded: Set<String>, val returned: List<String>)
        val calls = ArrayList<PickerCall>()
        val pool = VoiceEntryPool(
            pickCandidates = { count, ex ->
                picker(count, ex).also { picked ->
                    calls.add(PickerCall(count, ex.toSet(), picked.map { it.domain() }))
                }
            },
            random = ::rand,
        )
        val exclude = setOf("e0", "e1")

        // Initial selection samples six candidates.
        pool.next(exclude, nowMs = clock)!!
        // Removing four candidates makes next() refill from the remaining table.
        val droppedCandidates = mutableSetOf<String>()
        val cooledCandidates = mutableSetOf<String>()
        for (i in 0 until 4) {
            val candidate = calls.first().returned[i]
            pool.disqualify(candidate)
            droppedCandidates.add(candidate)
        }
        pool.next(exclude, nowMs = clock)!!
        // After another removal, cooling three candidates leaves fewer than three selectable entries.
        val poolCandidates = calls.flatMap { it.returned }
        pool.disqualify(poolCandidates[4])
        droppedCandidates.add(poolCandidates[4])
        for (i in 5..7) {
            pool.record(poolCandidates[i], 0.0, false, nowMs = clock)
            cooledCandidates.add(poolCandidates[i])
        }
        pool.next(exclude, nowMs = clock)!!
        // Removing one candidate and cooling the remaining entries exhausts the selected pool.
        val poolCandidatesAfterRefill = calls.flatMap { it.returned }
        pool.disqualify(poolCandidatesAfterRefill[8])
        droppedCandidates.add(poolCandidatesAfterRefill[8])
        pool.record(poolCandidatesAfterRefill[9], 0.0, false, nowMs = clock)
        cooledCandidates.add(poolCandidatesAfterRefill[9])
        pool.record(poolCandidatesAfterRefill[10], 0.0, false, nowMs = clock)
        cooledCandidates.add(poolCandidatesAfterRefill[10])

        // Next call refills 1 (tried=12, selectable=1 < 2) and must immediately switch to full-table fallback.
        val callsBeforeFinalPick = calls.size
        val firstAfterRefill = pool.next(exclude, nowMs = clock)
        assertNotNull(firstAfterRefill)
        val refillCall = calls[callsBeforeFinalPick]
        val fallbackCall = calls[callsBeforeFinalPick + 1]
        assertEquals("final pool refill requests its last budgeted candidate", 1, refillCall.count)
        assertEquals("full-table fallback follows the refill", 1, fallbackCall.count)
        assertEquals("fallback result must be the candidate returned by its picker call", fallbackCall.returned.single(), firstAfterRefill!!.domain())
        assertTrue("caller exclusions must reach fallback picker", exclude.all { it in fallbackCall.excluded })
        assertTrue("dropped pool entries must reach fallback exclusions", droppedCandidates.all { it in fallbackCall.excluded })
        assertTrue("cooling pool entries must reach fallback exclusions", cooledCandidates.all { it in fallbackCall.excluded })
        assertFalse("fallback candidate must not be a dropped entry", firstAfterRefill.domain() in droppedCandidates)
        assertFalse("fallback candidate must not be cooling", firstAfterRefill.domain() in cooledCandidates)
    }

    @Test
    fun fullTableFallbackExcludesCoolingAndAvoidsLastWithoutGrowingPool() {
        resetUniverse()
        seed = 11
        clock = 1_000_000L
        val handed = ArrayList<String>()
        val pool = VoiceEntryPool(
            pickCandidates = { count, ex ->
                picker(count, ex).also { picked -> handed.addAll(picked.map { it.domain() }) }
            },
            random = ::rand,
        )
        val exclude = setOf("e0", "e1")

        // Exhaust all 12 tried slots leaving 1 node (handed[11]) in the pool.
        pool.next(exclude, nowMs = clock)!!
        for (i in 0 until 4) pool.disqualify(handed[i])
        pool.next(exclude, nowMs = clock)!!
        for (i in 4 until 8) pool.disqualify(handed[i])
        pool.next(exclude, nowMs = clock)!!
        for (i in 8 until 11) pool.disqualify(handed[i])

        val cooled = handed[11]
        pool.record(cooled, 0.0, false, nowMs = clock)

        val untouched = universe.map { it.domain() }.filter { it !in exclude && it !in handed }
        assertTrue(untouched.size >= 10)
        val alt1 = untouched[0]
        val alt2 = untouched[1]
        val narrowExclude = universe.map { it.domain() }
            .filter { it != cooled && it != alt1 && it != alt2 }
            .toSet()

        var prev: String? = null
        repeat(30) {
            val pick = pool.next(narrowExclude, nowMs = clock)
            assertNotNull(pick)
            assertNotEquals("cooling node must be excluded in full-table fallback", cooled, pick!!.domain())
            if (prev != null) {
                assertNotEquals("full-table fallback must avoid last when alternative exists", prev, pick.domain())
            }
            assertTrue("fallback must return an untried table entry", pick.domain() in untouched)
            prev = pick.domain()
        }

        // When only one non-cooling entry remains, it must still be returned.
        val singlePick = pool.next(narrowExclude + alt2, nowMs = clock)
        assertNotNull(singlePick)
        assertEquals(alt1, singlePick!!.domain())

        // After 3000 ms cooldown expires, the previously cooled node becomes selectable again.
        clock += ENTRY_TRANSPORT_COOLDOWN_MS
        val recovered = pool.next(narrowExclude + alt1 + alt2, nowMs = clock)
        assertNotNull(recovered)
        assertEquals(cooled, recovered!!.domain())
    }

    @Test
    fun recordTransportIgnoresNonPoolAndDroppedEntries() {
        val localUniverse = (0 until 7).map { Node("n$it") }
        val pool = VoiceEntryPool(
            pickCandidates = { count, ex ->
                localUniverse.filter { it.domain() !in ex }.take(count)
            },
            random = ::rand,
        )
        clock = 1_000_000L

        // Fill pool with n0..n5 while excluding n6; n6 is NOT in nodes yet.
        val first = pool.next(setOf("n6"), nowMs = clock)
        assertNotNull(first)

        // Late transport failure for non-pool n6 must be ignored (no cooldown recorded).
        repeat(3) {
            pool.record(
                domain = "n6",
                ms = 0.0,
                ok = false,
                httpStatus = 503,
                gotResponse = true,
                frameHadOtherSuccess = true,
                nowMs = clock,
            )
        }

        // Drop n0..n4 leaving only n5, then refill pulls n6 while excluding n5.
        for (i in 0 until 5) pool.disqualify("n$i")
        val picked = pool.next(setOf("n5"), nowMs = clock)
        assertNotNull("transport failure on non-pool node must be ignored", picked)
        assertEquals("n6", picked!!.domain())

        // Disqualified node must ignore subsequent transport failures and stay dropped.
        pool.disqualify("n6")
        repeat(3) {
            pool.record(
                domain = "n6",
                ms = 0.0,
                ok = false,
                frameHadOtherSuccess = true,
                nowMs = clock + 10L,
            )
        }
        assertNull(pool.next(setOf("n5"), nowMs = clock + ENTRY_TRANSPORT_COOLDOWN_MS + 1000L))
    }

    @Test
    fun probeSlotDoesNotExpandBandWithMinKeepWhileCandidateUnderCap() {
        val localUniverse = listOf(
            Node("f0"), Node("f1"), Node("f2"), Node("f3"),
            Node("s0"), Node("s1"),
            Node("probe"),
        )
        val pool = VoiceEntryPool(
            pickCandidates = { count, ex ->
                localUniverse.filter { it.domain() !in ex }.take(count)
            },
            random = { 0.99 },
        )
        clock = 1_000_000L

        // Initial fill: f0..f3, s0..s1 enter pool (probe excluded).
        assertNotNull(pool.next(setOf("probe"), nowMs = clock))
        for (d in listOf("f0", "f1", "f2", "f3")) {
            repeat(ENTRY_BAND_MIN_SAMPLES) { pool.record(d, 100.0, true, nowMs = clock) }
        }
        for (d in listOf("s0", "s1")) {
            repeat(ENTRY_BAND_MIN_SAMPLES) { pool.record(d, 600.0, true, nowMs = clock) }
        }
        for (d in listOf("s0", "s1")) pool.disqualify(d)
        // Exclude f0, f1 so avail < 3 triggers refill and pulls unmeasured probe into pool (pickIndex = 2).
        assertNotNull(pool.next(setOf("f0", "f1"), nowMs = clock))

        // Drive 37 posts in < 1 s across f0..f3 (each ~9-10 POST/s < 15) while excluding probe:
        // callPostsInLastSecond = 37 -> minKeep = ceil(37/15) = 3, and pickIndex reaches 39 (39 % 8 == 7).
        clock += 1200L
        repeat(37) {
            val n = pool.next(setOf("probe"), nowMs = clock)!!
            pool.record(n.domain(), 100.0, true, nowMs = clock)
            clock += 10L
        }

        // At probe slot (pickIndex == 39), probe has 0 posts/s (< 15), so minKeep expansion must be skipped.
        val probePick = pool.next(emptySet(), nowMs = clock)
        assertNotNull(probePick)
        assertEquals("probe", probePick!!.domain())

        // If the probe candidate itself is already at 15 POST/s, band must expand to avoid exceeding 15/s.
        clock += 1200L
        repeat(ENTRY_MAX_POSTS_PER_SEC) {
            pool.next(setOf("f0", "f1", "f2", "f3"), nowMs = clock)
        }
        // pickIndex is now 55 (55 % 8 == 7) and probe has 15 POST/s in the last second.
        val cappedProbePick = pool.next(emptySet(), nowMs = clock)
        assertNotNull(cappedProbePick)
        assertNotEquals("probe at 15/s must yield to under-cap measured node", "probe", cappedProbePick!!.domain())
    }

    @Test
    fun emptyHttp200IsTransportAndNotBusiness() {
        val localUniverse = (0 until 6).map { Node("h$it") }
        val pool = VoiceEntryPool(
            pickCandidates = { count, ex -> localUniverse.filter { it.domain() !in ex }.take(count) },
            random = ::rand,
        )
        clock = 1_000_000L
        val d = pool.next(emptySet(), nowMs = clock)!!.domain()
        val others = localUniverse.map { it.domain() }.filter { it != d }.toSet()

        // Case 1: gotResponse=false, httpStatus=200 (empty 200) -> Transport cooldown.
        pool.record(d, 0.0, ok = false, httpStatus = 200, gotResponse = false, businessError = null, nowMs = clock)
        assertNull(pool.next(others, nowMs = clock + ENTRY_TRANSPORT_COOLDOWN_MS - 1L))
        assertEquals(d, pool.next(others, nowMs = clock + ENTRY_TRANSPORT_COOLDOWN_MS)!!.domain())

        // Case 2: gotResponse=true, httpStatus=200, businessError=null, ok=false -> Transport cooldown + drop at 3.
        repeat(ENTRY_TRANSPORT_FAIL_LIMIT) {
            clock += ENTRY_TRANSPORT_COOLDOWN_MS
            pool.record(d, 0.0, ok = false, httpStatus = 200, gotResponse = true, businessError = null, frameHadOtherSuccess = true, nowMs = clock)
        }
        assertNull(pool.next(others, nowMs = clock + ENTRY_TRANSPORT_COOLDOWN_MS + 1000L))
    }

    @Test
    fun http5xxViaRecordCoolsAndCountsWhenSameFrameSucceeded() {
        val localUniverse = (0 until 6).map { Node("s$it") }
        val pool = VoiceEntryPool(
            pickCandidates = { count, ex -> localUniverse.filter { it.domain() !in ex }.take(count) },
            random = ::rand,
        )
        clock = 1_000_000L
        val d = pool.next(emptySet(), nowMs = clock)!!.domain()
        val others = localUniverse.map { it.domain() }.filter { it != d }.toSet()

        // Single 503 with no same-frame success cools for 3000 ms without dropping.
        pool.record(d, 0.0, ok = false, httpStatus = 503, gotResponse = true, frameHadOtherSuccess = false, nowMs = clock)
        assertNull(pool.next(others, nowMs = clock + ENTRY_TRANSPORT_COOLDOWN_MS - 1L))
        assertEquals(d, pool.next(others, nowMs = clock + ENTRY_TRANSPORT_COOLDOWN_MS)!!.domain())

        // Three 503 responses with same-frame success drop the entry.
        repeat(ENTRY_TRANSPORT_FAIL_LIMIT) {
            clock += ENTRY_TRANSPORT_COOLDOWN_MS
            pool.record(d, 0.0, ok = false, httpStatus = 503, gotResponse = true, frameHadOtherSuccess = true, nowMs = clock)
        }
        assertNull(pool.next(others, nowMs = clock + ENTRY_TRANSPORT_COOLDOWN_MS + 1000L))
    }

    @Test
    fun okTrueWithBusinessErrorIsTreatedAsBusinessAndDoesNotClearCooldownOrUpdateEwma() {
        val localUniverse = listOf(Node("b0"), Node("b1"), Node("b2"), Node("b3"), Node("b4"), Node("b5"))
        val pool = VoiceEntryPool(
            pickCandidates = { count, ex -> localUniverse.filter { it.domain() !in ex }.take(count) },
            random = ::rand,
        )
        clock = 1_000_000L
        assertNotNull(pool.next(emptySet(), nowMs = clock))
        val othersExceptB0 = setOf("b1", "b2", "b3", "b4", "b5")

        // Cool b0, then call record with ok=true AND a non-blank businessError.
        pool.record("b0", 0.0, ok = false, nowMs = clock)
        pool.record("b0", 10.0, ok = true, httpStatus = 200, gotResponse = true, businessError = "pool_full", nowMs = clock)
        // Business error takes precedence over ok=true, so cooldown stays active.
        assertNull(pool.next(othersExceptB0, nowMs = clock + 100L))

        // After cooldown expires, verify ok=true + businessError did not record EWMA samples.
        clock += ENTRY_TRANSPORT_COOLDOWN_MS
        for (d in listOf("b1", "b2")) {
            repeat(ENTRY_BAND_MIN_SAMPLES) { pool.record(d, 100.0, true, nowMs = clock) }
        }
        for (d in listOf("b3", "b4", "b5")) {
            repeat(ENTRY_BAND_MIN_SAMPLES) { pool.record(d, 600.0, true, nowMs = clock) }
        }
        // Give b0 2 real samples (500 ms) plus 3 ok=true+businessError calls at 100 ms;
        // if businessError updated EWMA/samples, b0 would reach 5 samples (~244 ms, measured & out of band)
        // and no longer appear in probe slots.
        repeat(2) { pool.record("b0", 500.0, true, nowMs = clock) }
        repeat(3) {
            pool.record("b0", 100.0, ok = true, httpStatus = 200, gotResponse = true, businessError = "busy", nowMs = clock)
        }
        // Advance pickIndex from 1 to 23 (23 % 8 == 7, probe slot); b0 is still unmeasured (samples < 3), so probe picks b0.
        repeat(22) {
            pool.next(setOf("b0"), nowMs = clock)
            clock += 100L
        }
        val probe = pool.next(emptySet(), nowMs = clock)
        assertNotNull(probe)
        assertEquals("b0", probe!!.domain())
    }

    @Test
    fun wallClockDefaultsWorkWhenNowMsIsNull() {
        val localUniverse = (0 until 6).map { Node("w$it") }
        val pool = VoiceEntryPool(
            pickCandidates = { count, ex -> localUniverse.filter { it.domain() !in ex }.take(count) },
            random = ::rand,
        )
        val picked = pool.next(emptySet())
        assertNotNull(picked)
        val d = picked!!.domain()
        val others = localUniverse.map { it.domain() }.filter { it != d }.toSet()

        // record with nowMs=null uses wall clock to cool d immediately.
        pool.record(d, 0.0, ok = false)
        assertNull(pool.next(others))

        // ok=true with nowMs=null clears wall-clock cooldown immediately.
        pool.record(d, 150.0, ok = true)
        assertEquals(d, pool.next(others)!!.domain())
    }

    @Test
    fun rateLimitAndDynamicExpansionWorkWhenOnlyNextIsCalledWithoutRecord() {
        resetUniverse()
        seed = 23
        clock = 1_000_000L
        val pool = poolWithClock()

        // Warm up with normal record calls, then advance past 1 s window.
        repeat(24) {
            val n = pool.nextC()!!
            pool.recordC(n.domain(), 200.0, true)
            clock += 80L
        }
        clock += 1200L

        // Call ONLY next() 35 times within 1 s (no record() calls at all):
        // C1b must still track POSTs in next(), expand band to >= 3, and stay <= 15/entry.
        val counts = HashMap<String, Int>()
        repeat(35) {
            val n = pool.nextC()!!
            counts[n.domain()] = (counts[n.domain()] ?: 0) + 1
            clock += 20L
        }
        assertTrue("expected >= 3 domains without calling record(), got $counts", counts.size >= 3)
        assertTrue("no domain should exceed 15/s when alternatives exist: $counts", counts.values.none { it > ENTRY_MAX_POSTS_PER_SEC })
    }
}
