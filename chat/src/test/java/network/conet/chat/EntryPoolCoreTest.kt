package network.conet.chat

import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.net.HttpURLConnection
import java.net.InetAddress
import java.net.ServerSocket
import java.net.URL
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executor
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong

/** Scripted transport: no network. Statuses by URL string; POST replies by URL string. */
private class FakeHttp : EntryHttp {
    val getStatus = ConcurrentHashMap<String, Int>()
    val getDelayMs = AtomicLong(0L)
    val gets = CopyOnWriteArrayList<String>()
    val inFlight = AtomicInteger(0)
    val maxInFlight = AtomicInteger(0)
    val posts = CopyOnWriteArrayList<String>()
    @Volatile var postReply: (String) -> RawReply = { RawReply.NotSent }

    override fun get(url: URL, timeoutMs: Int): Int {
        gets.add(url.toString())
        val now = inFlight.incrementAndGet()
        maxInFlight.accumulateAndGet(now) { a, b -> maxOf(a, b) }
        try {
            val delay = getDelayMs.get()
            if (delay > 0) Thread.sleep(delay)
            return getStatus[url.toString()] ?: 0
        } finally {
            inFlight.decrementAndGet()
        }
    }

    override fun post(url: URL, body: ByteArray, connectTimeoutMs: Int, readTimeoutMs: Int): RawReply {
        posts.add(url.toString())
        return postReply(url.toString())
    }
}

private class Clock(var now: Long = 1_000_000L)

private class RecordingSink : EntryOutcomeSink {
    val failures = CopyOnWriteArrayList<Pair<EntryTransport, EntryFailureKind>>()
    val rescued = CopyOnWriteArrayList<String>()

    override fun outcome(domain: String, transport: EntryTransport, ok: Boolean, latencyMs: Int?, failureKind: EntryFailureKind?) {
        if (!ok && failureKind != null) failures.add(transport to failureKind)
    }

    override fun httpRescued(domain: String) {
        rescued.add(domain)
    }
}

private fun node(ip: String, domain: String, key: String = "KEY") =
    BeamioChatPgpStore.SiNode(ip = ip, domain = domain, armoredPublicKey = key)

private const val IP_1 = "1.1.1.1"
private const val DOMAIN_1 = "a.conet.network"
private const val DOMAIN_2 = "b.conet.network"
private const val DOMAIN_3 = "c.conet.network"
private const val DOMAIN_4 = "d.conet.network"

class EntryPoolCoreTest {
    private val probes: ExecutorService = Executors.newFixedThreadPool(EntryPoolCore.PROBE_PARALLEL)
    private val clock = Clock()
    private val http = FakeHttp()
    private val core = EntryPoolCore({ clock.now }, http, probes)

    @After fun tearDown() {
        probes.shutdownNow()
    }

    private fun roster(vararg nodes: BeamioChatPgpStore.SiNode, verified: Boolean = true) =
        EntryRoster(nodes.toList(), verified)

    @Test fun plainHttpPassesWhenHttpGetIsTwoHundred() {
        http.getStatus["http://$IP_1/"] = 200
        val r = core.acquire(roster(node(IP_1, DOMAIN_1)), EntryAcquireRequest())
        assertEquals(EntryTransport.HTTP_IP, r.entry!!.transport)
        assertEquals(DOMAIN_1, r.entry!!.domain)
    }

    @Test fun plainRootProbeFailureFallsBackToHttpsForThatProbeOnly() {
        http.getStatus["http://$IP_1/"] = 500
        http.getStatus["https://$DOMAIN_1/"] = 200
        val r = core.acquire(roster(node(IP_1, DOMAIN_1)), EntryAcquireRequest())
        assertEquals(EntryTransport.HTTPS_DOMAIN, r.entry!!.transport)
        assertEquals(listOf(EntryTransport.HTTPS_DOMAIN), core.plan(DOMAIN_1, IP_1, true, false))
        assertTrue(core.transport.httpAllowed(DOMAIN_1))
        assertFalse(core.transport.isUnavailable(DOMAIN_1))
    }

    @Test fun redirectsDoNotPass() {
        http.getStatus["http://$IP_1/"] = 301
        http.getStatus["https://$DOMAIN_1/"] = 302
        val r = core.acquire(roster(node(IP_1, DOMAIN_1)), EntryAcquireRequest())
        assertEquals(EntryUnavailableReason.ALL_UNREACHABLE, r.reason)
    }

    @Test fun httpsFourHundredPasses() {
        http.getStatus["https://$DOMAIN_1/"] = 404
        val r = core.acquire(roster(node(IP_1, DOMAIN_1)), EntryAcquireRequest())
        assertEquals(EntryTransport.HTTPS_DOMAIN, r.entry!!.transport)
    }

    @Test fun bothPathsFailingRemovesTheNodeForTwoMinutes() {
        assertEquals(EntryUnavailableReason.ALL_UNREACHABLE, core.acquire(roster(node(IP_1, DOMAIN_1)), EntryAcquireRequest()).reason)
        http.getStatus["http://$IP_1/"] = 200
        clock.now += 119_000L
        assertEquals(EntryUnavailableReason.ALL_UNREACHABLE, core.acquire(roster(node(IP_1, DOMAIN_1)), EntryAcquireRequest()).reason)
        clock.now += 2_000L
        assertNotNull(core.acquire(roster(node(IP_1, DOMAIN_1)), EntryAcquireRequest()).entry)
    }

    @Test fun warmEntryOlderThanNinetySecondsIsNotReturned() {
        http.getStatus["http://$IP_1/"] = 200
        val ros = roster(node(IP_1, DOMAIN_1))
        assertNotNull(core.acquire(ros, EntryAcquireRequest()).entry)
        clock.now += 90_001L
        assertEquals(EntryUnavailableReason.ALL_UNREACHABLE, core.acquire(ros, EntryAcquireRequest(liveProbe = false)).reason)
        assertNull(core.takeIp(setOf(IP_1), emptySet()))
    }

    @Test fun liveProbeFalseMakesNoNetworkCall() {
        val result = core.acquire(roster(node(IP_1, DOMAIN_1)), EntryAcquireRequest(liveProbe = false))
        assertEquals(EntryUnavailableReason.ALL_UNREACHABLE, result.reason)
        assertTrue(http.gets.isEmpty())
    }

    @Test fun emptyRosterAndAllExcludedAreReportedAsSuch() {
        assertEquals(EntryUnavailableReason.ROSTER_EMPTY, core.acquire(roster(), EntryAcquireRequest()).reason)
        assertEquals(EntryUnavailableReason.ROSTER_EMPTY, core.acquire(roster(node("bad ip", DOMAIN_1)), EntryAcquireRequest()).reason)
        http.getStatus["http://$IP_1/"] = 200
        assertEquals(EntryUnavailableReason.ALL_EXCLUDED,
            core.acquire(roster(node(IP_1, DOMAIN_1)), EntryAcquireRequest(excludeIps = setOf(IP_1))).reason)
    }

    @Test fun liveProbeRunsNoMoreThanSixAtOnce() {
        http.getDelayMs.set(150L)
        val nodes = (1..10).map { node("1.1.1.$it", "n$it.conet.network") }
        val r = core.acquire(EntryRoster(nodes, verified = true), EntryAcquireRequest())
        assertEquals(EntryUnavailableReason.ALL_UNREACHABLE, r.reason)
        assertTrue("max in flight ${http.maxInFlight.get()}", http.maxInFlight.get() <= 6)
    }

    @Test fun concurrentAcquiresDoNotDeadlock() {
        http.getStatus["http://$IP_1/"] = 200
        val ros = roster(node(IP_1, DOMAIN_1))
        val done = CountDownLatch(8)
        val failures = AtomicInteger(0)
        repeat(8) {
            Thread {
                try {
                    repeat(20) {
                        if (core.acquire(ros, EntryAcquireRequest()).entry == null) failures.incrementAndGet()
                    }
                } finally {
                    done.countDown()
                }
            }.start()
        }
        assertTrue(done.await(20, TimeUnit.SECONDS))
        assertEquals(0, failures.get())
    }

    @Test fun threeNodesDegradeHttpGloballyForTwoMinutes() {
        core.transport.rescued(DOMAIN_1)
        core.transport.rescued(DOMAIN_2)
        assertTrue(core.transport.httpAllowed(DOMAIN_3))
        core.transport.rescued(DOMAIN_3)
        assertFalse(core.transport.httpAllowed(DOMAIN_4))
        clock.now += 120_001L
        assertTrue(core.transport.httpAllowed(DOMAIN_4))
    }

    @Test fun rescuesOutsideTheWindowDoNotCount() {
        core.transport.rescued(DOMAIN_1)
        core.transport.rescued(DOMAIN_2)
        clock.now += 120_001L
        core.transport.rescued(DOMAIN_3)
        assertTrue(core.transport.httpAllowed(DOMAIN_4))
    }

    @Test fun networkChangeClearsDegradeAndUnavailableRecords() {
        core.transport.markUnavailable(DOMAIN_1)
        core.transport.markHttpDown(DOMAIN_2)
        core.networkChanged()
        assertFalse(core.transport.isUnavailable(DOMAIN_1))
        assertTrue(core.transport.httpAllowed(DOMAIN_2))
    }

    @Test fun businessErrorNeverChangesTransportState() {
        core.reportOutcome(EntryOutcomeReport(DOMAIN_1, EntryTransport.HTTP_IP, false, failureKind = EntryFailureKind.BUSINESS_ERROR))
        core.reportOutcome(EntryOutcomeReport(DOMAIN_1, EntryTransport.HTTPS_DOMAIN, false, failureKind = EntryFailureKind.BUSINESS_ERROR))
        assertTrue(core.transport.httpAllowed(DOMAIN_1))
        assertFalse(core.transport.isUnavailable(DOMAIN_1))
    }

    @Test fun httpFailureDegradesOnlyHttpAndHttpsFailureRemoves() {
        core.reportOutcome(EntryOutcomeReport(DOMAIN_1, EntryTransport.HTTP_IP, false, failureKind = EntryFailureKind.NOT_SENT))
        assertFalse(core.transport.httpAllowed(DOMAIN_1))
        assertFalse(core.transport.isUnavailable(DOMAIN_1))
        core.reportOutcome(EntryOutcomeReport(DOMAIN_1, EntryTransport.HTTPS_DOMAIN, false, failureKind = EntryFailureKind.HTTP_ERROR))
        assertTrue(core.transport.isUnavailable(DOMAIN_1))
    }

    @Test fun unverifiedTableNeverUsesPlainHttp() {
        http.getStatus["http://$IP_1/"] = 200
        http.getStatus["https://$DOMAIN_1/"] = 200
        val r = core.acquire(roster(node(IP_1, DOMAIN_1), verified = false), EntryAcquireRequest())
        assertEquals(EntryTransport.HTTPS_DOMAIN, r.entry!!.transport)
        assertTrue(http.gets.none { it.startsWith("http://") })
        assertEquals(listOf(EntryTransport.HTTPS_DOMAIN), core.plan(DOMAIN_1, IP_1, verified = false, singleAttempt = false))
    }

    @Test fun takeAndReportFailureFollowTheWarmSet() {
        http.getStatus["http://$IP_1/"] = 200
        assertNotNull(core.acquire(roster(node(IP_1, DOMAIN_1)), EntryAcquireRequest()).entry)
        assertEquals(IP_1, core.takeIp(setOf(IP_1), emptySet()))
        core.reportFailureIp(IP_1)
        assertNull(core.takeIp(setOf(IP_1), emptySet()))
    }

    @Test fun refreshKeepsAtMostEightAndDropsRemovedNodes() {
        val nodes = (1..10).map { node("1.1.1.$it", "n$it.conet.network") }
        nodes.forEach { http.getStatus["http://${it.ip}/"] = 200 }
        core.refresh(EntryRoster(nodes, verified = true))
        assertTrue(core.readyCount <= 8)
        core.refresh(EntryRoster(nodes.take(2), verified = true))
        assertTrue(core.readyCount <= 2)
    }

    @Test fun warmEntryUsesPlainHttpFirstWhenAllowed() {
        http.getStatus["http://$IP_1/"] = 200
        core.acquire(roster(node(IP_1, DOMAIN_1)), EntryAcquireRequest())
        val again = core.acquire(roster(node(IP_1, DOMAIN_1)), EntryAcquireRequest(liveProbe = false))
        assertEquals(EntryTransport.HTTP_IP, again.entry!!.transport)
        assertEquals(IP_1, again.entry!!.ip)
    }

    @Test fun acquireResultRequiresExactlyOneSide() {
        try {
            EntryAcquireResult(null, null)
            fail("both null must be refused")
        } catch (_: IllegalArgumentException) {
        }
        try {
            EntryAcquireResult(EntryNode(IP_1, DOMAIN_1, "K", EntryTransport.HTTP_IP, 1), EntryUnavailableReason.ROSTER_EMPTY)
            fail("both set must be refused")
        } catch (_: IllegalArgumentException) {
        }
    }

    @Test fun allowedDomainsFilterTheRoster() {
        http.getStatus["http://$IP_1/"] = 200
        val r = core.acquire(roster(node(IP_1, DOMAIN_1)), EntryAcquireRequest(allowedDomains = setOf(DOMAIN_2)))
        assertEquals(EntryUnavailableReason.ALL_EXCLUDED, r.reason)
        assertTrue(http.gets.none { it.contains(DOMAIN_2) })
    }
}

class EntryTransportTest {
    private val clock = Clock()

    private fun urls(t: EntryTransport): URL? =
        if (t == EntryTransport.HTTP_IP) URL("http://$IP_1/post") else URL("https://$DOMAIN_1/post")

    @Test fun notSentFallsBackToHttpsWithOneDeliveryEach() {
        val http = FakeHttp()
        http.postReply = { url ->
            if (url.startsWith("http://")) RawReply.NotSent else RawReply.Answer(200, "application/json", "{\"ok\":true}")
        }
        val sink = RecordingSink()
        val result = sendToNode(DOMAIN_1, listOf(EntryTransport.HTTP_IP, EntryTransport.HTTPS_DOMAIN), ByteArray(1), true, 1_000,
            http, ::urls, sink) { clock.now }
        assertEquals(EntryTransport.HTTPS_DOMAIN, result.transport)
        assertEquals(1, http.posts.count { it.startsWith("http://") })
        assertEquals(1, http.posts.count { it.startsWith("https://") })
        assertEquals(EntryFailureKind.NOT_SENT, sink.failures.first().second)
        assertEquals(listOf(DOMAIN_1), sink.rescued)
    }

    @Test fun uncertainWithoutResendStopsAtOnce() {
        val http = FakeHttp()
        http.postReply = { RawReply.Uncertain }
        val result = sendToNode(DOMAIN_1, listOf(EntryTransport.HTTP_IP, EntryTransport.HTTPS_DOMAIN), ByteArray(1), false, 1_000,
            http, ::urls, RecordingSink()) { clock.now }
        assertTrue(result.stopped)
        assertEquals(1, http.posts.size)
    }

    @Test fun uncertainWithResendMayFallBackToHttps() {
        val http = FakeHttp()
        http.postReply = { url -> if (url.startsWith("http://")) RawReply.Uncertain else RawReply.Answer(200, "application/json", "{}") }
        val result = sendToNode(DOMAIN_1, listOf(EntryTransport.HTTP_IP, EntryTransport.HTTPS_DOMAIN), ByteArray(1), true, 1_000,
            http, ::urls, RecordingSink()) { clock.now }
        assertFalse(result.stopped)
        assertEquals(EntryTransport.HTTPS_DOMAIN, result.transport)
    }

    @Test fun interceptedHtmlFallsBackToHttps() {
        val http = FakeHttp()
        http.postReply = { url ->
            if (url.startsWith("http://")) RawReply.Answer(200, "text/html", "<html>portal</html>")
            else RawReply.Answer(200, "application/json", "{\"ok\":true}")
        }
        val result = sendToNode(DOMAIN_1, listOf(EntryTransport.HTTP_IP, EntryTransport.HTTPS_DOMAIN), ByteArray(1), true, 1_000,
            http, ::urls, RecordingSink()) { clock.now }
        assertEquals(EntryTransport.HTTPS_DOMAIN, result.transport)
        assertEquals(2, http.posts.size)
    }

    @Test fun plainHttpBodyThatIsHtmlWithoutContentTypeIsIntercepted() {
        assertEquals(Attempt.Failed(EntryFailureKind.INTERCEPTED),
            classifyReply(EntryTransport.HTTP_IP, RawReply.Answer(200, "", "  <!doctype html>")))
    }

    @Test fun redirectIsNotAnAnswerOnEitherTransport() {
        assertEquals(Attempt.Failed(EntryFailureKind.REDIRECT), classifyReply(EntryTransport.HTTP_IP, RawReply.Answer(302, "", "")))
        assertEquals(Attempt.Failed(EntryFailureKind.REDIRECT), classifyReply(EntryTransport.HTTPS_DOMAIN, RawReply.Answer(301, "", "")))
    }

    @Test fun jsonNonTwoHundredIsTheNodesAnswerAndNotResent() {
        val http = FakeHttp()
        http.postReply = { RawReply.Answer(400, "application/json", "{\"ok\":false}") }
        val result = sendToNode(DOMAIN_1, listOf(EntryTransport.HTTP_IP, EntryTransport.HTTPS_DOMAIN), ByteArray(1), true, 1_000,
            http, ::urls, RecordingSink()) { clock.now }
        assertEquals(400, result.answer!!.status)
        assertEquals(1, http.posts.size)
    }

    @Test fun singleAttemptMediaFrameTriesOneAddressOnly() {
        val http = FakeHttp()
        http.postReply = { RawReply.NotSent }
        val result = sendToNode(DOMAIN_1, listOf(EntryTransport.HTTP_IP), ByteArray(1), true, 1_000,
            http, ::urls, RecordingSink()) { clock.now }
        assertEquals(EntryFailureKind.NOT_SENT, result.failure)
        assertEquals(1, http.posts.size)
    }

    @Test fun plainHttpUrlsOnlyForPublicIpsOnThePostAndRootPaths() {
        listOf("10.0.0.1", "127.0.0.1", "192.168.1.1", "172.16.0.1", "100.64.0.1", "224.0.0.1", "169.254.1.1", "203.0.113.1", "0.0.0.0")
            .forEach { assertNull(it, httpIpUrl(it, "/post")) }
        assertNull(httpIpUrl("::1", "/post"))
        assertNull(httpIpUrl(IP_1, "/post?x=1"))
        assertNull(httpIpUrl(IP_1, "/collect"))
        assertNull(httpIpUrl("$IP_1:80", "/post"))
        assertEquals("http://1.1.1.1/post", httpIpUrl(IP_1, "/post").toString())
        assertEquals("http://1.1.1.1/", httpIpUrl(IP_1, "/").toString())
    }

    @Test fun publicUnicastIpv4AndIpv6() {
        assertTrue(isPublicUnicastIp("1.1.1.1"))
        assertTrue(isPublicUnicastIp("8.8.8.8"))
        assertTrue(isPublicUnicastIp("2001:4860:4860::8888"))
        assertFalse(isPublicUnicastIp("fe80::1"))
        assertFalse(isPublicUnicastIp("fd00::1"))
        assertFalse(isPublicUnicastIp("2001:db8::1"))
    }

    @Test fun unavailableRecordExpiresAfterOneTwentySeconds() {
        val state = EntryTransportState { clock.now }
        state.markUnavailable(DOMAIN_1)
        assertTrue(state.isUnavailable(DOMAIN_1))
        clock.now += 120_001L
        assertFalse(state.isUnavailable(DOMAIN_1))
    }

    @Test fun transportChangeBumpsTheEpochOnce() {
        val state = EntryTransportState { clock.now }
        state.noteTransport(DOMAIN_1, EntryTransport.HTTP_IP)
        state.noteTransport(DOMAIN_1, EntryTransport.HTTP_IP)
        assertEquals(0L, state.epoch(DOMAIN_1))
        state.noteTransport(DOMAIN_1, EntryTransport.HTTPS_DOMAIN)
        assertEquals(1L, state.epoch(DOMAIN_1))
    }
}

class NetworkWatchTest {
    @Test fun firstAvailableOnlyRecordsTheNetwork() {
        val w = NetworkWatch<String>()
        assertEquals(NetEvent.RECORD, w.onAvailable("wifi"))
        assertFalse(w.offline)
    }

    @Test fun sameNetworkAgainChangesNothing() {
        val w = NetworkWatch<String>()
        w.onAvailable("wifi")
        assertEquals(NetEvent.NONE, w.onAvailable("wifi"))
    }

    @Test fun switchingNetworkIsAChange() {
        val w = NetworkWatch<String>()
        w.onAvailable("wifi")
        assertEquals(NetEvent.CHANGED, w.onAvailable("cell"))
    }

    @Test fun losingTheCurrentNetworkIsALossAndOffline() {
        val w = NetworkWatch<String>()
        w.onAvailable("wifi")
        assertEquals(NetEvent.LOST, w.onLost("wifi"))
        assertTrue(w.offline)
    }

    @Test fun restoringAfterALossIsAChangeNotAFirstRecord() {
        val w = NetworkWatch<String>()
        w.onAvailable("wifi")
        w.onLost("wifi")
        assertEquals(NetEvent.CHANGED, w.onAvailable("wifi"))
        assertFalse(w.offline)
    }

    @Test fun losingANetworkThatIsNotCurrentChangesNothing() {
        val w = NetworkWatch<String>()
        w.onAvailable("wifi")
        assertEquals(NetEvent.NONE, w.onLost("cell"))
        assertFalse(w.offline)
    }
}

class CoalescedTaskTest {
    @Test fun requestsWhileOneIsQueuedOrRunningMakeOneRun() {
        val queued = ArrayList<Runnable>()
        val executor = Executor { queued.add(it) }
        val runs = AtomicInteger()
        val task = CoalescedTask(executor) { runs.incrementAndGet() }
        repeat(50) { task.request() }
        assertEquals(1, queued.size)
        queued.removeAt(0).run()
        assertEquals(1, runs.get())
        task.request()
        assertEquals(1, queued.size)
    }
}

class EntryPoolReviewTest {
    private val probes: ExecutorService = Executors.newFixedThreadPool(EntryPoolCore.PROBE_PARALLEL)
    private val clock = Clock()
    private val http = FakeHttp()
    private val core = EntryPoolCore({ clock.now }, http, probes)

    @After fun tearDown() {
        probes.shutdownNow()
    }

    private fun https(domain: String): URL = URL("https://$domain/post")

    @Test fun probeFailureWhileOfflineRecordsNoUnavailableNode() {
        core.setOffline(true)
        val first = core.acquire(EntryRoster(listOf(node(IP_1, DOMAIN_1)), verified = true), EntryAcquireRequest())
        assertNull(first.entry)
        assertFalse(core.transport.isUnavailable(DOMAIN_1))
        core.setOffline(false)
        core.acquire(EntryRoster(listOf(node(IP_1, DOMAIN_1)), verified = true), EntryAcquireRequest())
        assertTrue(core.transport.isUnavailable(DOMAIN_1))
    }

    @Test fun liveProbeStillAnswersWhileTheBackgroundProbesAreStuck() {
        val background = Executors.newFixedThreadPool(EntryPoolCore.PROBE_PARALLEL)
        val live = Executors.newFixedThreadPool(EntryPoolCore.PROBE_PARALLEL)
        val gate = CountDownLatch(1)
        repeat(EntryPoolCore.PROBE_PARALLEL) { background.submit { gate.await() } }
        val h = FakeHttp().apply { getStatus["http://$IP_1/"] = 200 }
        val c = EntryPoolCore({ clock.now }, h, background, live)
        try {
            val r = c.acquire(EntryRoster(listOf(node(IP_1, DOMAIN_1)), verified = true), EntryAcquireRequest())
            assertEquals(DOMAIN_1, r.entry?.domain)
        } finally {
            gate.countDown()
            background.shutdownNow()
            live.shutdownNow()
        }
    }

    @Test fun rosterIsParsedOnceForRepeatedPostTargets() {
        var generation = 1L
        var table = listOf(node(IP_1, DOMAIN_1))
        var parses = 0
        val cache = RosterCache(
            stamp = { generation },
            load = { parses++; true to table },
            canonical = { core.candidates(it) },
        )
        repeat(100) { core.postTargets(cache.get(), DOMAIN_1, singleAttempt = false) }
        assertEquals(1, parses)
        table = listOf(node("2.2.2.2", DOMAIN_1))
        generation++
        val first = core.postTargets(cache.get(), DOMAIN_1, singleAttempt = false).first()
        assertEquals("http://2.2.2.2/post", first.url.toString())
        assertEquals(2, parses)
    }

    @Test fun liveAnswerSlowerThanTheLatencyLimitIsNotReturnedOrKept() {
        val now = Clock(0L)
        val slow = object : EntryHttp {
            override fun get(url: URL, timeoutMs: Int): Int {
                now.now += 1_600L
                return 200
            }
            override fun post(url: URL, body: ByteArray, connectTimeoutMs: Int, readTimeoutMs: Int): RawReply = RawReply.NotSent
        }
        val c = EntryPoolCore({ now.now }, slow, probes)
        val r = c.acquire(EntryRoster(listOf(node(IP_1, DOMAIN_1)), verified = true), EntryAcquireRequest())
        assertNull(r.entry)
        assertEquals(0, c.readyCount)
    }

    @Test fun ipv6NodesAreReachedOverHttpsOnly() {
        val targets = core.postTargets(
            EntryRoster(listOf(node("2001:4860:4860::8888", DOMAIN_1)), verified = true), DOMAIN_1, singleAttempt = false,
        )
        assertTrue(targets.isNotEmpty())
        assertTrue(targets.all { it.transport == EntryTransport.HTTPS_DOMAIN })
    }

    @Test fun unverifiedTableGivesNoPlainHttpAddress() {
        val targets = core.postTargets(EntryRoster(listOf(node(IP_1, DOMAIN_1)), verified = false), DOMAIN_1, singleAttempt = false)
        assertTrue(targets.isNotEmpty())
        assertTrue(targets.all { it.transport == EntryTransport.HTTPS_DOMAIN })
    }

    @Test fun failureOfANodeOutsideTheWarmSetIsRecorded() {
        core.candidates(listOf(node(IP_1, DOMAIN_1)))
        core.reportFailureIp(IP_1)
        assertTrue(core.transport.isUnavailable(DOMAIN_1))
    }

    @Test fun jsonNonTwoHundredOnHttpsIsBusinessErrorAndKeepsTheNode() {
        val h = FakeHttp().apply { postReply = { RawReply.Answer(400, "application/json", "{\"ok\":false}") } }
        val c = EntryPoolCore({ clock.now }, h, probes)
        val result = sendToNode(DOMAIN_1, listOf(EntryTransport.HTTPS_DOMAIN), ByteArray(1), true, 1_000, h,
            { https(DOMAIN_1) }, c, clock = { clock.now })
        assertEquals(400, result.answer!!.status)
        assertFalse(c.transport.isUnavailable(DOMAIN_1))
    }

    @Test fun httpsNonJsonServerErrorIsAnHttpErrorAndDropsTheNode() {
        val h = FakeHttp().apply { postReply = { RawReply.Answer(502, "text/html", "<html>") } }
        val sink = RecordingSink()
        sendToNode(DOMAIN_1, listOf(EntryTransport.HTTPS_DOMAIN), ByteArray(1), true, 1_000, h,
            { https(DOMAIN_1) }, sink, clock = { clock.now })
        assertEquals(EntryFailureKind.HTTP_ERROR, sink.failures.single().second)
    }

    @Test fun sendStopsBeforeASecondAddressWhenTheBudgetIsSpent() {
        val now = Clock(0L)
        val posts = AtomicInteger(0)
        val slow = object : EntryHttp {
            override fun get(url: URL, timeoutMs: Int): Int = 0
            override fun post(url: URL, body: ByteArray, connectTimeoutMs: Int, readTimeoutMs: Int): RawReply {
                posts.incrementAndGet()
                now.now += 12_000L
                return RawReply.NotSent
            }
        }
        val urls: (EntryTransport) -> URL? = { t ->
            if (t == EntryTransport.HTTP_IP) URL("http://$IP_1/post") else https(DOMAIN_1)
        }
        val result = sendToNode(DOMAIN_1, listOf(EntryTransport.HTTP_IP, EntryTransport.HTTPS_DOMAIN), ByteArray(1), true, 9_000,
            slow, urls, RecordingSink(), budgetEndMs = 13_000L, clock = { now.now })
        assertEquals(1, posts.get())
        assertEquals(EntryFailureKind.NOT_SENT, result.failure)
    }

    @Test fun sseUncertainBeforeTwoHundredFallsBackToTheNextAddress() {
        assertEquals(SseStep.Fallback(EntryFailureKind.UNCERTAIN), sseStep(true, BeamioSiCipherPost.SSE_UNCERTAIN, "", ""))
        assertEquals(SseStep.Fallback(EntryFailureKind.UNCERTAIN), sseStep(false, BeamioSiCipherPost.SSE_UNCERTAIN, "", ""))
    }

    @Test fun sseNonTwoHundredJsonIsTheNodesAnswerAndAHtmlPlainAnswerIsIntercepted() {
        assertEquals(SseStep.Reject(EntryFailureKind.BUSINESS_ERROR), sseStep(false, 400, "application/json", "{\"ok\":false}"))
        assertEquals(SseStep.Reject(EntryFailureKind.HTTP_ERROR), sseStep(false, 502, "text/html", "<html>"))
        assertEquals(SseStep.Fallback(EntryFailureKind.INTERCEPTED), sseStep(true, 200, "text/html", "<html>"))
    }

    @Test fun sseTwoHundredSplitsAnEventStreamFromAPlainBody() {
        assertEquals(SseStep.Open, sseStep(false, 200, "text/event-stream", ""))
        assertEquals(SseStep.OpenBody, sseStep(false, 200, "application/json", "{}"))
    }

    @Test fun plainHandshakeWithoutAnyStatusEndsAtTheHandshakeLimit() {
        ServerSocket(0, 5, InetAddress.getByName("127.0.0.1")).use { server ->
            Thread {
                try {
                    server.accept().use { Thread.sleep(10_000L) }
                } catch (_: Exception) {
                }
            }.apply { isDaemon = true }.start()
            val conn = URL("http://127.0.0.1:${server.localPort}/post").openConnection() as HttpURLConnection
            conn.requestMethod = "POST"
            conn.doOutput = true
            conn.connectTimeout = 5_000
            conn.readTimeout = 30_000
            conn.setFixedLengthStreamingMode(4)
            val started = System.currentTimeMillis()
            val (code, _) = BeamioSiCipherPost.sseHandshake(conn, byteArrayOf(1, 2, 3, 4), true, 1_000L)
            val took = System.currentTimeMillis() - started
            assertEquals(BeamioSiCipherPost.SSE_UNCERTAIN, code)
            assertTrue("handshake took $took ms", took < 5_000L)
        }
    }

    @Test fun webRosterIsNeverStoredAsTheSelectionTable() {
        val src = java.io.File("src/main/java/network/conet/chat/BeamioConetChatModule.kt").readText()
        val calls = Regex("storeChainRoster\\(").findAll(src).map { it.range.first }.toList()
        assertEquals(1, calls.size)
        val enclosing = Regex("\\n    (private |internal )?fun (\\w+)\\(").findAll(src.substring(0, calls.single()))
            .last().groupValues[2]
        assertEquals("applyChainRoute", enclosing)
    }
}

class EpochGateTest {
    @Test fun firstSightingIsNotAChangeAndALaterMoveIs() {
        val gate = EpochGate()
        assertFalse(gate.changed(DOMAIN_1, 0L))
        assertFalse(gate.changed(DOMAIN_1, 0L))
        assertTrue(gate.changed(DOMAIN_1, 1L))
        assertFalse(gate.changed(DOMAIN_1, 1L))
        assertFalse(gate.changed(DOMAIN_2, 0L))
    }
}

class UnverifiedTableRereadTest {
    @Test fun anUnverifiedTableMakesThePollReadTheChainAgain() {
        val src = java.io.File("src/main/java/network/conet/chat/BeamioGuardianNodeWatch.kt").readText()
        val guard = src.indexOf("if (!changed && !tableVerified(ctx)) {")
        assertTrue("guard missing", guard >= 0)
        val body = src.substring(guard, guard + 160)
        assertTrue("reread not forced: $body", body.contains("changed = true"))
    }
}

/**
 * Probe-path plain failures. The background refresh runs the probes, and a send then plans from the
 * transport state those probes left behind. The plain root probe must not count as a plain transport failure.
 */
class EntryPlainProbeCountingTest {
    private val probes: ExecutorService = Executors.newFixedThreadPool(EntryPoolCore.PROBE_PARALLEL)
    private val clock = Clock()
    private val http = FakeHttp()
    private val core = EntryPoolCore({ clock.now }, http, probes)

    @After fun tearDown() {
        probes.shutdownNow()
    }

    private fun roster(vararg nodes: BeamioChatPgpStore.SiNode) = EntryRoster(nodes.toList(), verified = true)

    private fun urlsOf(t: EntryTransport): URL? =
        if (t == EntryTransport.HTTP_IP) URL("http://$IP_1/post") else URL("https://$DOMAIN_1/post")

    @Test fun plainRootNon2xxSendsHttpsUntilTheNextProbeThenPlainAgain() {
        http.getStatus["http://$IP_1/"] = 404
        http.getStatus["https://$DOMAIN_1/"] = 200
        http.postReply = { RawReply.Answer(200, "application/json", "{\"ok\":true}") }
        core.refresh(roster(node(IP_1, DOMAIN_1)))
        // iOS rule: the probed transport holds until the next probe; a failed plain probe is not a degrade.
        assertEquals(listOf(EntryTransport.HTTPS_DOMAIN), core.plan(DOMAIN_1, IP_1, true, false))
        assertTrue(core.transport.httpAllowed(DOMAIN_1))
        val result = sendToNode(DOMAIN_1, core.plan(DOMAIN_1, IP_1, true, false), ByteArray(1), true, 1_000, http, ::urlsOf, RecordingSink()) { clock.now }
        assertEquals(EntryTransport.HTTPS_DOMAIN, result.transport)
        assertEquals(0, http.posts.count { it.startsWith("http://") })
        // The next probe passes over plain: plain comes back at once.
        http.getStatus["http://$IP_1/"] = 200
        clock.now += 90_001L
        core.refresh(roster(node(IP_1, DOMAIN_1)))
        assertEquals(listOf(EntryTransport.HTTP_IP, EntryTransport.HTTPS_DOMAIN), core.plan(DOMAIN_1, IP_1, true, false))
    }

    @Test fun plainProbeWithNoAnswerSendsHttpsButDoesNotDegrade() {
        http.getStatus["https://$DOMAIN_1/"] = 200
        core.refresh(roster(node(IP_1, DOMAIN_1)))
        assertEquals(listOf(EntryTransport.HTTPS_DOMAIN), core.plan(DOMAIN_1, IP_1, true, false))
        assertTrue(core.transport.httpAllowed(DOMAIN_1))
    }

    @Test fun plainReasonIsLoggedOncePerChangeWithFixedNames() {
        val reasons = CopyOnWriteArrayList<String>()
        val c = EntryPoolCore({ clock.now }, http, probes, plainLog = { reasons.add(it) })
        c.plan(DOMAIN_1, IP_1, verified = false, singleAttempt = false)
        c.plan(DOMAIN_1, IP_1, verified = false, singleAttempt = false)
        assertEquals(listOf("unverified_table"), reasons.toList())
        c.plan(DOMAIN_1, IP_1, verified = true, singleAttempt = false)
        assertEquals(listOf("unverified_table", "plain_allowed"), reasons.toList())
        c.transport.markHttpDown(DOMAIN_1)
        c.plan(DOMAIN_1, IP_1, verified = true, singleAttempt = false)
        c.plan(DOMAIN_1, IP_1, verified = true, singleAttempt = false)
        assertEquals(listOf("unverified_table", "plain_allowed", "node_degraded"), reasons.toList())
    }

    @Test fun plainSendFailureKindIsLoggedOncePerChange() {
        val reasons = CopyOnWriteArrayList<String>()
        val c = EntryPoolCore({ clock.now }, http, probes, plainLog = { reasons.add(it) })
        c.reportOutcome(EntryOutcomeReport(DOMAIN_1, EntryTransport.HTTP_IP, false, null, EntryFailureKind.INTERCEPTED))
        c.reportOutcome(EntryOutcomeReport(DOMAIN_2, EntryTransport.HTTP_IP, false, null, EntryFailureKind.INTERCEPTED))
        c.reportOutcome(EntryOutcomeReport(DOMAIN_3, EntryTransport.HTTP_IP, false, null, EntryFailureKind.NOT_SENT))
        assertEquals(
            listOf("plain_send_failed kind=INTERCEPTED", "plain_send_failed kind=NOT_SENT"),
            reasons.toList(),
        )
    }

    @Test fun threeNodesWithPlainRootRefusedDoNotDegradePlainGlobally() {
        val nodes = listOf("1.1.1.1" to "a.conet.network", "8.8.8.8" to "b.conet.network", "9.9.9.9" to "c.conet.network")
        for ((ip, d) in nodes) {
            http.getStatus["http://$ip/"] = 404
            http.getStatus["https://$d/"] = 200
        }
        core.refresh(EntryRoster(nodes.map { node(it.first, it.second) }, verified = true))
        assertTrue("the global rule must not be tripped by probes", core.transport.httpAllowed("d.conet.network"))
        assertEquals(listOf(EntryTransport.HTTPS_DOMAIN), core.plan("a.conet.network", "1.1.1.1", true, false))
        assertEquals(listOf(EntryTransport.HTTP_IP, EntryTransport.HTTPS_DOMAIN), core.plan("d.conet.network", "4.4.4.4", true, false))
    }
}

/**
 * A plain-HTTP /post answer is the node's own answer whatever its Content-Type: the node sends text/html
 * with a JSON body (or an empty one). Only a body that starts with markup is an interception.
 */
class EntryPlainHtmlAnswerTest {
    private val probes: ExecutorService = Executors.newFixedThreadPool(EntryPoolCore.PROBE_PARALLEL)
    private val clock = Clock()
    private val http = FakeHttp()
    private val core = EntryPoolCore({ clock.now }, http, probes)

    @After fun tearDown() {
        probes.shutdownNow()
    }

    private fun urlsFor(ip: String, domain: String): (EntryTransport) -> URL? = { t ->
        if (t == EntryTransport.HTTP_IP) URL("http://$ip/post") else URL("https://$domain/post")
    }

    @Test fun htmlHeaderWithJsonBodyIsTheNodesAnswer() {
        assertEquals(
            Attempt.Answered(200, "{\"ok\":true}"),
            classifyReply(EntryTransport.HTTP_IP, RawReply.Answer(200, "text/html; charset=utf-8", "{\"ok\":true}")),
        )
    }

    @Test fun htmlHeaderWithOkFalseJsonIsStillTheNodesAnswer() {
        val body = "{\"ok\":false,\"error\":\"pool_full\"}"
        assertEquals(
            Attempt.Answered(200, body),
            classifyReply(EntryTransport.HTTP_IP, RawReply.Answer(200, "text/html; charset=utf-8", body)),
        )
    }

    @Test fun htmlHeaderWithEmptyBodyIsTheNodesAnswer() {
        assertEquals(
            Attempt.Answered(200, ""),
            classifyReply(EntryTransport.HTTP_IP, RawReply.Answer(200, "text/html; charset=utf-8", "")),
        )
    }

    @Test fun markupBodyIsInterceptedWhateverTheHeader() {
        assertEquals(Attempt.Failed(EntryFailureKind.INTERCEPTED),
            classifyReply(EntryTransport.HTTP_IP, RawReply.Answer(200, "application/json", "<html>x")))
        assertEquals(Attempt.Failed(EntryFailureKind.INTERCEPTED),
            classifyReply(EntryTransport.HTTP_IP, RawReply.Answer(200, "text/html", "  <html>")))
    }

    @Test fun plainSendWithHtmlHeaderIsSentOnceAndNotDegraded() {
        http.postReply = { url ->
            if (url.startsWith("http://")) RawReply.Answer(200, "text/html; charset=utf-8", "{\"ok\":true}")
            else RawReply.Answer(200, "application/json", "{\"ok\":true}")
        }
        val plan = core.plan(DOMAIN_1, IP_1, true, false)
        val result = sendToNode(DOMAIN_1, plan, ByteArray(1), true, 1_000, http, urlsFor(IP_1, DOMAIN_1), core) { clock.now }
        assertEquals("the plain answer must be the send's answer", EntryTransport.HTTP_IP, result.transport)
        assertEquals(1, http.posts.count { it == "http://$IP_1/post" })
        assertEquals("a delivered plain send must not be sent again over https", 0, http.posts.count { it.startsWith("https://") })
        assertTrue(core.transport.httpAllowed(DOMAIN_1))
        assertEquals(listOf(EntryTransport.HTTP_IP, EntryTransport.HTTPS_DOMAIN), core.plan(DOMAIN_1, IP_1, true, false))
    }

    @Test fun threeNodesWithHtmlHeaderPlainSendsKeepPlainGlobally() {
        val nodes = listOf("1.1.1.1" to "a.conet.network", "8.8.8.8" to "b.conet.network", "9.9.9.9" to "c.conet.network")
        http.postReply = { url ->
            if (url.startsWith("http://")) RawReply.Answer(200, "text/html; charset=utf-8", "{\"ok\":true}")
            else RawReply.Answer(200, "application/json", "{\"ok\":true}")
        }
        for ((ip, d) in nodes) {
            val result = sendToNode(d, core.plan(d, ip, true, false), ByteArray(1), true, 1_000, http, urlsFor(ip, d), core) { clock.now }
            assertEquals(EntryTransport.HTTP_IP, result.transport)
        }
        assertEquals("no plain failure was recorded, so the global rule stays open", 3, http.posts.count { it.startsWith("http://") })
        assertTrue(core.transport.httpAllowed("d.conet.network"))
        assertEquals(listOf(EntryTransport.HTTP_IP, EntryTransport.HTTPS_DOMAIN), core.plan("d.conet.network", "4.4.4.4", true, false))
    }

}
