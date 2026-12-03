package network.conet.chat

import android.util.Log
import org.json.JSONObject
import java.io.BufferedInputStream
import java.io.BufferedReader
import java.io.InputStreamReader
import java.io.OutputStreamWriter
import java.net.HttpURLConnection
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors
import kotlin.random.Random

/**
 * OpenPGP ciphertext POST + mailbox SSE to Guardian SI entries.
 *
 * Target is the validated Guardian HTTPS origin, with body `{ "data": armor }` only.
 * IPs remain roster identities for exclusions and scoring.
 *
 * Entry choice is [getRandomNode]: IP-reachable nodes only, weighted by [scoreEntry].
 */
object BeamioSiCipherPost {
    private const val TAG = "BeamioSiPost"

    /** A failed IP stays out of [getRandomNode] this long, then may be probed again. */
    private const val UNREACHABLE_TTL_MS = 120_000L

    /** Upper bound for one [post] call across all attempts (the PWA bridge waits ~15 s). */
    private const val TOTAL_BUDGET_MS = 13_000L

    data class Result(
        val ok: Boolean,
        val status: Int,
        val body: String,
        val error: String,
    )

    /** Higher is better. Unscored reachable nodes start at 80. */
    private val entryScores = ConcurrentHashMap<String, Int>()

    /** IP → epoch ms until which [getRandomNode] must not return it. */
    private val unreachableUntil = ConcurrentHashMap<String, Long>()

    private val sseExecutor = Executors.newCachedThreadPool { r ->
        Thread(r, "conet-chat-sse").apply { isDaemon = true }
    }

    fun normalizeIp(raw: String?): String? {
        var trimmed = raw?.trim().orEmpty()
        if (trimmed.isEmpty() || trimmed.contains("/") || trimmed.contains(" ")) return null
        if (trimmed.startsWith("[") && trimmed.endsWith("]")) {
            trimmed = trimmed.substring(1, trimmed.length - 1)
        }
        if (trimmed.contains(":")) {
            if (trimmed.count { it == ':' } < 2 || trimmed.contains(".")) return null
            return trimmed
        }
        val parts = trimmed.split(".")
        if (parts.size != 4) return null
        for (part in parts) {
            if (part.isEmpty() || part.length > 3) return null
            if (part.length > 1 && part.startsWith("0")) return null
            val n = part.toIntOrNull() ?: return null
            if (n !in 0..255) return null
        }
        return trimmed
    }

    fun postUrl(domain: String): String? = BeamioSiEndpoint.postUrl(domain)

    /**
     * Score one entry after an IP probe, POST or SSE open.
     * `reachable == false` zeroes the score and keeps the IP out of every later
     * [getRandomNode] result for [UNREACHABLE_TTL_MS].
     */
    fun scoreEntry(ip: String, reachable: Boolean, latencyMs: Int) {
        val ipNorm = normalizeIp(ip) ?: return
        if (!reachable) {
            unreachableUntil[ipNorm] = System.currentTimeMillis() + UNREACHABLE_TTL_MS
            entryScores[ipNorm] = 0
            return
        }
        unreachableUntil.remove(ipNorm)
        val speed = maxOf(1, 500 - minOf(maxOf(latencyMs, 0), 500))
        val prev = maxOf(entryScores[ipNorm] ?: 80, 1)
        entryScores[ipNorm] = minOf(2000, prev / 2 + speed)
    }

    fun isMarkedUnreachable(ip: String): Boolean {
        val ipNorm = normalizeIp(ip) ?: return false
        val until = unreachableUntil[ipNorm] ?: return false
        if (until > System.currentTimeMillis()) return true
        unreachableUntil.remove(ipNorm)
        return false
    }

    /**
     * One roster node with a validated hostname that answered an HTTPS probe, weighted to higher
     * scores. Unreachable IPs are scored out and are never returned.
     */
    fun getRandomNode(
        nodes: List<BeamioChatPgpStore.SiNode>,
        excludeIps: Set<String>,
        probeTimeoutMs: Int = 2_000,
    ): BeamioChatPgpStore.SiNode? {
        val blocked = excludeIps.mapNotNull { normalizeIp(it) }.toSet()
        val now = System.currentTimeMillis()
        unreachableUntil.entries.removeIf { it.value <= now }
        val dead = unreachableUntil.keys.toSet()
        val scores = entryScores.toMap()

        val pool = ArrayList<BeamioChatPgpStore.SiNode>()
        val seen = HashSet<String>()
        for (node in nodes) {
            val ip = normalizeIp(node.ip) ?: continue
            if (ip in blocked || ip in dead || BeamioSiEndpoint.host(node.domain) == null || !seen.add(ip)) continue
            pool.add(node.copy(ip = ip))
        }

        // Warm pool first: an entry checked in the background returns at once (no probe here).
        if (pool.isNotEmpty()) {
            val byIp = pool.associateBy { it.ip }
            BeamioEntryPool.take(byIp.keys, emptySet())?.let { ip -> byIp[ip]?.let { return it } }
            BeamioEntryPool.warmNow()
        }
        var probes = 0
        while (pool.isNotEmpty() && probes < 6) {
            val picked = weightedPick(pool, scores) ?: return null
            probes++
            val probe = probeNode(picked.domain, probeTimeoutMs)
            if (probe.reachable) {
                scoreEntry(picked.ip, reachable = true, latencyMs = probe.latencyMs)
                return picked
            }
            scoreEntry(picked.ip, reachable = false, latencyMs = probe.latencyMs)
            pool.removeAll { normalizeIp(it.ip) == picked.ip }
        }
        return null
    }

    /**
     * POST until one 2xx. Each attempt uses the selected entry's validated HTTPS hostname.
     *
     * Entries come from the warm pool ([BeamioEntryPool]): checked recently, random,
     * different from the last few sends. Only when the pool has nothing usable does
     * an attempt probe a roster node first ([getRandomNode]). [hedgeAfterMs]: a second
     * entry starts when the first has not answered in that time; the first 2xx wins
     * (for call control, where a duplicate is harmless).
     */
    fun post(
        armor: String,
        nodes: List<BeamioChatPgpStore.SiNode>,
        excludeIps: Set<String>,
        maxAttempts: Int = 4,
        hedgeAfterMs: Long? = null,
        /** Wait for an answer per attempt; no answer counts as a failure (next entry). */
        timeoutMs: Long = 12_000L,
    ): Result {
        val trimmed = armor.trim()
        if (!trimmed.contains("BEGIN PGP MESSAGE")) {
            return Result(false, 0, "", "not_pgp")
        }
        val body = JSONObject().put("data", trimmed).toString()
        val blocked = excludeIps.mapNotNull { normalizeIp(it) }.toSet()
        val roster = nodes.mapNotNull { node ->
            val ip = normalizeIp(node.ip) ?: return@mapNotNull null
            if (ip in blocked || BeamioSiEndpoint.host(node.domain) == null) return@mapNotNull null
            node.copy(ip = ip)
        }
        if (roster.isEmpty()) return Result(false, 0, "", "no_si_roster")
        val nodesByIp = roster.associateBy { it.ip }
        val rosterIps = nodesByIp.keys
        // A single named entry (e.g. armor wrapped to that entry's key) is never swapped.
        val usePool = rosterIps.size > 1

        val lock = Object()
        val skip = (excludeIps + blocked).toMutableSet()
        var winner: Result? = null
        var lastStatus = 0
        var lastErr = ""
        var lanesRunning = 0
        val attempts = maxAttempts.coerceAtLeast(1)
        val started = System.currentTimeMillis()

        fun decided() = synchronized(lock) { winner != null }

        fun lane(id: Int) {
            try {
                repeat(attempts) {
                    if (decided()) return
                    val remaining = TOTAL_BUDGET_MS - (System.currentTimeMillis() - started)
                    if (remaining < 2_500) return
                    val skipNow = synchronized(lock) { skip.toSet() }
                    var warm = false
                    val entry = (if (usePool) BeamioEntryPool.take(rosterIps, skipNow)
                        ?.let(nodesByIp::get)?.also { warm = true } else null)
                        ?: getRandomNode(roster, skipNow, probeTimeoutMs = minOf(2_000L, remaining / 3).toInt())
                        ?: return
                    val ip = entry.ip
                    synchronized(lock) { skip.add(ip) }
                    val url = postUrl(entry.domain) ?: return@repeat
                    val left = TOTAL_BUDGET_MS - (System.currentTimeMillis() - started)
                    if (left < 1_500) return
                    val t0 = System.currentTimeMillis()
                    val (status, text) = httpPost(url, body, minOf(timeoutMs, left - 500).toInt())
                    val latency = (System.currentTimeMillis() - t0).toInt()
                    synchronized(lock) { lastStatus = status }
                    if (status in 200..299) {
                        val capped = if (text.length > 48_000) text.substring(0, 48_000) else text
                        if (!bodyOk(capped)) {
                            // SI may answer HTTP 200 with `{ "ok": false, "error": … }`. Trust the body.
                            Log.i(TAG, "http 2xx but body ok=false status=$status")
                            scoreEntry(ip, reachable = true, latencyMs = 500)
                            return@repeat
                        }
                        scoreEntry(ip, reachable = true, latencyMs = latency)
                        Log.i(TAG, "http ip ok status=$status latencyMs=$latency warm=${if (warm) "yes" else "no"} lane=$id")
                        synchronized(lock) { if (winner == null) winner = Result(true, status, capped, "") }
                        return
                    }
                    BeamioEntryPool.reportFailure(ip)
                    if (status == 0) {
                        synchronized(lock) { lastErr = "connect_failed" }
                        scoreEntry(ip, reachable = false, latencyMs = latency)
                    } else {
                        synchronized(lock) { lastErr = "http_$status" }
                        scoreEntry(ip, reachable = true, latencyMs = 500)
                    }
                }
            } finally {
                synchronized(lock) {
                    lanesRunning--
                    lock.notifyAll()
                }
            }
        }

        synchronized(lock) { lanesRunning = 1 }
        if (hedgeAfterMs != null && rosterIps.size > 1) {
            synchronized(lock) { lanesRunning = 2 }
            sseExecutor.execute {
                try {
                    Thread.sleep(hedgeAfterMs)
                } catch (_: InterruptedException) {
                }
                if (decided()) {
                    synchronized(lock) {
                        lanesRunning--
                        lock.notifyAll()
                    }
                } else {
                    lane(1)
                }
            }
        }
        lane(0)
        synchronized(lock) {
            while (winner == null && lanesRunning > 0) {
                val left = TOTAL_BUDGET_MS - (System.currentTimeMillis() - started)
                if (left <= 0) break
                lock.wait(left)
            }
            winner?.let { return it }
            Log.i(TAG, "http ip failed status=$lastStatus")
            return Result(false, lastStatus, "", lastErr.ifEmpty { "post_failed" })
        }
    }

    // ---- SSE ---------------------------------------------------------------------

    /** Cancel handle for a running [postSse]. */
    class SseHandle internal constructor() {
        @Volatile
        internal var conn: HttpURLConnection? = null

        @Volatile
        var cancelled: Boolean = false
            private set

        fun cancel() {
            cancelled = true
            try {
                conn?.disconnect()
            } catch (_: Exception) {
            }
        }
    }

    /**
     * POST `{ data: armor }` and keep the connection open for SSE frames.
     * [onOpen] fires after a 2xx status; [onEvent] receives one payload per frame;
     * [onClosed] fires exactly once with a short reason (`server_closed`, `HTTP 502`, …).
     */
    fun postSse(
        url: String,
        armor: String,
        connectTimeoutMs: Int = 12_000,
        idleTimeoutMs: Int = 120_000,
        onOpen: () -> Unit,
        onEvent: (String) -> Unit,
        onClosed: (String) -> Unit,
    ): SseHandle {
        val handle = SseHandle()
        sseExecutor.execute {
            var reason = "server_closed"
            var conn: HttpURLConnection? = null
            try {
                val approved = BeamioSiEndpoint.openPost(url)
                if (approved == null) {
                    reason = "invalid_si_endpoint"
                    return@execute
                }
                conn = approved.apply {
                    requestMethod = "POST"
                    connectTimeout = connectTimeoutMs
                    readTimeout = idleTimeoutMs
                    doOutput = true
                    setRequestProperty("Content-Type", "application/json;charset=UTF-8")
                    setRequestProperty("Accept", "text/event-stream")
                    setRequestProperty("Connection", "keep-alive")
                }
                handle.conn = conn
                val body = JSONObject().put("data", armor).toString()
                OutputStreamWriter(conn.outputStream, Charsets.UTF_8).use { it.write(body) }
                val code = conn.responseCode
                if (code !in 200..299 || conn.inputStream == null) {
                    reason = "HTTP $code"
                } else {
                    onOpen()
                    val stream = BufferedInputStream(conn.inputStream)
                    val buf = ByteArray(4096)
                    val sse = StringBuilder()
                    while (!handle.cancelled) {
                        val n = stream.read(buf)
                        if (n < 0) break
                        sse.append(String(buf, 0, n, Charsets.UTF_8))
                        while (true) {
                            val crlf = sse.indexOf("\r\n\r\n")
                            val lf = sse.indexOf("\n\n")
                            val idx = when {
                                crlf >= 0 && (lf < 0 || crlf <= lf) -> crlf to 4
                                lf >= 0 -> lf to 2
                                else -> break
                            }
                            val block = sse.substring(0, idx.first)
                            sse.delete(0, idx.first + idx.second)
                            val payload = frameToPayload(block)
                            if (payload.isNotEmpty()) onEvent(payload)
                        }
                    }
                    reason = if (handle.cancelled) "root_stop" else "server_closed"
                }
            } catch (e: Exception) {
                reason = if (handle.cancelled) "root_stop" else (e.message ?: "sse_error")
            } finally {
                try {
                    conn?.disconnect()
                } catch (_: Exception) {
                }
                handle.conn = null
                onClosed(reason)
            }
        }
        return handle
    }

    /** SI sends raw JSON frames; classic SSE `data:` lines are accepted too. */
    private fun frameToPayload(block: String): String {
        val dataLines = block.lineSequence()
            .map { it.trimEnd() }
            .filter { it.startsWith("data:") }
            .map { it.removePrefix("data:").trimStart() }
            .toList()
        return (if (dataLines.isNotEmpty()) dataLines.joinToString("\n") else block).trim()
    }

    // ---- internals ---------------------------------------------------------------

    private fun weightedPick(
        pool: List<BeamioChatPgpStore.SiNode>,
        scores: Map<String, Int>,
    ): BeamioChatPgpStore.SiNode? {
        if (pool.isEmpty()) return null
        val weights = pool.map { node ->
            val ip = normalizeIp(node.ip) ?: return@map 1
            maxOf(scores[ip] ?: 80, 1)
        }
        val total = weights.sum()
        if (total <= 0) return pool.random()
        var draw = Random.nextInt(total)
        for (i in weights.indices) {
            draw -= weights[i]
            if (draw < 0) return pool[i]
        }
        return pool.last()
    }

    /** A redirect, a timeout and a connection error are ineligible for the warm pool. */
    internal fun probeNode(domain: String, timeoutMs: Int): ProbeResult {
        val url = BeamioSiEndpoint.probeUrl(domain) ?: return ProbeResult(false, 0)
        val started = System.currentTimeMillis()
        var conn: HttpURLConnection? = null
        return try {
            conn = (url.openConnection() as HttpURLConnection).apply {
                requestMethod = "GET"
                connectTimeout = timeoutMs
                readTimeout = timeoutMs
                instanceFollowRedirects = false
                setRequestProperty("Accept", "text/html")
            }
            val code = conn.responseCode
            val latency = (System.currentTimeMillis() - started).toInt()
            ProbeResult(reachable = code > 0 && code !in 300..399, latencyMs = latency)
        } catch (e: Exception) {
            Log.w(TAG, "http probe error ${e.javaClass.simpleName}: ${e.message?.take(160).orEmpty()}")
            ProbeResult(reachable = false, latencyMs = timeoutMs)
        } finally {
            conn?.disconnect()
        }
    }

    /** Prefer JSON `ok` / `success` when present; empty or non-JSON 2xx → true. */
    private fun bodyOk(text: String): Boolean {
        val trimmed = text.trim()
        if (trimmed.isEmpty()) return true
        return try {
            val obj = JSONObject(trimmed)
            when {
                obj.has("ok") -> obj.optBoolean("ok", true)
                obj.has("success") -> obj.optBoolean("success", true)
                else -> true
            }
        } catch (_: Exception) {
            true
        }
    }

    private fun httpPost(url: String, body: String, readTimeoutMs: Int): Pair<Int, String> {
        var conn: HttpURLConnection? = null
        return try {
            conn = (BeamioSiEndpoint.openPost(url) ?: return 0 to "").apply {
                requestMethod = "POST"
                connectTimeout = 10_000
                readTimeout = readTimeoutMs
                doOutput = true
                setRequestProperty("Content-Type", "application/json")
            }
            OutputStreamWriter(conn.outputStream, Charsets.UTF_8).use { it.write(body) }
            val code = conn.responseCode
            val stream = if (code in 200..299) conn.inputStream else conn.errorStream
            val text = stream?.let {
                BufferedReader(InputStreamReader(it, Charsets.UTF_8)).use { r -> r.readText() }
            }.orEmpty()
            code to text
        } catch (e: Exception) {
            // diagnostic: the cause is logged by class and message only (no body, no key). Status 0 means no HTTP answer.
            Log.w(TAG, "http post error ${e.javaClass.simpleName}: ${e.message?.take(160).orEmpty()}")
            0 to ""
        } finally {
            conn?.disconnect()
        }
    }

    internal data class ProbeResult(val reachable: Boolean, val latencyMs: Int)
}
