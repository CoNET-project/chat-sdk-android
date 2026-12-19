package network.conet.chat

import android.util.Log
import org.json.JSONObject
import java.io.BufferedInputStream
import java.net.HttpURLConnection
import java.net.URL
import java.util.concurrent.Executors

/**
 * OpenPGP ciphertext POST + mailbox SSE to Guardian SI entries.
 *
 * Body is `{ "data": armor }` only. Each send goes to one roster node, over plain HTTP
 * (`http://<IP>/post`, verified table only) first and HTTPS (`https://<domain>/post`) second;
 * the rules for falling back are in [sendToNode]. Entries come from [BeamioEntryPool].
 */
object BeamioSiCipherPost {
    private const val TAG = "BeamioSiPost"

    /** Upper bound for one [post] call across all attempts (the PWA bridge waits ~15 s). */
    private const val TOTAL_BUDGET_MS = 13_000L

    /** Sentinel status codes from the SSE handshake (no HTTP status came back). */
    internal const val SSE_NOT_SENT = -1
    internal const val SSE_UNCERTAIN = -2

    data class Result(
        val ok: Boolean,
        val status: Int,
        val body: String,
        val error: String,
    )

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
     * Failure report for one IP (a connection error from a caller). Reachable reports change nothing: the
     * pool refreshes latency through [BeamioEntryPool.reportOutcome] on its own sends.
     */
    fun scoreEntry(ip: String, reachable: Boolean, latencyMs: Int) {
        if (!reachable) BeamioEntryPool.reportFailure(ip)
    }

    fun isMarkedUnreachable(ip: String): Boolean {
        val ipNorm = normalizeIp(ip) ?: return false
        return BeamioEntryPool.isIpUnreachable(ipNorm)
    }

    /**
     * One roster node that the pool accepts (checked and not excluded). Warm entries are returned at once; the
     * pool probes only when none is warm. Unreachable nodes are never returned.
     */
    @Suppress("UNUSED_PARAMETER")
    fun getRandomNode(
        nodes: List<BeamioChatPgpStore.SiNode>,
        excludeIps: Set<String>,
        probeTimeoutMs: Int = 2_000,
    ): BeamioChatPgpStore.SiNode? {
        val entry = BeamioEntryPool.acquireFrom(nodes, EntryAcquireRequest(excludeIps = excludeIps)).entry ?: return null
        return nodes.firstOrNull { normalizeIp(it.ip) == entry.ip }?.copy(ip = entry.ip)
    }

    /**
     * POST until one 2xx. Each attempt picks a checked entry from the pool, or from [nodes] when the pool is cold,
     * then sends to it through [sendToNode]. [hedgeAfterMs]: a second entry starts when the first has not answered in
     * that time; the first 2xx wins (for call control, where a duplicate is harmless).
     *
     * [uncertainResend] false: when a send may have reached the node but its answer is lost, stop at once: no other
     * protocol and no other node.
     */
    fun post(
        armor: String,
        nodes: List<BeamioChatPgpStore.SiNode>,
        excludeIps: Set<String>,
        maxAttempts: Int = 4,
        hedgeAfterMs: Long? = null,
        /** Wait for an answer per attempt; no answer counts as a failure (next entry). */
        timeoutMs: Long = 12_000L,
    ): Result = postInternal(armor, nodes, excludeIps, maxAttempts, hedgeAfterMs, timeoutMs, uncertainResend = true)

    /** [post] with [uncertainResend] false: stop at a send that may have reached the node. Internal to the pool. */
    internal fun postInternal(
        armor: String,
        nodes: List<BeamioChatPgpStore.SiNode>,
        excludeIps: Set<String>,
        maxAttempts: Int,
        hedgeAfterMs: Long?,
        timeoutMs: Long,
        uncertainResend: Boolean,
    ): Result {
        val trimmed = armor.trim()
        if (!trimmed.contains("BEGIN PGP MESSAGE")) {
            return Result(false, 0, "", "not_pgp")
        }
        val bodyBytes = JSONObject().put("data", trimmed).toString().toByteArray(Charsets.UTF_8)
        val blocked = excludeIps.mapNotNull { normalizeIp(it) }.toSet()
        val roster = nodes.mapNotNull { node ->
            val ip = normalizeIp(node.ip) ?: return@mapNotNull null
            if (ip in blocked || BeamioSiEndpoint.host(node.domain) == null) return@mapNotNull null
            node.copy(ip = ip)
        }
        if (roster.isEmpty()) return Result(false, 0, "", "no_si_roster")

        val lock = Object()
        val skip = (excludeIps + blocked).toMutableSet()
        var winner: Result? = null
        var stopped = false
        var lastStatus = 0
        var lastErr = ""
        var lanesRunning = 0
        val attempts = maxAttempts.coerceAtLeast(1)
        val started = System.currentTimeMillis()

        fun decided() = synchronized(lock) { winner != null || stopped }

        fun lane(id: Int) {
            try {
                repeat(attempts) {
                    if (decided()) return
                    val remaining = TOTAL_BUDGET_MS - (System.currentTimeMillis() - started)
                    if (remaining < 2_500) return
                    val skipNow = synchronized(lock) { skip.toSet() }
                    val picked = BeamioEntryPool.acquireFrom(roster, EntryAcquireRequest(excludeIps = skipNow)).entry
                        ?: return
                    val ip = picked.ip
                    synchronized(lock) { skip.add(ip) }
                    val left = TOTAL_BUDGET_MS - (System.currentTimeMillis() - started)
                    if (left < 1_500) return
                    val t0 = System.currentTimeMillis()
                    val send = sendToNode(
                        domain = picked.domain,
                        plan = BeamioEntryPool.plan(picked.domain, picked.ip, singleAttempt = false),
                        body = bodyBytes,
                        uncertainResend = uncertainResend,
                        readTimeoutMs = minOf(timeoutMs, left - 500).toInt(),
                        budgetEndMs = started + TOTAL_BUDGET_MS,
                        http = BeamioEntryPool.http(),
                        urlOf = { transport -> targetUrl(transport, picked.ip, picked.domain) },
                        sink = BeamioEntryPool.outcomeSink(),
                        clock = { System.currentTimeMillis() },
                    )
                    if (send.stopped) {
                        synchronized(lock) {
                            stopped = true
                            lastErr = "uncertain_no_resend"
                            lock.notifyAll()
                        }
                        return
                    }
                    val answer = send.answer
                    if (answer == null) {
                        synchronized(lock) {
                            lastErr = when (send.failure) {
                                EntryFailureKind.NOT_SENT -> "connect_failed"
                                null -> "post_failed"
                                else -> send.failure.name.lowercase()
                            }
                        }
                        return@repeat
                    }
                    val latency = (System.currentTimeMillis() - t0).toInt()
                    synchronized(lock) { lastStatus = answer.status }
                    if (answer.status in 200..299) {
                        val capped = if (answer.text.length > 48_000) answer.text.substring(0, 48_000) else answer.text
                        if (!bodyOk(capped)) {
                            // SI may answer HTTP 200 with `{ "ok": false, "error": … }`. Trust the body.
                            Log.i(TAG, "http 2xx but body ok=false status=${answer.status}")
                            BeamioEntryPool.reportOutcome(
                                EntryOutcomeReport(
                                    picked.domain, send.transport ?: EntryTransport.HTTPS_DOMAIN,
                                    ok = false, failureKind = EntryFailureKind.BUSINESS_ERROR,
                                ),
                            )
                            return@repeat
                        }
                        Log.i(TAG, "si post ok status=${answer.status} latencyMs=$latency transport=${send.transport} lane=$id")
                        synchronized(lock) {
                            if (winner == null) winner = Result(true, answer.status, capped, "")
                            lock.notifyAll()
                        }
                        return
                    }
                    synchronized(lock) { lastErr = "http_${answer.status}" }
                }
            } finally {
                synchronized(lock) {
                    lanesRunning--
                    lock.notifyAll()
                }
            }
        }

        synchronized(lock) { lanesRunning = 1 }
        if (hedgeAfterMs != null && roster.size > 1) {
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
            while (winner == null && !stopped && lanesRunning > 0) {
                val left = TOTAL_BUDGET_MS - (System.currentTimeMillis() - started)
                if (left <= 0) break
                lock.wait(left)
            }
            winner?.let { return it }
            if (stopped) return Result(false, 0, "", lastErr)
            Log.i(TAG, "si post failed status=$lastStatus")
            return Result(false, lastStatus, "", lastErr.ifEmpty { "post_failed" })
        }
    }

    private fun targetUrl(transport: EntryTransport, ip: String, domain: String): URL? = when (transport) {
        EntryTransport.HTTP_IP -> httpIpUrl(ip, "/post")
        EntryTransport.HTTPS_DOMAIN -> postUrl(domain)?.let { URL(it) }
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
     *
     * [url] is an HTTPS origin of the roster. Before a 2xx, a send that was not delivered (connect failure, redirect,
     * intercepted answer) may move to the next transport of the same node; after a 2xx the stream is never switched.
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
                val original = BeamioSiEndpoint.parsePostUrl(url)
                val domain = original?.host?.let { BeamioSiEndpoint.host(it) }
                if (original == null || domain == null) {
                    reason = "invalid_si_endpoint"
                    return@execute
                }
                val targets = BeamioEntryPool.postTargets(domain).ifEmpty {
                    listOf(EntryPostTarget(original, EntryTransport.HTTPS_DOMAIN))
                }
                val bytes = JSONObject().put("data", armor).toString().toByteArray(Charsets.UTF_8)
                val sink = BeamioEntryPool.outcomeSink()
                var httpFailed = false
                for ((index, target) in targets.withIndex()) {
                    val last = index == targets.lastIndex
                    val isHttp = target.transport == EntryTransport.HTTP_IP
                    val started = System.currentTimeMillis()
                    // HTTPS goes through the origin check of BeamioSiEndpoint.openPost; plain HTTP targets were validated by httpIpUrl.
                    val current = (if (isHttp) target.url.openConnection() as HttpURLConnection
                        else BeamioSiEndpoint.openPost(target.url.toString()))?.apply {
                        requestMethod = "POST"
                        connectTimeout = if (isHttp) EntryTransportRules.HTTP_CONNECT_MS else connectTimeoutMs
                        readTimeout = idleTimeoutMs
                        instanceFollowRedirects = false
                        doOutput = true
                        setFixedLengthStreamingMode(bytes.size)
                        setRequestProperty("Content-Type", "application/json;charset=UTF-8")
                        setRequestProperty("Accept", "text/event-stream")
                        setRequestProperty("Connection", "keep-alive")
                    } ?: run {
                        reason = "invalid_si_endpoint"
                        return@execute
                    }
                    conn = current
                    handle.conn = current
                    val (code, text) = sseHandshake(current, bytes, isHttp, connectTimeoutMs.toLong())
                    val latency = (System.currentTimeMillis() - started).toInt()
                    val step = sseStep(isHttp, code, current.contentType.orEmpty(), text)
                    if (step is SseStep.Fallback) {
                        // Not delivered, or unknown whether it was: the next address of the same node, if there is one.
                        sink.outcome(domain, target.transport, false, latency, step.kind)
                        if (isHttp) httpFailed = true
                        current.disconnect()
                        conn = null
                        handle.conn = null
                        if (last) {
                            reason = when (step.kind) {
                                EntryFailureKind.NOT_SENT -> "Failed to connect"
                                EntryFailureKind.UNCERTAIN -> "sse_error"
                                else -> "HTTP $code"
                            }
                            return@execute
                        }
                        continue
                    }
                    if (step is SseStep.Reject) {
                        // The node's own answer: reported, and never a reason to try another address.
                        sink.outcome(domain, target.transport, false, null, step.kind)
                        reason = "HTTP $code"
                        return@execute
                    }
                    sink.outcome(domain, target.transport, true, latency, null)
                    if (httpFailed && !isHttp) sink.httpRescued(domain)
                    onOpen()
                    if (step == SseStep.OpenBody) {
                        // A 2xx answer that is not an event stream is handed back as it is.
                        val body = current.inputStream.bufferedReader(Charsets.UTF_8).use { it.readText() }
                        if (body.isNotEmpty()) onEvent(body)
                        reason = "server_closed"
                        return@execute
                    }
                    val stream = BufferedInputStream(current.inputStream)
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
                    return@execute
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

    private val handshakeWatchdog: java.util.concurrent.ScheduledExecutorService by lazy {
        java.util.concurrent.Executors.newSingleThreadScheduledExecutor { r ->
            Thread(r, "conet-si-handshake").apply { isDaemon = true }
        }
    }

    /**
     * Connect, write, read the status. Returns the status, or a sentinel when no status came back.
     * A plain-HTTP handshake with no status within [handshakeMs] is cut and counts as UNCERTAIN. A watchdog is used
     * because a read timeout set before connecting does not reliably bound the handshake.
     */
    internal fun sseHandshake(conn: HttpURLConnection, bytes: ByteArray, isHttp: Boolean, handshakeMs: Long): Pair<Int, String> {
        val settled = java.util.concurrent.atomic.AtomicBoolean(false)
        val watchdog = if (isHttp) {
            handshakeWatchdog.schedule({
                if (settled.compareAndSet(false, true)) {
                    try {
                        conn.disconnect()
                    } catch (_: Exception) {
                    }
                }
            }, handshakeMs, java.util.concurrent.TimeUnit.MILLISECONDS)
        } else {
            null
        }
        try {
            try {
                conn.connect()
            } catch (_: Exception) {
                return (if (settled.compareAndSet(false, true)) SSE_NOT_SENT else SSE_UNCERTAIN) to ""
            }
            try {
                conn.outputStream.use { it.write(bytes) }
            } catch (_: Exception) {
                return SSE_UNCERTAIN to ""
            }
            val code = try {
                conn.responseCode
            } catch (_: Exception) {
                return SSE_UNCERTAIN to ""
            }
            // The status came first, or the watchdog cut the connection first.
            if (!settled.compareAndSet(false, true)) return SSE_UNCERTAIN to ""
            val text = if (code !in 200..299) {
                conn.errorStream?.bufferedReader(Charsets.UTF_8)?.use { it.readText() }.orEmpty()
            } else {
                ""
            }
            return code to text
        } finally {
            watchdog?.cancel(false)
        }
    }

    // ---- internals ---------------------------------------------------------------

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

    /** SI sends raw JSON frames; classic SSE `data:` lines are accepted too. */
    private fun frameToPayload(block: String): String {
        val dataLines = block.lineSequence()
            .map { it.trimEnd() }
            .filter { it.startsWith("data:") }
            .map { it.removePrefix("data:").trimStart() }
            .toList()
        return (if (dataLines.isNotEmpty()) dataLines.joinToString("\n") else block).trim()
    }
}

/** What one SSE handshake answer means (stub: red until the real rules land). */
internal sealed class SseStep {
    /** Stream of a 2xx text/event-stream answer. */
    object Open : SseStep()
    /** Plain 2xx body that is not an event stream: handed back as-is. */
    object OpenBody : SseStep()
    /** Try the next address of the same node; [kind] is reported first. */
    data class Fallback(val kind: EntryFailureKind) : SseStep()
    /** Final answer of the node; [kind] is reported and the listen stops. */
    data class Reject(val kind: EntryFailureKind) : SseStep()
}

internal fun sseStep(isHttp: Boolean, code: Int, contentType: String, text: String): SseStep {
    val type = contentType.lowercase(java.util.Locale.ROOT)
    return when {
        code == BeamioSiCipherPost.SSE_NOT_SENT -> SseStep.Fallback(EntryFailureKind.NOT_SENT)
        code == BeamioSiCipherPost.SSE_UNCERTAIN -> SseStep.Fallback(EntryFailureKind.UNCERTAIN)
        code in 300..399 -> SseStep.Fallback(EntryFailureKind.REDIRECT)
        code in 200..299 && isHttp && type.startsWith("text/html") -> SseStep.Fallback(EntryFailureKind.INTERCEPTED)
        code in 200..299 && type.startsWith("text/event-stream") -> SseStep.Open
        code in 200..299 -> SseStep.OpenBody
        isJson(text) -> SseStep.Reject(EntryFailureKind.BUSINESS_ERROR)
        isHttp -> SseStep.Fallback(EntryFailureKind.INTERCEPTED)
        else -> SseStep.Reject(EntryFailureKind.HTTP_ERROR)
    }
}
