package network.conet.chat

import org.json.JSONArray
import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.URL
import java.util.Locale

/**
 * Transport rules for roster entries: per-node state, plain-HTTP probes and the
 * one-node send with its fallback rules. Internal to the SDK. The public surface is
 * in [BeamioEntryPool] and [BeamioSiCipherPost].
 *
 * Logs in this file use fixed names only: no IP, no domain, no account.
 */
internal object EntryTransportRules {
    /** Degrade and unavailable records last this long. */
    const val DOWN_MS = 120_000L

    /** Window for the global rule: this many different nodes with HTTP failed and HTTPS then answered. */
    const val GLOBAL_WINDOW_MS = 120_000L
    const val GLOBAL_NODE_COUNT = 3

    /** One GET probe. */
    const val PROBE_MS = 2_000

    /** Connect timeout for the plain-HTTP POST; a timeout here means the request was never sent. */
    const val HTTP_CONNECT_MS = 2_000

    /** Connect timeout for the HTTPS POST, unchanged from the earlier SDK. */
    const val HTTPS_CONNECT_MS = 10_000
    /** Below this much time left in the send budget, no further address is tried. */
    const val MIN_ATTEMPT_MS = 1_500L
    /** Margin kept back from the send budget for reading the answer. */
    const val READ_MARGIN_MS = 500L
    /** Live answers slower than this are not used, as in the refresh. */
    const val MAX_LATENCY_MS = 1_500
}

/** One HTTP exchange as the transport sees it. Injected so tests need no network. */
internal interface EntryHttp {
    /** GET. Returns the HTTP status, or 0 when no status came back (connect failure, timeout). Never follows redirects. */
    fun get(url: URL, timeoutMs: Int): Int

    /** POST [body]. [RawReply.NotSent] only when the connection was never made. */
    fun post(url: URL, body: ByteArray, connectTimeoutMs: Int, readTimeoutMs: Int): RawReply
}

internal sealed class RawReply {
    /** The connection was not made: refused, or connect timed out. The node has not received the request. */
    object NotSent : RawReply()

    /** The body was written, or the answer was cut off: the node may have received the request. */
    object Uncertain : RawReply()

    data class Answer(val status: Int, val contentType: String, val text: String) : RawReply()
}

/** Production transport on [HttpURLConnection]. Redirects are never followed. */
internal object UrlEntryHttp : EntryHttp {
    override fun get(url: URL, timeoutMs: Int): Int {
        var conn: HttpURLConnection? = null
        return try {
            conn = (url.openConnection() as HttpURLConnection).apply {
                requestMethod = "GET"
                connectTimeout = timeoutMs
                readTimeout = timeoutMs
                instanceFollowRedirects = false
                setRequestProperty("Accept", "text/html")
            }
            conn.responseCode
        } catch (_: Exception) {
            0
        } finally {
            conn?.disconnect()
        }
    }

    override fun post(url: URL, body: ByteArray, connectTimeoutMs: Int, readTimeoutMs: Int): RawReply {
        val conn = (url.openConnection() as HttpURLConnection).apply {
            requestMethod = "POST"
            connectTimeout = connectTimeoutMs
            readTimeout = readTimeoutMs
            instanceFollowRedirects = false
            doOutput = true
            // A fixed length stops the system from quietly resending a body it could not finish.
            setFixedLengthStreamingMode(body.size)
            setRequestProperty("Content-Type", "application/json")
        }
        try {
            try {
                conn.connect()
            } catch (_: Exception) {
                return RawReply.NotSent
            }
            try {
                conn.outputStream.use { it.write(body) }
            } catch (_: Exception) {
                return RawReply.Uncertain
            }
            return try {
                val code = conn.responseCode
                val stream = if (code in 200..299) conn.inputStream else conn.errorStream
                val text = stream?.bufferedReader(Charsets.UTF_8)?.use { it.readText() }.orEmpty()
                RawReply.Answer(code, conn.contentType.orEmpty(), text)
            } catch (_: Exception) {
                RawReply.Uncertain
            }
        } finally {
            conn.disconnect()
        }
    }
}

/** What one reply means for the node. */
internal sealed class Attempt {
    /** The node answered: a 2xx, or a JSON reply with a non-2xx status. */
    data class Answered(val status: Int, val text: String) : Attempt()

    data class Failed(val kind: EntryFailureKind) : Attempt()
}

/**
 * Classification. A plain HTTP 2xx is the node's answer unless its body starts with markup: the node sends its JSON
 * under Content-Type text/html, so the header is not judged.
 */
internal fun classifyReply(transport: EntryTransport, raw: RawReply): Attempt = when (raw) {
    RawReply.NotSent -> Attempt.Failed(EntryFailureKind.NOT_SENT)
    RawReply.Uncertain -> Attempt.Failed(EntryFailureKind.UNCERTAIN)
    is RawReply.Answer -> when {
        raw.status in 300..399 -> Attempt.Failed(EntryFailureKind.REDIRECT)
        transport == EntryTransport.HTTP_IP -> when {
            raw.status in 200..299 && raw.text.trimStart().startsWith("<") -> Attempt.Failed(EntryFailureKind.INTERCEPTED)
            raw.status in 200..299 -> Attempt.Answered(raw.status, raw.text)
            isJson(raw.text) -> Attempt.Answered(raw.status, raw.text)
            else -> Attempt.Failed(EntryFailureKind.INTERCEPTED)
        }
        raw.status in 200..299 -> Attempt.Answered(raw.status, raw.text)
        isJson(raw.text) -> Attempt.Answered(raw.status, raw.text)
        else -> Attempt.Failed(EntryFailureKind.HTTP_ERROR)
    }
}

internal fun isJson(text: String): Boolean {
    val trimmed = text.trim()
    if (trimmed.isEmpty()) return false
    return try {
        if (trimmed.startsWith("[")) JSONArray(trimmed) else JSONObject(trimmed)
        true
    } catch (_: Exception) {
        false
    }
}

/** Where the transport reports what happened to one node. Implemented by the pool core. */
internal interface EntryOutcomeSink {
    fun outcome(domain: String, transport: EntryTransport, ok: Boolean, latencyMs: Int?, failureKind: EntryFailureKind?)

    /** HTTPS answered for a node whose plain-HTTP attempt failed in the same send. */
    fun httpRescued(domain: String)
}

internal data class NodeSendResult(
    val answer: Attempt.Answered? = null,
    val transport: EntryTransport? = null,
    val failure: EntryFailureKind? = null,
    /** True when the send must end now: an uncertain outcome without [uncertainResend]. */
    val stopped: Boolean = false,
)

/**
 * Send [body] to one node through [plan] (already decided by the caller: plain HTTP first,
 * then HTTPS, or HTTPS alone). Falls back from HTTP to HTTPS only when the request was not
 * delivered (NOT_SENT, REDIRECT, INTERCEPTED) or, with [uncertainResend], when the outcome is
 * UNCERTAIN. A JSON answer, even a non-2xx one, is the node's answer and is never re-sent.
 */
internal fun sendToNode(
    domain: String,
    plan: List<EntryTransport>,
    body: ByteArray,
    uncertainResend: Boolean,
    readTimeoutMs: Int,
    http: EntryHttp,
    urlOf: (EntryTransport) -> URL?,
    sink: EntryOutcomeSink,
    budgetEndMs: Long? = null,
    clock: () -> Long,
): NodeSendResult {
    var httpFailed = false
    var lastFailure: EntryFailureKind? = null
    for (transport in plan) {
        val url = urlOf(transport) ?: continue
        var connectMs = if (transport == EntryTransport.HTTP_IP) {
            EntryTransportRules.HTTP_CONNECT_MS
        } else {
            EntryTransportRules.HTTPS_CONNECT_MS
        }
        var readMs = readTimeoutMs
        if (budgetEndMs != null) {
            // Each address gets what is left of the whole budget, never a fresh full timeout.
            val remaining = budgetEndMs - clock()
            if (remaining < EntryTransportRules.MIN_ATTEMPT_MS) break
            connectMs = minOf(connectMs.toLong(), remaining).toInt()
            readMs = minOf(readTimeoutMs.toLong(), remaining - EntryTransportRules.READ_MARGIN_MS).toInt()
        }
        val started = clock()
        val raw = http.post(url, body, connectMs, readMs)
        val latency = (clock() - started).toInt()
        when (val attempt = classifyReply(transport, raw)) {
            is Attempt.Answered -> {
                if (attempt.status !in 200..299) {
                    // The node's own JSON answer is business: it never changes the transport state.
                    sink.outcome(domain, transport, false, null, EntryFailureKind.BUSINESS_ERROR)
                    return NodeSendResult(answer = attempt, transport = transport, failure = EntryFailureKind.BUSINESS_ERROR)
                }
                sink.outcome(domain, transport, true, latency, null)
                if (httpFailed && transport == EntryTransport.HTTPS_DOMAIN) sink.httpRescued(domain)
                return NodeSendResult(answer = attempt, transport = transport)
            }
            is Attempt.Failed -> {
                if (attempt.kind == EntryFailureKind.UNCERTAIN && !uncertainResend) {
                    return NodeSendResult(failure = attempt.kind, stopped = true)
                }
                sink.outcome(domain, transport, false, latency, attempt.kind)
                lastFailure = attempt.kind
                if (transport == EntryTransport.HTTP_IP) {
                    httpFailed = true
                    continue
                }
                return NodeSendResult(failure = attempt.kind)
            }
        }
    }
    return NodeSendResult(failure = lastFailure)
}

/**
 * Per-node transport state, keyed by canonical domain. A node whose plain HTTP
 * failed but whose HTTPS answered is degraded to HTTPS for 120 s. Three such nodes inside
 * 120 s degrade plain HTTP globally for 120 s. Every change of the transport used for a node
 * bumps its epoch; the voice entry picker resets its samples when the epoch moves.
 */
internal class EntryTransportState(private val clock: () -> Long) {
    private val lock = Any()
    private val httpDownUntil = HashMap<String, Long>()
    private val unavailableUntil = HashMap<String, Long>()
    private val rescuedAt = LinkedHashMap<String, Long>()
    private var globalHttpDownUntil = 0L
    private val lastTransport = HashMap<String, EntryTransport>()
    private val epochs = HashMap<String, Long>()

    fun httpAllowed(domain: String): Boolean = synchronized(lock) {
        val now = clock()
        now >= globalHttpDownUntil && (httpDownUntil[domain] ?: 0L) <= now
    }

    /** True while the global plain-HTTP window is open. */
    fun globalDown(): Boolean = synchronized(lock) { clock() < globalHttpDownUntil }

    fun markHttpDown(domain: String) = synchronized(lock) {
        httpDownUntil[domain] = clock() + EntryTransportRules.DOWN_MS
    }

    fun isUnavailable(domain: String): Boolean = synchronized(lock) {
        val until = unavailableUntil[domain] ?: return@synchronized false
        if (until > clock()) {
            true
        } else {
            unavailableUntil.remove(domain)
            false
        }
    }

    fun markUnavailable(domain: String) = synchronized(lock) {
        unavailableUntil[domain] = clock() + EntryTransportRules.DOWN_MS
    }

    fun rescued(domain: String) = synchronized(lock) {
        val now = clock()
        rescuedAt[domain] = now
        rescuedAt.entries.removeAll { now - it.value > EntryTransportRules.GLOBAL_WINDOW_MS }
        if (rescuedAt.size >= EntryTransportRules.GLOBAL_NODE_COUNT) {
            globalHttpDownUntil = now + EntryTransportRules.DOWN_MS
            rescuedAt.clear()
        }
    }

    fun noteTransport(domain: String, transport: EntryTransport) = synchronized(lock) {
        val previous = lastTransport.put(domain, transport)
        if (previous != null && previous != transport) epochs[domain] = (epochs[domain] ?: 0L) + 1L
    }

    fun epoch(domain: String): Long = synchronized(lock) { epochs[domain] ?: 0L }

    /** Network changed: forget degrade and unavailable records. */
    fun clearAll() = synchronized(lock) {
        httpDownUntil.clear()
        unavailableUntil.clear()
        rescuedAt.clear()
        globalHttpDownUntil = 0L
    }
}

/**
 * Plain-HTTP URL for a roster IP: `http://<IP>/post` or `http://<IP>/`, port 80, public unicast IPv4 only.
 * IPv6 nodes are reached over HTTPS only (same rule as iOS).
 */
internal fun httpIpUrl(ip: String, path: String): URL? {
    if (path != "/post" && path != "/") return null
    val normalized = BeamioSiCipherPost.normalizeIp(ip) ?: return null
    if (normalized.contains(':')) return null
    if (!isPublicUnicastIp(normalized)) return null
    val host = if (normalized.contains(':')) "[$normalized]" else normalized
    return URL("http://$host$path")
}

/**
 * Public unicast only. IPv4 rejects private, loopback, link-local, CGNAT, multicast,
 * reserved and documentation ranges. IPv6 accepts 2000::/3 except the documentation prefix 2001:db8::/32.
 */
internal fun isPublicUnicastIp(ip: String): Boolean {
    if (ip.contains(':')) {
        val lower = ip.lowercase(Locale.ROOT)
        val first = lower.substringBefore(':').toIntOrNull(16) ?: return false
        if (first !in 0x2000..0x3fff) return false
        return !lower.startsWith("2001:db8:") && lower != "2001:db8"
    }
    val parts = ip.split('.').map { it.toIntOrNull() ?: return false }
    if (parts.size != 4) return false
    val a = parts[0]
    val b = parts[1]
    val c = parts[2]
    return when {
        a == 0 || a == 10 || a == 127 || a >= 224 -> false
        a == 100 && b in 64..127 -> false
        a == 169 && b == 254 -> false
        a == 172 && b in 16..31 -> false
        a == 192 && (b == 168 || b == 0) -> false
        a == 198 && (b == 18 || b == 19) -> false
        a == 198 && b == 51 && c == 100 -> false
        a == 203 && b == 0 && c == 113 -> false
        else -> true
    }
}

/** What the default-network callback means for the pool. */
internal enum class NetEvent { RECORD, CHANGED, LOST, NONE }

/**
 * Network identity tracker. The first network after start only records. A switch, or a restore after
 * a loss, is a change. Losing the current network is a loss. Losing another network changes nothing.
 */
internal class NetworkWatch<T> {
    private var current: T? = null
    private var seen = false

    /** True once a network has been seen and none is current. */
    val offline: Boolean get() = seen && current == null

    fun onAvailable(id: T): NetEvent {
        val hadBefore = seen
        val was = current
        seen = true
        current = id
        return when {
            !hadBefore -> NetEvent.RECORD
            was == null -> NetEvent.CHANGED
            was == id -> NetEvent.NONE
            else -> NetEvent.CHANGED
        }
    }

    fun onLost(id: T): NetEvent {
        if (current == null || current != id) return NetEvent.NONE
        current = null
        return NetEvent.LOST
    }
}

/**
 * Runs [task] once for all requests made while one run is queued or in progress, so a burst of
 * warm-up requests becomes one run.
 */
internal class CoalescedTask(private val executor: java.util.concurrent.Executor, private val task: () -> Unit) {
    private val pending = java.util.concurrent.atomic.AtomicBoolean(false)

    fun request() {
        if (!pending.compareAndSet(false, true)) return
        try {
            executor.execute {
                try {
                    task()
                } finally {
                    pending.set(false)
                }
            }
        } catch (e: Exception) {
            pending.set(false)
            throw e
        }
    }
}
