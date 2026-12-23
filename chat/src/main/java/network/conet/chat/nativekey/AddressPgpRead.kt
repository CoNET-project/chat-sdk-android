package network.conet.chat.nativekey

import network.conet.chat.ConetChatCryptoUtil
import org.json.JSONArray
import org.json.JSONObject
import java.io.IOException
import java.net.HttpURLConnection
import java.net.URL
import java.util.concurrent.Callable
import java.util.concurrent.ExecutionException
import java.util.concurrent.ExecutorService
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.SynchronousQueue
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException
import java.util.concurrent.atomic.AtomicLong
import org.json.JSONException

/**
 * Read-only access to AddressPGP (spec 25.36, P-IMP-PGP): the public record `_pgpKeys(address)` and the encrypted backup
 * `getEncryptedPrivateKey()`, read at one block. Only `eth_blockNumber` and `eth_call` are used, and only the two view
 * selectors below are encoded. No write method exists here (25.36.2 item 5).
 *
 * The contract address and the endpoint are parameters. The owner has not confirmed them (25.36.4), so nothing in this
 * file fixes them. A failed read is [SOURCE_UNAVAILABLE]. It is never read as "no record" or "no backup" (25.36.2 item 4).
 */
internal object AddressPgpRead {
    const val SOURCE_UNAVAILABLE = "pgp_source_unavailable"

    /** `_pgpKeys(address)`: (string pgpKeyID, string publicKeyArmored, string encrypKeyArmored, bool exists). */
    const val SIG_PGP_KEYS = "_pgpKeys(address)"

    /** `getEncryptedPrivateKey()`: string. It reads `msg.sender`, so the call must carry `from` = the account. */
    const val SIG_ENCRYPTED_BACKUP = "getEncryptedPrivateKey()"

    data class Record(
        val pgpKeyId: String,
        val publicKeyArmored: String,
        val encryptKeyArmored: String,
        val exists: Boolean,
    )

    /** One read: the same [block] for both calls (25.36.2 item 3). An empty [backupText] is "no backup", not a failure. */
    data class Snapshot(val block: Long, val record: Record, val backupText: String)

    /** One JSON-RPC call. Returns the `result` value, or throws on any transport, HTTP or RPC error. */
    fun interface Rpc {
        fun call(method: String, params: JSONArray): Any?
    }

    /** The first four bytes of keccak256 of the signature, as `0x` + 8 hex digits. */
    fun selector(signature: String): String =
        "0x" + ConetChatCryptoUtil.keccak256(signature.toByteArray(Charsets.UTF_8)).take(4).joinToString("") { "%02x".format(it) }

    /** Call data for [signature] with an optional address argument. */
    fun encodeCall(signature: String, addressArg: String?): String =
        selector(signature) + (addressArg?.let { padAddress(it) } ?: "")

    private fun padAddress(address: String): String {
        val a = address.removePrefix("0x").lowercase()
        require(Regex("[0-9a-f]{40}").matches(a)) { "bad address" }
        return a.padStart(64, '0')
    }

    /** Decodes `(string, string, string, bool)`. `null` for anything that is not a well-formed encoding. */
    fun decodeRecord(hex: String): Record? {
        val b = hexToBytes(hex) ?: return null
        if (b.size < 128 || b.size % 32 != 0) return null
        val a = readString(b, wordAsInt(b, 0) ?: return null, 128) ?: return null
        val p = readString(b, wordAsInt(b, 32) ?: return null, 128) ?: return null
        val c = readString(b, wordAsInt(b, 64) ?: return null, 128) ?: return null
        val exists = when (wordAsInt(b, 96)) {
            0 -> false
            1 -> true
            else -> return null
        }
        if (!exists && (a.isNotEmpty() || p.isNotEmpty() || c.isNotEmpty())) return null
        if (exists && p.isBlank()) return null
        val record = Record(a, p, c, exists)
        return record.takeIf { canonicalRecord(it).contentEquals(b) }
    }

    /** Decodes a single `string` return. `null` when malformed. The empty string is a valid result. */
    fun decodeString(hex: String): String? {
        val b = hexToBytes(hex) ?: return null
        if (b.size < 64 || b.size % 32 != 0) return null
        val value = readString(b, wordAsInt(b, 0) ?: return null, 32) ?: return null
        return value.takeIf { (word(32) + canonicalString(it)).contentEquals(b) }
    }

    /**
     * Reads the record and the backup for [eoa] at one block. Any failure, including a malformed answer, is
     * `Result.failure` with [SOURCE_UNAVAILABLE].
     */
    private inline fun <T> step(@Suppress("UNUSED_PARAMETER") name: String, block: () -> T): T = block()

    /**
     * [withBackup] false skips `getEncryptedPrivateKey()`: a judgement needs the record only (CoNET RPC rule 4), and the backup is then "".
     */
    fun snapshot(rpc: Rpc, contract: String, eoa: String, withBackup: Boolean = true): Result<Snapshot> = runCatching {
        val tag = step("blockNumber") { rpc.call("eth_blockNumber", JSONArray()) as? String ?: error(SOURCE_UNAVAILABLE) }
        val recordHex = step("record") {
            rpc.call(
                "eth_call",
                JSONArray().put(JSONObject().put("to", contract).put("data", encodeCall(SIG_PGP_KEYS, eoa))).put(tag),
            ) as? String ?: error(SOURCE_UNAVAILABLE)
        }
        val backupHex = if (!withBackup) null else step("backup") {
            rpc.call(
                "eth_call",
                JSONArray()
                    .put(JSONObject().put("from", eoa).put("to", contract).put("data", encodeCall(SIG_ENCRYPTED_BACKUP, null)))
                    .put(tag),
            ) as? String ?: error(SOURCE_UNAVAILABLE)
        }
        val record = decodeRecord(recordHex) ?: error(SOURCE_UNAVAILABLE)
        val backup = if (backupHex == null) "" else decodeString(backupHex) ?: error(SOURCE_UNAVAILABLE)
        Snapshot(tag.removePrefix("0x").toLong(16), record, backup)
    }.fold(
        onSuccess = { Result.success(it) },
        onFailure = { Result.failure(IllegalStateException(SOURCE_UNAVAILABLE)) },
    )

    /**
     * The hash of block [n] as the endpoint returns it for [tag] (eth_getBlockByNumber). Null when the call fails or the endpoint answers another
     * block. Shared by every two-endpoint read (draft 第 6 版 T-3, r2.5.20 第 7 版).
     */
    fun blockHashAt(rpc: Rpc, tag: String, n: Long): String? = try {
        val o = rpc.call("eth_getBlockByNumber", JSONArray().put(tag).put(false)) as? JSONObject
        if (o == null || o.getString("number").removePrefix("0x").toLong(16) != n) null else o.getString("hash")
    } catch (e: Exception) {
        null
    }

    /**
     * The record and the backup at one block [tag] (draft r2.5.20 第 6 版 T-3: both endpoints are read at the same block N). Any transport or decode
     * failure is a failure of this endpoint; the caller decides what a failure means.
     */
    fun snapshotAt(rpc: Rpc, contract: String, eoa: String, tag: String): Result<Snapshot> = runCatching {
        val recordHex = rpc.call(
            "eth_call",
            JSONArray().put(JSONObject().put("to", contract).put("data", encodeCall(SIG_PGP_KEYS, eoa))).put(tag),
        ) as? String ?: error(SOURCE_UNAVAILABLE)
        val backupHex = rpc.call(
            "eth_call",
            JSONArray()
                .put(JSONObject().put("from", eoa).put("to", contract).put("data", encodeCall(SIG_ENCRYPTED_BACKUP, null)))
                .put(tag),
        ) as? String ?: error(SOURCE_UNAVAILABLE)
        val record = decodeRecord(recordHex) ?: error(SOURCE_UNAVAILABLE)
        val backup = decodeString(backupHex) ?: error(SOURCE_UNAVAILABLE)
        Snapshot(tag.removePrefix("0x").toLong(16), record, backup)
    }.fold(
        onSuccess = { Result.success(it) },
        onFailure = { Result.failure(IllegalStateException(SOURCE_UNAVAILABLE)) },
    )

    /**
     * The production transport: JSON-RPC over HTTPS POST. No WebSocket. Only https endpoints are accepted, and the
     * endpoint itself is supplied by the caller (25.36.4 item 3 is pending).
     */
    class HttpRpc(private val url: String, private val timeoutMs: Int = 8_000) : Rpc {
        init {
            require(url.startsWith("https://")) { "https endpoint required" }
        }

        override fun call(method: String, params: JSONArray): Any? {
            val requestId = nextRpcId.incrementAndGet()
            val conn = URL(url).openConnection() as HttpURLConnection
            try {
                conn.requestMethod = "POST"
                conn.connectTimeout = timeoutMs
                conn.readTimeout = timeoutMs
                conn.doOutput = true
                conn.setRequestProperty("Content-Type", "application/json")
                val body = JSONObject().put("jsonrpc", "2.0").put("id", requestId).put("method", method).put("params", params)
                conn.outputStream.use { it.write(body.toString().toByteArray(Charsets.UTF_8)) }
                val code = conn.responseCode
                if (code !in 200..299) throw HttpStatusException(code, parseRetryAfterMs(conn.getHeaderField("Retry-After")))
                val text = conn.inputStream.bufferedReader(Charsets.UTF_8).use { it.readText() }
                return parseRpcReply(JSONObject(text), requestId)
            } finally {
                conn.disconnect()
            }
        }
    }

    private val nextRpcId = AtomicLong(System.currentTimeMillis())

    /** The `Retry-After` header in seconds, as milliseconds. Null when absent or not a number of seconds (an HTTP date is not used). */
    internal fun parseRetryAfterMs(value: String?): Long? =
        value?.trim()?.toLongOrNull()?.takeIf { it >= 0L }?.let { it * 1_000L }

    /** The pool that runs one request under its cap. Bounded: a full pool refuses (a failure), it never queues. A stuck DNS thread cannot be interrupted. */
    private val attemptPool: ExecutorService = ThreadPoolExecutor(0, 6, 30L, TimeUnit.SECONDS, SynchronousQueue()) { r ->
        Thread(r, "addresspgp-read").apply { isDaemon = true }
    }

    /** Runs [body] on the bounded pool and waits at most [capMs]. A refused, timed-out or interrupted request is a failure, never a result. */
    internal fun runBounded(capMs: Long, body: () -> Any?): Any? {
        val future = try {
            attemptPool.submit(Callable { body() })
        } catch (_: RejectedExecutionException) {
            throw PoolRefused()
        }
        return try {
            future.get(capMs, TimeUnit.MILLISECONDS)
        } catch (e: ExecutionException) {
            throw (e.cause as? Exception) ?: IllegalStateException(SOURCE_UNAVAILABLE)
        } catch (_: TimeoutException) {
            future.cancel(true)
            throw AttemptTimeout()
        } catch (_: InterruptedException) {
            future.cancel(true)
            throw IllegalStateException(SOURCE_UNAVAILABLE)
        }
    }

    internal fun parseRpcReply(reply: JSONObject, requestId: Long): Any {
        if (reply.opt("jsonrpc") != "2.0" || !reply.has("id") || reply.opt("id") !is Number ||
            reply.opt("id").toString() != requestId.toString() || reply.has("result") == reply.has("error"))
            throw RpcReplyError()
        if (reply.has("error")) throw RpcReplyError()
        return reply.opt("result")?.takeUnless { it === JSONObject.NULL } ?: throw RpcReplyError()
    }

    private fun wordAsInt(b: ByteArray, at: Int): Int? {
        if (at < 0 || at > b.size - 32) return null
        for (i in 0 until 28) if (b[at + i] != 0.toByte()) return null
        val v = ((b[at + 28].toInt() and 0xFF) shl 24) or ((b[at + 29].toInt() and 0xFF) shl 16) or
            ((b[at + 30].toInt() and 0xFF) shl 8) or (b[at + 31].toInt() and 0xFF)
        return if (v < 0) null else v
    }

    private fun readString(b: ByteArray, offset: Int, headLength: Int): String? {
        if (offset < headLength || offset % 32 != 0) return null
        val len = wordAsInt(b, offset) ?: return null
        val start = offset.toLong() + 32
        val paddedEnd = start + ((len.toLong() + 31) / 32) * 32
        if (paddedEnd > b.size) return null
        return String(b, start.toInt(), len, Charsets.UTF_8)
    }

    private fun word(value: Int): ByteArray = ByteArray(32).also { b ->
        for (i in 0 until 4) b[31 - i] = (value ushr (8 * i)).toByte()
    }

    private fun canonicalString(value: String): ByteArray {
        val bytes = value.toByteArray(Charsets.UTF_8)
        return word(bytes.size) + bytes + ByteArray((32 - bytes.size % 32) % 32)
    }

    private fun canonicalRecord(record: Record): ByteArray {
        val id = canonicalString(record.pgpKeyId)
        val public = canonicalString(record.publicKeyArmored)
        val encrypted = canonicalString(record.encryptKeyArmored)
        return word(128) + word(128 + id.size) + word(128 + id.size + public.size) +
            word(if (record.exists) 1 else 0) + id + public + encrypted
    }

    private fun hexToBytes(hex: String): ByteArray? {
        if (!hex.startsWith("0x")) return null
        val h = hex.removePrefix("0x")
        if (h.length % 2 != 0 || !Regex("[0-9a-fA-F]*").matches(h)) return null
        return ByteArray(h.length / 2) { h.substring(it * 2, it * 2 + 2).toInt(16).toByte() }
    }
}

/** A non-2xx answer from an endpoint, with its `Retry-After` in milliseconds when the header gave a number of seconds. */
internal class HttpStatusException(val code: Int, val retryAfterMs: Long?) : IllegalStateException("http $code")

/** A request that ran past its cap. It is a timeout class failure: the next attempt does not wait for the DNS negative cache. */
internal class AttemptTimeout : IllegalStateException(AddressPgpRead.SOURCE_UNAVAILABLE)

/** A JSON-RPC error, a missing or mismatched result, or a non-JSON body: an endpoint's transport class failure (plan r2 §2.1). */
internal class RpcReplyError : IllegalStateException(AddressPgpRead.SOURCE_UNAVAILABLE)

/** The bounded pool refused a request: a local internal failure, never the endpoint's (plan r2 §2.1). */
internal class PoolRefused : IllegalStateException(AddressPgpRead.SOURCE_UNAVAILABLE)

/** An answer whose shape no read can use: retried, but not a transport failure (plan r2 §2.1). */
internal class BadShape : IllegalStateException(AddressPgpRead.SOURCE_UNAVAILABLE)

/**
 * The time table of one read (plan 2.1, r2 and confirmations r1–r3). [primaryCaps] is the cap of each primary attempt, the last value repeats;
 * the primary stops after [maxPrimaryTimeouts] timeouts. [reserveMs] is kept at the end of [budgetMs] for the secondary. Each secondary attempt
 * is cut at [secondaryCapMs] and is not started with less than [minSecondaryMs] left; the primary is not tried with less than [minPrimaryMs] left.
 * Judgement: 11 s; the reject path (hang-up class): 8 s with the 8-second row (3.5 / 1.5 / 3.0); the accept re-check: 4 s (CONFIRM r4 item 2).
 */
internal data class ReadSchedule(
    val budgetMs: Long,
    val primaryCaps: LongArray,
    val secondaryCapMs: Long,
    val reserveMs: Long,
    val secondaryAttempts: Int,
    val maxPrimaryTimeouts: Int = 2,
    val minPrimaryMs: Long = 1_000L,
    val minSecondaryMs: Long = 300L,
) {
    companion object {
        /** The judgement of an incoming call: 4.0 / 3.0 / 3.0 on the primary, then 4.0 on the secondary, 11 s in all. */
        val JUDGEMENT = ReadSchedule(11_000L, longArrayOf(4_000L, 3_000L, 3_000L), 4_000L, 3_000L, 3)

        /** The reject and busy preparation: 8 s in all, 3.5 / 1.5 on the primary, then 3.0 on the secondary, no waiting. */
        val REJECT = ReadSchedule(8_000L, longArrayOf(3_500L, 1_500L, 1_500L), 3_000L, 3_000L, 1)

        /**
         * The accept re-check of an unconfirmed verdict (CONFIRM r4 item 2): 4 s in all for both phases. Nothing is reserved for the secondary,
         * so the primary is not skipped. A timeout ends the primary at once; fast failures follow 0 / 1.2 / 2.3 s; the secondary needs 1 s left.
         */
        val ACCEPT = ReadSchedule(
            4_000L, longArrayOf(4_000L, 4_000L, 4_000L), 4_000L, 0L, 3,
            maxPrimaryTimeouts = 1, minPrimaryMs = 300L, minSecondaryMs = 1_000L,
        )

        /** The table of a judgement that has [budgetMs] in all: within the accept budget it is the accept table, otherwise the judgement table. */
        fun forBudget(budgetMs: Long): ReadSchedule =
            if (budgetMs <= ACCEPT.budgetMs) ACCEPT.copy(budgetMs = budgetMs) else JUDGEMENT.copy(budgetMs = budgetMs)
    }
}

/**
 * The read policy of one caller-key read (CoNET RPC rules 1–4; plan 2.1 with r2 and its confirmations). One instance is one judgement, shared by
 * its phases. The primary is tried first; a fast failure (DNS, refusal, non-2xx, JSON-RPC error) is retried at 0, +1.2 s and +2.3 s after the
 * first failure. A timeout is retried at once, since the DNS negative cache has passed. After the schedule's primary timeouts, or when the primary
 * is out of time, the secondary is tried with `Retry-After` (1–3 s) or 1 s and 2 s plus jitter between attempts. Everything stops at the schedule's budget.
 * The cut of each request runs on a bounded pool ([AddressPgpRead.runBounded]), so a stuck DNS thread cannot make the wait unbounded.
 * Results are kept per endpoint and call; an answer whose shape a read cannot use is a failure and is recorded in [sawBadShape].
 */
internal class ReadRetryPolicy(
    private val primary: RegistryEndpoint,
    private val secondary: RegistryEndpoint?,
    private val rpcFor: (RegistryEndpoint) -> AddressPgpRead.Rpc,
    private val schedule: ReadSchedule = ReadSchedule.JUDGEMENT,
    private val nowMs: () -> Long = { System.nanoTime() / 1_000_000L },
    private val sleepMs: (Long) -> Unit = { Thread.sleep(it) },
    private val jitterMs: () -> Long = { (Math.random() * JITTER_MS).toLong() },
    private val runBounded: (Long, () -> Any?) -> Any? = { cap, body -> AddressPgpRead.runBounded(cap, body) },
) {
    companion object {
        /** Offsets of the primary's fast-failure retries, from the first failure of one call. */
        val PRIMARY_OFFSETS_MS = longArrayOf(0L, 1_200L, 2_300L)

        const val RETRY_AFTER_MIN_MS = 1_000L
        const val RETRY_AFTER_CAP_MS = 3_000L
        const val JITTER_MS = 250L

        private val HEX_RESULT = setOf("eth_chainId", "eth_blockNumber", "eth_call")

        private fun Exception.isTransport(): Boolean =
            this is AttemptTimeout || this is IOException || this is HttpStatusException || this is RpcReplyError || this is JSONException

        private fun Exception.isTimeout(): Boolean =
            this is AttemptTimeout || this is java.net.SocketTimeoutException || cause is java.net.SocketTimeoutException
    }

    private val deadline = nowMs() + schedule.budgetMs
    private val primaryEnd = deadline - schedule.reserveMs
    @Volatile private var primaryDown = false
    private val kept = HashMap<String, Any>()

    /** True when an answer had a shape no read can use (not a 0x string). Read by the judgement; never a result. */
    @Volatile var sawBadShape = false
        private set

    /** True when some failure of this judgement was not transport class (an internal error, or a refused pool). Read with [onlyTransportFailures]. */
    @Volatile private var sawNonTransport = false

    /**
     * The attempt numbers at which a primary request timed out in this judgement. Timeouts at the same attempt number count once: the two requests
     * of a parallel phase (plan 2.1), and also the same attempt number of the other phase, so the primary may be tried once more than a count per
     * phase would allow. The time kept for the secondary still holds.
     */
    private val primaryTimeoutSlots = HashSet<Int>()

    /** True once some request of this judgement got an answer of a usable shape. */
    @Volatile var answered = false
        private set

    /**
     * True once a request has moved to the secondary: every later request goes there. The judgement then reads again from its first phase, so
     * that the chain id and every value come from one endpoint (ruling r4 item 8).
     */
    val onSecondary: Boolean get() = primaryDown && secondary != null

    /** True once a request has been sent to the primary in this judgement. */
    @Volatile private var primaryAttempted = false

    /** True once a request has actually been sent to the secondary in this judgement (a secondary that was never reached does not count). */
    @Volatile private var secondaryAttempted = false

    /**
     * True when every failure of this judgement was transport class and no answer had a bad shape (plan r2 §2.1). The offline release needs it:
     * an internal error or a bad answer keeps the verdict unconfirmed.
     */
    fun onlyTransportFailures(): Boolean = !sawNonTransport && !sawBadShape

    /**
     * True when both endpoints were tried: a request was sent to the primary and to the secondary. It does not say how they ended: the offline
     * release reads it together with [answered] and [onlyTransportFailures] (plan 2.1 "two endpoints used up"; ruling r2 (a) and (b)).
     */
    fun bothEndpointsTried(): Boolean = primaryAttempted && secondaryAttempted

    /** The transport the judgement reads through. Thread-safe: the phases of one judgement call it in parallel. */
    fun rpc(): AddressPgpRead.Rpc = AddressPgpRead.Rpc { method, params -> call(method, params) }

    private fun recordPrimaryTimeout(slot: Int) {
        synchronized(primaryTimeoutSlots) { primaryTimeoutSlots.add(slot) }
    }

    private fun primaryTimeoutRounds(): Int = synchronized(primaryTimeoutSlots) { primaryTimeoutSlots.size }

    private fun call(method: String, params: JSONArray): Any? {
        val request = method + "|" + params.toString()
        val primaryKey = primary.url + "|" + request
        var lastError: Exception = IllegalStateException(AddressPgpRead.SOURCE_UNAVAILABLE)
        if (!primaryDown) {
            synchronized(kept) { kept[primaryKey] }?.let { return it }
            var firstFail: Long? = null
            var previousTimedOut = false
            for (n in schedule.primaryCaps.indices) {
                if (primaryTimeoutRounds() >= schedule.maxPrimaryTimeouts) break
                val first = firstFail
                // A timeout is retried at once (the DNS negative cache has passed); only fast failures follow the offsets (r2 §2.1).
                if (n > 0 && !previousTimedOut && first != null) {
                    val at = first + PRIMARY_OFFSETS_MS[n]
                    val now = nowMs()
                    if (at > now) {
                        if (at > primaryEnd - schedule.minPrimaryMs) break
                        sleepMs(at - now)
                    }
                }
                // The cap is what is left when the request starts, after any wait.
                val cap = minOf(schedule.primaryCaps[n], primaryEnd - nowMs())
                if (cap < schedule.minPrimaryMs) break
                try {
                    primaryAttempted = true
                    return remember(primaryKey, attempt(primary, method, params, cap))
                } catch (e: Exception) {
                    if (!e.isTransport()) sawNonTransport = true
                    previousTimedOut = e.isTimeout()
                    if (previousTimedOut) recordPrimaryTimeout(n) else if (firstFail == null) firstFail = nowMs()
                    lastError = e
                }
            }
            primaryDown = true
        }
        val second = secondary ?: throw lastError
        val secondaryKey = second.url + "|" + request
        synchronized(kept) { kept[secondaryKey] }?.let { return it }
        for (k in 0 until schedule.secondaryAttempts) {
            val cap = minOf(schedule.secondaryCapMs, deadline - nowMs())
            if (cap < schedule.minSecondaryMs) break
            try {
                secondaryAttempted = true
                return remember(secondaryKey, attempt(second, method, params, cap))
            } catch (e: Exception) {
                if (!e.isTransport()) sawNonTransport = true
                lastError = e
                if (k == schedule.secondaryAttempts - 1) break
                val retryAfter = (e as? HttpStatusException)?.retryAfterMs
                val wait = if (retryAfter != null) retryAfter.coerceIn(RETRY_AFTER_MIN_MS, RETRY_AFTER_CAP_MS) else (1_000L shl k) + jitterMs()
                if (nowMs() + wait + schedule.minSecondaryMs > deadline) break
                sleepMs(wait)
            }
        }
        throw lastError
    }

    private fun attempt(ep: RegistryEndpoint, method: String, params: JSONArray, cap: Long): Any? {
        val rpc = rpcFor(RegistryEndpoint(ep.url, minOf(ep.timeoutMs.toLong(), cap).toInt()))
        val value = runBounded(cap) { rpc.call(method, params) }
        if (method in HEX_RESULT && !(value is String && value.startsWith("0x"))) {
            sawBadShape = true
            throw BadShape()
        }
        return value
    }

    private fun remember(key: String, value: Any?): Any? {
        if (value != null) {
            answered = true
            synchronized(kept) { kept[key] = value }
        }
        return value
    }
}
