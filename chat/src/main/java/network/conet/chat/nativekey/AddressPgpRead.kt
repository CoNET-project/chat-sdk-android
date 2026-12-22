package network.conet.chat.nativekey

import network.conet.chat.ConetChatCryptoUtil
import org.json.JSONArray
import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.URL
import java.util.concurrent.atomic.AtomicLong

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

    internal fun parseRpcReply(reply: JSONObject, requestId: Long): Any {
        if (reply.opt("jsonrpc") != "2.0" || !reply.has("id") || reply.opt("id") !is Number ||
            reply.opt("id").toString() != requestId.toString() || reply.has("result") == reply.has("error"))
            error(SOURCE_UNAVAILABLE)
        if (reply.has("error")) error(SOURCE_UNAVAILABLE)
        return reply.opt("result")?.takeUnless { it === JSONObject.NULL } ?: error(SOURCE_UNAVAILABLE)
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

/**
 * The read policy of one caller-key judgement (CoNET RPC rules 1–4). The primary endpoint is tried at 0, 1.2 and 2.3 seconds after the first
 * failure of a call (the DNS negative cache is about 2 seconds). Then the secondary is tried with a backoff: `Retry-After` when it gives a number of
 * seconds (capped at 3 s, at least 1 s), else 1 s and 2 s, each with a random jitter. A failure of the primary makes the rest of the judgement go to
 * the secondary directly. The whole judgement has one [budgetMs]; each attempt's timeout is cut to half of what is left, so connect and read fit.
 * A JSON-RPC answer that is a result is never retried. The chain id is read once and reused. Clock and sleep are injected; tests do not wait.
 */
internal class ReadRetryPolicy(
    private val primary: RegistryEndpoint,
    private val secondary: RegistryEndpoint?,
    private val rpcFor: (RegistryEndpoint) -> AddressPgpRead.Rpc,
    private val budgetMs: Long = BUDGET_MS,
    private val nowMs: () -> Long = { System.nanoTime() / 1_000_000L },
    private val sleepMs: (Long) -> Unit = { Thread.sleep(it) },
    private val jitterMs: () -> Long = { (Math.random() * JITTER_MS).toLong() },
) {
    companion object {
        /** The whole judgement's budget: 10 seconds (the 10–12 second range of the order). */
        const val BUDGET_MS = 10_000L

        /** Primary attempts, as offsets from the first call's start. */
        val PRIMARY_OFFSETS_MS = longArrayOf(0L, 1_200L, 2_300L)

        const val SECONDARY_ATTEMPTS = 3
        const val RETRY_AFTER_MIN_MS = 1_000L
        const val RETRY_AFTER_CAP_MS = 3_000L
        const val JITTER_MS = 250L
        const val MIN_LEFT_MS = 1_000L
        private const val CHAIN_ID = "eth_chainId"
    }

    private val start = nowMs()
    private val deadline = start + budgetMs
    private var primaryDown = false
    private var chainId: String? = null

    /** The transport the judgement reads through. One instance is one judgement. */
    fun rpc(): AddressPgpRead.Rpc = AddressPgpRead.Rpc { method, params -> call(method, params) }

    private fun call(method: String, params: JSONArray): Any? {
        if (method == CHAIN_ID) chainId?.let { return it }
        var lastError: Exception = IllegalStateException(AddressPgpRead.SOURCE_UNAVAILABLE)
        if (!primaryDown) {
            val callStart = nowMs()
            for (offset in PRIMARY_OFFSETS_MS) {
                val at = callStart + offset
                if (at >= deadline) break
                sleepUntil(at)
                try {
                    return remember(method, attempt(primary, method, params))
                } catch (e: Exception) {
                    lastError = e
                }
            }
            primaryDown = true
        }
        val second = secondary ?: throw lastError
        for (k in 0 until SECONDARY_ATTEMPTS) {
            if (nowMs() >= deadline) break
            try {
                return remember(method, attempt(second, method, params))
            } catch (e: Exception) {
                lastError = e
                val retryAfter = (e as? HttpStatusException)?.retryAfterMs
                val wait = if (retryAfter != null) retryAfter.coerceIn(RETRY_AFTER_MIN_MS, RETRY_AFTER_CAP_MS) else (1_000L shl k) + jitterMs()
                if (k == SECONDARY_ATTEMPTS - 1 || nowMs() + wait >= deadline) break
                sleepMs(wait)
            }
        }
        throw lastError
    }

    private fun attempt(ep: RegistryEndpoint, method: String, params: JSONArray): Any? {
        val left = deadline - nowMs()
        if (left < MIN_LEFT_MS) throw IllegalStateException(AddressPgpRead.SOURCE_UNAVAILABLE)
        val timed = RegistryEndpoint(ep.url, minOf(ep.timeoutMs.toLong(), left / 2).toInt())
        return rpcFor(timed).call(method, params)
    }

    private fun remember(method: String, value: Any?): Any? {
        if (method == CHAIN_ID && value is String) chainId = value
        return value
    }

    private fun sleepUntil(at: Long) {
        val d = at - nowMs()
        if (d > 0L) sleepMs(d)
    }
}
