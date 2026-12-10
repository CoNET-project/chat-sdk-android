package network.conet.chat

import android.content.Context
import android.util.Log
import network.conet.chat.BeamioChatPgpStore.SiNode
import network.conet.chat.nativekey.NativeWallet
import network.conet.chat.nativekey.NativeWalletVault
import org.bouncycastle.openpgp.PGPPublicKey
import org.bouncycastle.openpgp.PGPPublicKeyRing
import org.bouncycastle.openpgp.PGPUtil
import org.bouncycastle.openpgp.operator.bc.BcKeyFingerprintCalculator
import org.json.JSONArray
import org.json.JSONObject
import java.io.ByteArrayInputStream
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException
import java.util.concurrent.atomic.AtomicBoolean

/**
 * CoNET DePIN node table, kept by the SDK from the chain (same rules as the
 * CoNET-SI node table watcher, `src/util/guardianNodes.ts`, and the iOS SDK).
 *
 * GuardianNodesInfoV6 emits only `deleteIPAddr`; adds and IP/PGP changes write
 * storage without an event. Each poll reads the contract's storage root
 * (`eth_getProof` → `storageHash`) at head − 2 blocks; only when it differs from
 * the root the current table was built from is the full table read, pinned to
 * that block, every page or nothing. A full read happens at least once a day.
 *
 * Trust (B6 §3 ③④): a changed table is written only when both official RPCs
 * (rpc1 and publicrpc) return the same storage root at the table's block. Every
 * row must prove its node: the encryption subkey keyID of the row's PGP key must
 * equal the row's domain, or the row is dropped. A failed read, an empty read, or a
 * drop below half of a 20+ table without a confirming read 20 minutes later is
 * refused, and the table already held stays.
 *
 * The table is cached ([BeamioChatPgpStore.storeChainRoster]), so a push wake
 * starts from the cache and checks the chain in the background. Removed nodes
 * leave [BeamioEntryPool] at once; new ones enter only after a probe.
 * Polls only while the SDK is active (driven by the pool).
 */
object BeamioGuardianNodeWatch {
    private const val TAG = "BeamioGuardian"
    private const val CONTRACT = "0xBC6b53065b5647261396d002bDBA0d3396E0722f"
    private const val GET_ALL_NODES = "4272c81e" // getAllNodes(uint256,uint256)

    /** Official CoNET RPCs, as the iOS SDK lists them. Reads try them in order; a table change needs both to agree on the storage root. */
    private val RPCS = arrayOf("https://rpc1.conet.network", "https://publicrpc.conet.network")

    /** The node identifier: an upper-case DNS label. */
    private val DOMAIN_LABEL = Regex("[A-Z0-9](?:[A-Z0-9-]{0,61}[A-Z0-9])?")

    private const val CONFIRMATIONS = 2
    private const val POLL_MS = 30_000L
    private const val PAGE = 100
    private const val MAX_TX_SCAN_BLOCKS = 30
    private const val LOGS_CHUNK = 4_000
    private const val MIN_FULL_READ_MS = 60_000L
    private const val FORCE_FULL_READ_MS = 24 * 3600_000L
    private const val FAIL_BACKOFF_BASE_MS = 30_000L
    private const val FAIL_BACKOFF_MAX_MS = 15 * 60_000L
    private const val SHRINK_CONFIRM_MS = 20 * 60_000L

    /** 中继公钥检查: a miss waits at most this long for one on-demand refresh. */
    private const val ON_DEMAND_WAIT_MS = 8_000L

    /** At most one on-demand refresh per span, so unknown keys cannot drive full reads. */
    private const val ON_DEMAND_COOLDOWN_MS = 60_000L
    private const val PREFS = "beamio_guardian_watch"

    private val executor = Executors.newSingleThreadExecutor { r ->
        Thread(r, "conet-guardian-watch").apply { isDaemon = true }
    }
    private val running = AtomicBoolean(false)

    /**
     * Called after the stored roster was refreshed (r2 P5). The module sets it to re-arm a pending no-page session. Not called on failure.
     */
    @Volatile var onRosterStored: ((Context) -> Unit)? = null
    @Volatile private var lastPoll = 0L
    @Volatile private var lastFullRead = 0L
    @Volatile private var lastOnDemand = 0L
    @Volatile private var failures = 0
    @Volatile private var notBefore = 0L
    @Volatile private var proofUnsupported = false
    private var pendingShrink: Pair<Int, Long>? = null

    /** RPC POST seam for tests: (endpoint, JSON body) to (HTTP status, text), or null for no answer. Null field = the real network. */
    @Volatile internal var transport: ((String, String) -> Pair<Int, String>?)? = null

    /** Wait between page retries. Tests replace it with a no-op. */
    internal var pause: (Long) -> Unit = { Thread.sleep(it) }

    /** Clears the in-memory state. Tests only. */
    internal fun resetForTests() {
        transport = null
        pause = { Thread.sleep(it) }
        pendingShrink = null
        lastFullRead = 0L
        lastOnDemand = 0L
        failures = 0
        notBefore = 0L
        proofUnsupported = false
    }

    /** One decoded page: the rows that pass the per-row rules, and the raw row count that drives paging. */
    internal class Page(val nodes: List<SiNode>, val raw: Int)

    private sealed class Rpc {
        data class Ok(val value: Any) : Rpc()
        object Unsupported : Rpc()
        object Failed : Rpc()
    }

    /** From the pool's refresh while active. */
    internal fun tick(context: Context) {
        if (System.currentTimeMillis() - lastPoll < POLL_MS) return
        val ctx = context.applicationContext
        executor.execute { poll(ctx, "poll") }
    }

    /** Launch, foreground, push wake: check now (full read at once when no table is cached). */
    fun kick(context: Context) {
        val ctx = context.applicationContext
        executor.execute { poll(ctx, "kick") }
    }

    private fun poll(ctx: Context, reason: String) {
        if (System.currentTimeMillis() < notBefore) return
        if (!running.compareAndSet(false, true)) return
        lastPoll = System.currentTimeMillis()
        try {
            val prefs = ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            val chainId = ((rpc("eth_chainId", JSONArray()) as? Rpc.Ok)?.value as? String)?.removePrefix("0x")?.toLongOrNull(16)
            if (chainId != 224422L) return fail("chainId")
            val head = blockNumber() ?: return fail("blockNumber")
            val target = (head - CONFIRMATIONS).coerceAtLeast(0L)
            val cached = BeamioChatPgpStore.loadSiNodes(ctx)
            val builtRoot = prefs.getString("root", "").orEmpty()
            val builtBlock = prefs.getLong("block", 0L)
            val builtAt = prefs.getLong("builtAt", 0L)

            var changed = cached.isEmpty() || builtRoot.isEmpty()
            var why = if (changed) "no table" else ""
            var root = ""
            if (!proofUnsupported) {
                when (val r = storageRoot(target)) {
                    is Rpc.Ok -> {
                        root = r.value as String
                        if (root != builtRoot) {
                            changed = true
                            if (why.isEmpty()) why = "storage root changed"
                        }
                    }
                    Rpc.Unsupported -> {
                        proofUnsupported = true
                        Log.i(TAG, "eth_getProof unsupported; using logs and block scan")
                    }
                    Rpc.Failed -> return fail("getProof")
                }
            }
            if (proofUnsupported && !changed && builtBlock > 0 && target > builtBlock) {
                when (contractTouched(builtBlock, target)) {
                    true -> { changed = true; why = "contract touched" }
                    false -> {}
                    null -> return fail("logs")
                }
            }
            if (!changed && System.currentTimeMillis() - builtAt > FORCE_FULL_READ_MS) {
                changed = true
                why = "daily read"
            }
            if (!changed) {
                failures = 0
                if (proofUnsupported) prefs.edit().putLong("block", target).apply()
                return
            }
            if (System.currentTimeMillis() - lastFullRead < MIN_FULL_READ_MS && cached.isNotEmpty()) return
            lastFullRead = System.currentTimeMillis()
            val nodes = readAll(target) ?: return fail("getAllNodes")
            shrinkRefusal(cached.size, nodes.size, System.currentTimeMillis())?.let {
                Log.w(TAG, "table refused: $it")
                return
            }
            // B6 §3 ③: a changed table is written only when both official RPCs give the same storage root at this block.
            if (root.isEmpty() || !rootsAgree(target, root)) return fail("storage root cross-check")
            val mailbox = runCatching { matchMailbox(ctx, nodes) }.getOrNull()
            if (!BeamioChatPgpStore.storeChainRoster(ctx, nodes, mailbox)) return fail("store")
            onRosterStored?.invoke(ctx)
            prefs.edit().putString("root", root).putLong("block", target)
                .putLong("builtAt", System.currentTimeMillis()).apply()
            failures = 0
            val before = cached.map { it.ip }.toSet()
            val after = nodes.map { it.ip }.toSet()
            val removed = before - after
            Log.i(
                TAG,
                "table $reason ($why) block=$target count=${nodes.size} added=${(after - before).size} " +
                    "removed=${removed.size} mailbox=${if (mailbox == null) "unchanged" else "matched"}",
            )
            BeamioEntryPool.nodesChanged(removed)
        } catch (e: Exception) {
            fail("poll ${e.message}")
        } finally {
            running.set(false)
        }
    }

    private fun fail(what: String) {
        failures++
        val backoff = minOf(FAIL_BACKOFF_MAX_MS, FAIL_BACKOFF_BASE_MS shl (failures - 1).coerceAtMost(10))
        notBefore = System.currentTimeMillis() + backoff
        Log.w(TAG, "$what failed; retry in ${backoff / 1000}s")
    }

    /** B6 §3 ④: an empty read is refused; a 20+ table that falls below half is refused until a second read, 20 min later, returns the same count. */
    internal fun shrinkRefusal(before: Int, after: Int, now: Long): String? {
        if (after == 0) return "empty read (current $before)"
        if (before < 20 || after >= before * 0.5) {
            pendingShrink = null
            return null
        }
        val p = pendingShrink
        if (p != null && p.first == after) {
            if (now - p.second >= SHRINK_CONFIRM_MS) {
                pendingShrink = null
                return null
            }
            return "shrink $before→$after awaiting confirmation"
        }
        pendingShrink = after to now
        return "shrink $before→$after; needs a second read in 20 min"
    }

    // ---- 中继公钥检查 (internal; not wired to the offer or accept verdict in this batch) ----------

    /**
     * 中继公钥检查: true only when [armor]'s encryption subkey keyID is the domain of a qualified row of the chain table. On a
     * miss the table is refreshed once on demand and judged again. Must not run on the main thread or on the watcher thread: a miss
     * waits up to [ON_DEMAND_WAIT_MS].
     */
    @Volatile private var boundContext: Context? = null
    @Volatile internal var relayNodeLoader: (() -> List<SiNode>)? = null
    @Volatile internal var relayRefreshOnce: (() -> Unit)? = null
    @Volatile internal var mailboxKeyLoader: ((localEoa: String, peerEoa: String) -> Set<String>)? = null
    private val peerRouteKeyIds = java.util.concurrent.ConcurrentHashMap<String, String>()
    private const val MAX_PEER_ROUTES = 2048
    private val RELAY_ARMOR_EOA = Regex("^0x[0-9a-f]{40}$")
    private const val MAX_RELAY_ARMOR_BYTES = 8192

    internal fun bindContext(context: Context) {
        boundContext = context.applicationContext
    }

    internal fun recordPeerRouteArmor(eoa: String, armor: String) {
        val addr = eoa.trim().lowercase()
        if (!RELAY_ARMOR_EOA.matches(addr)) return
        val keyId = keyIdOfArmor(armor) ?: return
        recordPeerRouteKeyId(addr, keyId)
    }

    internal fun recordPeerRouteKeyId(eoa: String, keyId: String) {
        val addr = eoa.trim().lowercase()
        val id = keyId.trim().uppercase()
        if (!RELAY_ARMOR_EOA.matches(addr) || id.isEmpty()) return
        if (peerRouteKeyIds.size >= MAX_PEER_ROUTES) peerRouteKeyIds.clear()
        peerRouteKeyIds[addr] = id
    }

    internal fun clearPeerRoutes() {
        peerRouteKeyIds.clear()
    }

    internal fun verifyRelayArmorForCall(
        armor: String,
        localEoa: String,
        peerEoa: String,
        context: Context? = null,
    ): Boolean {
        val keyId = keyIdOfArmor(armor) ?: return false
        val ctx = context?.applicationContext ?: boundContext
        val excluded = mailboxKeyLoader?.invoke(localEoa, peerEoa) ?: runtimeMailboxKeyIds(ctx, localEoa, peerEoa)
        if (keyId in excluded) return false
        val loader = relayNodeLoader
        if (loader != null) {
            return relayKeyCheck(armor, loader, relayRefreshOnce ?: {})
        }
        return if (ctx != null) relayKeyIsInfrastructure(ctx, armor) else false
    }

    private fun runtimeMailboxKeyIds(ctx: Context?, localEoa: String, peerEoa: String): Set<String> {
        val out = HashSet<String>()
        val isMain = runCatching {
            android.os.Looper.myLooper() != null && android.os.Looper.myLooper() == android.os.Looper.getMainLooper()
        }.getOrDefault(false)
        fun collectParty(rawEoa: String, isLocal: Boolean) {
            val addr = rawEoa.trim().lowercase()
            if (!RELAY_ARMOR_EOA.matches(addr)) return
            peerRouteKeyIds[addr]?.let { out.add(it); return }
            if (isLocal && ctx != null) {
                val localArmor = runCatching { BeamioChatPgpStore.loadRouteForAccount(ctx, addr) }.getOrNull().orEmpty()
                if (localArmor.isNotEmpty()) {
                    keyIdOfArmor(localArmor)?.let {
                        recordPeerRouteKeyId(addr, it)
                        out.add(it)
                        return
                    }
                }
                network.conet.chat.nativekey.FirstIdentityRegistered.routeOf[addr]
                    ?.takeIf { it.isNotBlank() }
                    ?.let {
                        val id = it.uppercase()
                        recordPeerRouteKeyId(addr, id)
                        out.add(id)
                        return
                    }
            }
            if (ctx != null && !isMain) {
                val ep = network.conet.chat.nativekey.AddressPgpConfig.default.endpoints.firstOrNull()?.url ?: return
                val res = BeamioOwnRouteCheck.readChainRoute(ep, addr, timeoutMs = 4_000)
                if (res is BeamioOwnRouteCheck.ChainRoute.Ok) {
                    val id = res.routeKeyId.ifBlank { keyIdOfArmor(res.routeArmor).orEmpty() }.uppercase()
                    if (id.isNotEmpty()) {
                        recordPeerRouteKeyId(addr, id)
                        out.add(id)
                    }
                }
            }
        }
        collectParty(localEoa, isLocal = true)
        collectParty(peerEoa, isLocal = false)
        return out
    }

    internal fun relayKeyCheck(
        armor: String,
        loadNodes: () -> List<SiNode>,
        refreshOnce: () -> Unit,
    ): Boolean {
        val keyId = keyIdOfArmor(armor) ?: return false
        if (listed(loadNodes(), keyId)) return true
        refreshOnce()
        return listed(loadNodes(), keyId)
    }

    /** [relayKeyCheck] against the SDK's stored chain table. */
    internal fun relayKeyIsInfrastructure(context: Context, armor: String): Boolean {
        val ctx = context.applicationContext
        bindContext(ctx)
        return relayKeyCheck(
            armor,
            loadNodes = { BeamioChatPgpStore.loadSiNodes(ctx) },
            refreshOnce = { refreshOnDemand(ctx) },
        )
    }

    private fun listed(nodes: List<SiNode>, keyId: String): Boolean =
        nodes.any { it.domain.uppercase() == keyId && rowQualified(it) }

    /** One background refresh for a miss, at most once per [ON_DEMAND_COOLDOWN_MS]. Waits at most [ON_DEMAND_WAIT_MS]; a slower poll finishes on its own. */
    private fun refreshOnDemand(ctx: Context) {
        val now = System.currentTimeMillis()
        if (now - lastOnDemand < ON_DEMAND_COOLDOWN_MS) return
        lastOnDemand = now
        val done = executor.submit(Runnable { poll(ctx, "on demand") })
        try {
            done.get(ON_DEMAND_WAIT_MS, TimeUnit.MILLISECONDS)
        } catch (_: TimeoutException) {
        } catch (_: Exception) {
        }
    }

    /** B6 §3 ③ per row: a qualified domain label; a usable IP; a PGP public key whose encryption subkey keyID is the domain (case-insensitive). */
    internal fun rowQualified(node: SiNode): Boolean {
        val domain = node.domain.uppercase()
        if (!DOMAIN_LABEL.matches(domain)) return false
        if (BeamioSiCipherPost.normalizeIp(node.ip) == null) return false
        return keyIdOfArmor(node.armoredPublicKey) == domain
    }

    /**
     * keyID (upper-case hex) of the encryption subkey of a single OpenPGP public key block; null
     * when oversize (> 8192 UTF-8 bytes), private-block, unparseable, multi-key, missing primary,
     * or missing an encryption subkey.
     */
    internal fun keyIdOfArmor(armor: String): String? {
        if (armor.isEmpty() || armor.contains("PRIVATE KEY")) return null
        val bytes = armor.toByteArray(Charsets.UTF_8)
        if (bytes.size > MAX_RELAY_ARMOR_BYTES) return null
        val trimmed = armor.replace("\r", "").trim()
        if (!trimmed.startsWith("-----BEGIN PGP PUBLIC KEY BLOCK-----") ||
            !trimmed.endsWith("-----END PGP PUBLIC KEY BLOCK-----")
        ) {
            return null
        }
        val secondBegin = trimmed.indexOf("-----BEGIN PGP ", startIndex = 1)
        val firstEnd = trimmed.indexOf("-----END PGP ")
        val lastEnd = trimmed.lastIndexOf("-----END PGP ")
        if (secondBegin >= 0 || firstEnd < 0 || firstEnd != lastEnd) return null
        return try {
            val decoder = PGPUtil.getDecoderStream(ByteArrayInputStream(trimmed.toByteArray(Charsets.UTF_8)))
            val factory = org.bouncycastle.openpgp.PGPObjectFactory(decoder, BcKeyFingerprintCalculator())
            var foundRing: PGPPublicKeyRing? = null
            var ringCount = 0
            while (true) {
                val obj = factory.nextObject() ?: break
                if (obj !is PGPPublicKeyRing) return null
                ringCount++
                if (ringCount > 1) return null
                foundRing = obj
            }
            val ring = foundRing ?: return null
            val keys = ring.publicKeys
            var primaryCount = 0
            var found: String? = null
            while (keys.hasNext()) {
                val key = keys.next() as PGPPublicKey
                if (key.isMasterKey) {
                    primaryCount++
                    if (primaryCount > 1) return null
                } else if (found == null && key.isEncryptionKey) {
                    found = java.lang.Long.toHexString(key.keyID).uppercase().padStart(16, '0')
                }
            }
            if (primaryCount == 1) found else null
        } catch (_: Exception) {
            null
        }
    }

    // ---- chain reads ---------------------------------------------------------------

    private fun hexQ(n: Long) = "0x" + n.toString(16)

    private fun blockNumber(): Long? =
        ((rpc("eth_blockNumber", JSONArray()) as? Rpc.Ok)?.value as? String)
            ?.removePrefix("0x")?.toLongOrNull(16)

    /** The contract's storage hash at [block], from [endpoint] when given, else from the first RPC that answers. */
    private fun storageRoot(block: Long, endpoint: String? = null): Rpc {
        val params = JSONArray().put(CONTRACT).put(JSONArray()).put(hexQ(block))
        return when (val r = if (endpoint == null) rpc("eth_getProof", params) else rpcVia(endpoint, "eth_getProof", params)) {
            is Rpc.Ok -> {
                val h = (r.value as? JSONObject)?.optString("storageHash").orEmpty()
                if (h.length == 66 && h.startsWith("0x")) Rpc.Ok(h.lowercase()) else Rpc.Failed
            }
            else -> r
        }
    }

    /** B6 §3 ③: the storage root at [block] must come back from every official RPC and equal [expect]. A missing answer fails. */
    internal fun rootsAgree(block: Long, expect: String): Boolean =
        expect.isNotEmpty() && RPCS.all { endpoint -> (storageRoot(block, endpoint) as? Rpc.Ok)?.value == expect }

    private fun contractTouched(from: Long, to: Long): Boolean? {
        var a = from + 1
        while (a <= to) {
            val b = minOf(to, a + LOGS_CHUNK - 1)
            val filter = JSONObject().put("address", CONTRACT).put("fromBlock", hexQ(a)).put("toBlock", hexQ(b))
            val logs = (rpc("eth_getLogs", JSONArray().put(filter)) as? Rpc.Ok)?.value as? JSONArray ?: return null
            if (logs.length() > 0) return true
            a = b + 1
        }
        if (to - from > MAX_TX_SCAN_BLOCKS) return true
        for (n in (from + 1)..to) {
            val blk = (rpc("eth_getBlockByNumber", JSONArray().put(hexQ(n)).put(true)) as? Rpc.Ok)?.value as? JSONObject
                ?: return null
            val txs = blk.optJSONArray("transactions") ?: continue
            for (i in 0 until txs.length()) {
                if (txs.optJSONObject(i)?.optString("to")?.lowercase() == CONTRACT.lowercase()) return true
            }
        }
        return false
    }

    /**
     * Every page at [block], or null. A partial list never reaches the table. Paging advances by the raw row count, so a row
     * that fails the per-row rules does not end the read.
     */
    internal fun readAll(block: Long): List<SiNode>? {
        val all = ArrayList<SiNode>()
        val seen = HashSet<String>()
        var start = 0
        repeat(100) {
            var page: Page? = null
            for (attempt in 1..3) {
                val data = "0x$GET_ALL_NODES${start.toString(16).padStart(64, '0')}${PAGE.toString(16).padStart(64, '0')}"
                val call = JSONObject().put("to", CONTRACT).put("data", data)
                val hex = (rpc("eth_call", JSONArray().put(call).put(hexQ(block))) as? Rpc.Ok)?.value as? String
                val bytes = hex?.takeIf { it.startsWith("0x") && it.length % 2 == 0 }
                    ?.removePrefix("0x")?.chunked(2)?.map { it.toInt(16).toByte() }?.toByteArray()
                page = bytes?.let { decode(it) }
                if (page != null) break
                pause(1_000L * attempt)
            }
            val got = page ?: return null
            if (got.raw == 0) return all
            got.nodes.forEach { if (seen.add(it.ip)) all.add(it) }
            if (got.raw < PAGE) return all
            start += got.raw
        }
        return null
    }

    private fun rpc(method: String, params: JSONArray): Rpc {
        for (endpoint in RPCS) {
            val r = rpcVia(endpoint, method, params)
            if (r != Rpc.Failed) return r
        }
        return Rpc.Failed
    }

    /** One call at one endpoint: a value, [Rpc.Unsupported] when the node lacks the method, or [Rpc.Failed]. */
    private fun rpcVia(endpoint: String, method: String, params: JSONArray): Rpc {
        val payload = JSONObject().put("jsonrpc", "2.0").put("id", 1).put("method", method).put("params", params).toString()
        val reply = runCatching { post(endpoint, payload) }.getOrNull() ?: return Rpc.Failed
        if (reply.first !in 200..299) return Rpc.Failed
        val obj = try { JSONObject(reply.second) } catch (_: Exception) { return Rpc.Failed }
        val err = obj.optJSONObject("error")
        if (err != null) {
            val msg = err.optString("message").lowercase()
            if (err.optInt("code") == -32601 || "not found" in msg || "not supported" in msg || "does not exist" in msg) {
                return Rpc.Unsupported
            }
            return Rpc.Failed
        }
        if (obj.has("error")) return Rpc.Failed
        val result = obj.opt("result")
        return if (result != null && result != JSONObject.NULL) Rpc.Ok(result) else Rpc.Failed
    }

    /** The POST itself: the test seam when set, else the real network. Null when no connection can be made. */
    private fun post(endpoint: String, payload: String): Pair<Int, String>? {
        transport?.let { return it(endpoint, payload) }
        val conn = BeamioSiEndpoint.openRegistryRpc(endpoint) ?: return null
        return try {
            conn.requestMethod = "POST"
            conn.connectTimeout = 12_000
            conn.readTimeout = 20_000
            conn.doOutput = true
            conn.setRequestProperty("content-type", "application/json")
            conn.outputStream.use { it.write(payload.toByteArray(Charsets.UTF_8)) }
            val code = conn.responseCode
            val text = if (code in 200..299) conn.inputStream.bufferedReader().use { it.readText() } else ""
            code to text
        } finally {
            conn.disconnect()
        }
    }

    // ---- ABI ------------------------------------------------------------------------

    internal fun decode(bytes: ByteArray): Page? {
        val outer = u256(bytes, 0) ?: return null
        if (outer + 32 > bytes.size) return null
        val n = u256(bytes, outer) ?: return null
        if (n > 1000) return null
        if (n == 0) return Page(emptyList(), 0)
        val heads = outer + 32
        val out = ArrayList<SiNode>()
        for (i in 0 until n) {
            val rel = u256(bytes, heads + 32 * i) ?: return null
            val tup = heads + rel
            if (tup + 32 * 5 > bytes.size) return null
            val pgp = readString(bytes, tup, 1) ?: return null
            val pgpKey = readString(bytes, tup, 2) ?: return null
            val ipRaw = readString(bytes, tup, 3) ?: return null
            val region = readString(bytes, tup, 4) ?: return null
            val ip = BeamioSiCipherPost.normalizeIp(ipRaw) ?: continue
            val node = SiNode(
                ip = ip,
                domain = pgpKey.trim().take(256),
                region = region.trim().take(64),
                armoredPublicKey = armorFromBase64(pgp),
            )
            if (rowQualified(node)) out.add(node)
        }
        return Page(out, n)
    }

    private fun matchMailbox(ctx: Context, rows: List<SiNode>): String? {
        // add6 (J753 ②): the route of the current account's group; with no current account there is no route, so no match.
        val account = (NativeWallet.vault(ctx).snapshotState() as? NativeWalletVault.State.Ready)?.eoa?.lowercase() ?: return null
        val route = normalizeArmor(try { BeamioChatPgpStore.loadRouteForAccount(ctx, account) } catch (_: Exception) { "" })
        if (!route.contains("BEGIN PGP PUBLIC KEY")) return null
        return rows.firstOrNull { normalizeArmor(it.armoredPublicKey) == route }?.ip
    }

    private fun armorFromBase64(raw: String): String = try {
        String(java.util.Base64.getMimeDecoder().decode(raw), Charsets.UTF_8)
    } catch (_: Exception) {
        ""
    }

    private fun normalizeArmor(raw: String) = raw.replace("\r\n", "\n").replace("\r", "\n").trim()

    private fun u256(bytes: ByteArray, off: Int): Int? {
        if (off < 0 || off + 32 > bytes.size) return null
        for (i in 0 until 24) if (bytes[off + i] != 0.toByte()) return null
        var v = 0L
        for (i in 24 until 32) v = (v shl 8) or (bytes[off + i].toLong() and 0xff)
        if (v > Int.MAX_VALUE) return null
        return v.toInt()
    }

    private fun readString(bytes: ByteArray, tup: Int, word: Int): String? {
        val rel = u256(bytes, tup + 32 * word) ?: return null
        val abs = tup + rel
        val len = u256(bytes, abs) ?: return null
        if (len >= 200_000 || abs + 32 + len > bytes.size) return null
        return String(bytes, abs + 32, len, Charsets.UTF_8)
    }
}
