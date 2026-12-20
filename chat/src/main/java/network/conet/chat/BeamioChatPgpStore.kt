package network.conet.chat

import android.content.Context
import android.content.SharedPreferences
import android.util.Log
import androidx.security.crypto.EncryptedSharedPreferences
import androidx.security.crypto.MasterKey
import org.json.JSONArray
import org.json.JSONObject
import java.io.IOException
import java.util.Collections
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock

/**
 * Permanent store for the user **PGP** key, the mailbox route public key and the
 * Guardian **SI IP roster**. Used so a killed app can still decrypt a mailbox
 * `voice_offer_fetch` and POST to entries.
 *
 * Never stores the EOA private key, the mnemonic, or the PGP private key. The PGP private key lives in the native
 * vault (`nativekey.NativePgpVault`, spec §25.22.2). Only [legacyPrivateArmor] still reads an older copy, once, for
 * migration. Backed by EncryptedSharedPreferences.
 *
 * Opening an encrypted file and decoding it costs many Keystore operations, so the opened files and the decoded public material are kept in
 * memory ([Cache]). Every write of this object drops the decoded material. A private key is read from the opened file each time and never kept.
 */
object BeamioChatPgpStore {
    private const val PREFS = "beamio_chat_pgp_v1"
    /** Fallback file when EncryptedSharedPreferences fails: never holds a private key. */
    private const val PREFS_PLAIN = "beamio_chat_pgp_plain_v1"
    private const val KEY_PRIVATE = "userPgpPrivateArmor"
    private const val KEY_PUBLIC = "userPgpPublicArmor"
    private const val KEY_KEY_ID = "userPgpKeyId"
    private const val KEY_ROUTE = "mailboxRoutePublicArmor"
    private const val KEY_ENTRIES = "entryDomainsJson"
    private const val KEY_SI_NODES = "siNodesJson"
    private const val KEY_MAILBOX_IP = "mailboxIp"
    private const val KEY_EOA = "recipientEoa"
    /** The web-written EOA while a legacy private armor exists (2026-11-20, option A): the owner EOA [KEY_EOA] is not rewritten. */
    private const val KEY_EOA_WEB = "recipientEoaWeb"
    private const val TAG = "BeamioChatPgp"

    /**
     * Host hook: the PWA pushed a roster payload. The shell refreshes `getAllNodes`
     * itself and ignores the PWA rows (see [upsertRoster]).
     */
    @Volatile
    @JvmField
    var onRosterUpsertFromWeb: ((Context) -> Unit)? = null

    /**
     * A chain node. [armoredPublicKey] is its PGP route key. A node without one is never used as an entry, because the
     * entry wrap needs the key. Rosters stored before this field existed load with "" until a keyed roster replaces them.
     */
    data class SiNode(
        val ip: String,
        val domain: String = "",
        val region: String = "",
        val armoredPublicKey: String = "",
    )

    /** Public PGP material and routing. The PGP private key is not part of this model. */
    data class Secrets(
        val publicKeyArmor: String = "",
        val pgpKeyId: String = "",
        val routePublicKeyArmor: String = "",
        val entryDomains: List<String> = emptyList(),
        val siNodes: List<SiNode> = emptyList(),
        val mailboxIp: String = "",
        val eoa: String = "",
    ) {
        val hasRoutePublic: Boolean
            get() = routePublicKeyArmor.contains("BEGIN PGP PUBLIC KEY")
    }

    private class Held(val app: Context, val cache: Cache)

    @Volatile
    private var held: Held? = null

    /** The one [Cache] of the process. */
    private fun cache(context: Context): Cache {
        val app = context.applicationContext
        held?.let { if (it.app === app) return it.cache }
        return synchronized(this) {
            held?.takeIf { it.app === app }?.cache ?: Cache(
                openSecure = { name ->
                    EncryptedSharedPreferences.create(
                        app,
                        name,
                        MasterKey.Builder(app).setKeyScheme(MasterKey.KeyScheme.AES256_GCM).build(),
                        EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,
                        EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM,
                    )
                },
                openPlain = { name -> app.getSharedPreferences(name, Context.MODE_PRIVATE) },
            ).also { held = Held(app, it) }
        }
    }

    /** Forgets everything kept in memory. Nothing on disk changes; the next read opens the files again. */
    internal fun invalidateCache() {
        held?.cache?.invalidate()
    }

    /**
     * The EOA named by the legacy record L, for the account cleanup (25.52Y.91, `L` only of an old account). Null when there is no record;
     * throws when the store cannot be read.
     */
    internal fun legacyOwnerEoa(context: Context): String? =
        cache(context).open().prefs.getString(KEY_EOA, "").orEmpty().trim().lowercase().ifEmpty { null }

    /** Legacy copy of the PGP private key (written before the vault held it). Read once, for migration only. */
    fun legacyPrivateArmor(context: Context): String =
        cache(context).open().prefs.getString(KEY_PRIVATE, "").orEmpty()

    /**
     * The legacy armor for the adoption (2026-11-20, F2 fix): the secure store only. A store that cannot be opened or read is null (unknown),
     * never "" (absent): the plain fallback holds no private armor, so it must not answer absence. "" means the store was read and
     * holds no armor. The value is read from the opened store on every call and is never kept.
     */
    fun legacyPrivateArmorStrict(context: Context): String? = try {
        cache(context).strictPrivateArmor()
    } catch (_: Exception) {
        null
    }


    /** The legacy account record as stored: the account, the private armor and the public armor. Read only, no write path. */
    data class LegacyCopy(val eoa: String, val privateArmor: String, val publicArmor: String)

    /**
     * The legacy record L (r3as §25.52.3) for the migration of [currentEoa] (add7, J602 and J753 ③). It is returned only when its owner is
     * determinable and equals the current account; otherwise null, so nothing is copied and no error is raised. It never writes and never clears:
     * the original stays in place.
     */
    internal fun legacyCopy(context: Context, currentEoa: String?): LegacyCopy? {
        val p = cache(context).open().prefs
        val privateArmor = p.getString(KEY_PRIVATE, "").orEmpty()
        if (privateArmor.isEmpty()) return null
        val owner = p.getString(KEY_EOA, "").orEmpty().trim().lowercase()
        if (!legacyOwnerMatches(owner, currentEoa)) return null
        return LegacyCopy(
            eoa = owner,
            privateArmor = privateArmor,
            publicArmor = p.getString(KEY_PUBLIC, "").orEmpty(),
        )
    }

    /**
     * The add7 owner rule for the legacy record: its owner must be determinable (not empty) and equal the current account (case-insensitive).
     * No current account, an empty owner, or another owner does not match, so nothing is copied or read.
     */
    internal fun legacyOwnerMatches(owner: String, currentEoa: String?): Boolean {
        val current = currentEoa?.trim()?.lowercase() ?: return false
        return owner.isNotEmpty() && owner.trim().lowercase() == current
    }

    /**
     * Stored public material. Throws [IOException] when the stored entry domains cannot be read: that state is unknown,
     * not empty, so no caller may write it back as an empty list.
     */
    @Throws(IOException::class)
    fun load(context: Context): Secrets? = cache(context).secrets()

    @Throws(IOException::class)
    internal fun loadFrom(p: SharedPreferences): Secrets =
        Secrets(
            publicKeyArmor = p.getString(KEY_PUBLIC, "").orEmpty(),
            pgpKeyId = p.getString(KEY_KEY_ID, "").orEmpty(),
            routePublicKeyArmor = p.getString(KEY_ROUTE, "").orEmpty(),
            entryDomains = parseStoredEntryDomains(p.getString(KEY_ENTRIES, null)),
            siNodes = decodeSiNodes(p.getString(KEY_SI_NODES, "[]")),
            mailboxIp = p.getString(KEY_MAILBOX_IP, "").orEmpty(),
            // Single meaning (2026-11-20): Secrets.eoa is the web-reported CURRENT account, KEY_EOA_WEB only. It never falls back to
            // KEY_EOA (the armor owner, read only by the adoption through legacyOwnerEoa). Empty when the web has not reported one; the callers
            // then use the native wallet's current EOA.
            eoa = p.getString(KEY_EOA_WEB, "").orEmpty(),
        )

    /**
     * Entry domains from the stored value. An absent value is an empty list; a value that is not a JSON array throws
     * [IOException] (unknown). A corrupt value never reads as empty.
     */
    @Throws(IOException::class)
    internal fun parseStoredEntryDomains(raw: String?): List<String> {
        if (raw == null) return emptyList()
        return try {
            val arr = JSONArray(raw)
            (0 until arr.length()).mapNotNull { i ->
                arr.optString(i, "").trim().takeIf { it.isNotEmpty() }
            }
        } catch (e: Exception) {
            throw IOException("stored entry domains unreadable", e)
        }
    }

    fun save(context: Context, secrets: Secrets): Boolean = cache(context).save(secrets)

    internal fun saveInto(store: SharedPreferences, secure: Boolean, secrets: Secrets): Boolean {
        if (!secure) {
            Log.w(TAG, "secure store unavailable; public PGP material not saved")
            return false
        }
        val editor = store.edit()
        if (secrets.publicKeyArmor.isNotBlank()) {
            editor.putString(KEY_PUBLIC, secrets.publicKeyArmor)
        }
        if (secrets.pgpKeyId.isNotBlank()) {
            editor.putString(KEY_KEY_ID, secrets.pgpKeyId)
        }
        if (secrets.hasRoutePublic) {
            editor.putString(KEY_ROUTE, secrets.routePublicKeyArmor)
        }
        editor.putString(KEY_ENTRIES, JSONArray(secrets.entryDomains).toString())
        if (secrets.eoa.isNotBlank()) {
            // Option A (2026-11-20): with a legacy private armor, KEY_EOA (the armor's owner, compared by the adoption) is never
            // rewritten by a web upsert; the web EOA is kept in KEY_EOA_WEB. Without an armor the behaviour is unchanged.
            // 2026-11-20 (single meaning): the web-reported current account is ALWAYS KEY_EOA_WEB. KEY_EOA (the armor owner) is written
            // only when no armor exists, as before; with an armor it is never rewritten.
            editor.putString(KEY_EOA_WEB, secrets.eoa)
            if (store.getString(KEY_PRIVATE, "").orEmpty().isEmpty()) {
                editor.putString(KEY_EOA, secrets.eoa)
            }
        }
        val ok = editor.commit()
        Log.i(
            TAG,
            "saved keyId=${secrets.pgpKeyId.take(12).ifBlank { "-" }} " +
                "route=${if (secrets.hasRoutePublic) "yes" else "no"} " +
                "entries=${secrets.entryDomains.size} " +
                "siNodes=${secrets.siNodes.size} " +
                "eoa=${secrets.eoa.take(10).ifBlank { "-" }}",
        )
        return ok
    }

    /**
     * Merge partial PWA JSON payload into existing store. Public fields only: a `privateKeyArmor` in the payload is
     * ignored and never stored (the vault holds the PGP private key).
     */
    fun upsertFromWeb(context: Context, json: String): Boolean {
        return try {
            upsertFromWeb(context, JSONObject(json.ifBlank { "{}" }))
        } catch (error: Exception) {
            Log.w(TAG, "upsert parse failed: ${error.message}")
            false
        }
    }

    fun upsertFromWeb(context: Context, body: JSONObject): Boolean = cache(context).upsert(body)

    /** The account form of an EOA: lower-case `0x` and 40 hex digits. Only this form names a group file. */
    private val ACCOUNT_RE = Regex("^0x[0-9a-f]{40}$")

    private fun accountOf(body: JSONObject): String = body.optString("eoa", "").trim().lowercase()

    /**
     * The name suffix of an account's group files. It comes from the account digest the chat history store uses, so one account's public key
     * and route never sit in another account's file. The account is always a required argument: there is no current-account default, so a
     * background task cannot write one account's rows into another account's group.
     */
    internal fun groupSuffix(eoa: String): String =
        "." + ChatHistoryFileNames.localDigestOf(ChatHistoryFileNames.localName(eoa))

    /**
     * The stored material of account [eoa]: its public and route armor come from its own group only, and the legacy record is never copied into
     * it by its label (decided 2026-12-08). The other fields come from the legacy record as before. Null for a value that is not an account.
     * Throws [IOException] like [load].
     */
    @Throws(IOException::class)
    internal fun loadForAccount(context: Context, eoa: String): Secrets? {
        val account = eoa.trim().lowercase()
        if (!ACCOUNT_RE.matches(account)) return null
        return cache(context).accountSecrets(account)
    }

    /**
     * The read of [loadForAccount] over its two stores, as production calls it: the legacy record gives the other fields, and the public and route
     * armor come from the account's group only. Nothing is written to either store. Internal, like [loadFrom] and [upsertInto], so the read path can
     * be tested with fake stores (no Keystore on the JVM).
     */
    @Throws(IOException::class)
    internal fun accountSecretsFrom(legacy: SharedPreferences, groupOf: () -> SharedPreferences): Secrets {
        val base = loadFrom(legacy)
        val group = groupOf()
        return base.copy(
            publicKeyArmor = group.getString(KEY_PUBLIC, "").orEmpty(),
            routePublicKeyArmor = group.getString(KEY_ROUTE, "").orEmpty(),
        )
    }

    /**
     * add6 (J753 ②): the route armor of account [eoa] from its own group only; the legacy record is never copied into it by its label
     * (decided 2026-12-08). Empty for a value that is not an account. Throws [IOException] like [loadForAccount].
     */
    @Throws(IOException::class)
    internal fun loadRouteForAccount(context: Context, eoa: String): String {
        val account = eoa.trim().lowercase()
        if (!ACCOUNT_RE.matches(account)) return ""
        return cache(context).groupRoute(account)
    }

    /** Read-only callee lookup: returns the account's group public route only, or null (fail closed). */
    fun publicRouteForCallee(context: Context, account: String): String? = try {
        cache(context).calleeRoute(account)
    } catch (_: Exception) {
        null
    }

    /** The route read of [loadRouteForAccount] over the account's group: read only, nothing is written. Internal, for the JVM read-path test. */
    internal fun routeFromGroup(group: SharedPreferences): String =
        group.getString(KEY_ROUTE, "").orEmpty()

    /**
     * Writes the body's public fields over the stored ones. The public key and route go only to the group of the body's account
     * ([groupOf]); the legacy record keeps its other fields and never receives them. When the stored entry domains cannot be read the whole
     * upsert is refused and nothing is written, so an unknown stored list is never replaced by an empty one. A body without an account
     * is refused.
     */
    internal fun upsertInto(
        p: SharedPreferences,
        secure: Boolean,
        body: JSONObject,
        groupOf: (String) -> SharedPreferences,
    ): Boolean {
        val prev = try {
            loadFrom(p)
        } catch (_: IOException) {
            Log.w(TAG, "upsert refused: stored entry domains unreadable")
            return false
        }
        val domains = when {
            body.has("entryDomains") -> {
                val arr = body.optJSONArray("entryDomains")
                if (arr != null) {
                    (0 until arr.length()).mapNotNull { i ->
                        arr.optString(i, "").trim().takeIf { it.isNotEmpty() }
                    }
                } else {
                    prev.entryDomains
                }
            }
            else -> prev.entryDomains
        }
        val account = accountOf(body)
        if (!ACCOUNT_RE.matches(account)) {
            Log.w(TAG, "upsert refused: no account for the public material")
            return false
        }
        val group = groupOf(account)
        val groupPublic = group.getString(KEY_PUBLIC, "").orEmpty()
        val groupRoute = group.getString(KEY_ROUTE, "").orEmpty()
        val publicIn = body.optString("publicKeyArmor", "").trim().ifBlank { groupPublic }
        val routeIn = body.optString("routePublicKeyArmor", "").trim().ifBlank { groupRoute }
        var groupOk = true
        if (secure) {
            val editor = group.edit()
            if (publicIn.isNotEmpty()) editor.putString(KEY_PUBLIC, publicIn)
            if (routeIn.contains("BEGIN PGP PUBLIC KEY")) editor.putString(KEY_ROUTE, routeIn)
            groupOk = editor.commit()
        }
        // The legacy record gets no public key and no route: those are written to the account's group only.
        val legacySecrets = Secrets(
            publicKeyArmor = "",
            pgpKeyId = body.optString("pgpKeyId", "").trim()
                .ifBlank { prev.pgpKeyId },
            routePublicKeyArmor = "",
            entryDomains = domains,
            siNodes = prev.siNodes,
            mailboxIp = prev.mailboxIp,
            eoa = account,
        )
        val legacyOk = saveInto(p, secure, legacySecrets)
        return groupOk && legacyOk
    }

    /** PWA roster payloads are ignored. The shell refreshes `getAllNodes` itself. */
    @Suppress("UNUSED_PARAMETER")
    fun upsertRoster(context: Context, json: String): Boolean {
        onRosterUpsertFromWeb?.invoke(context)
        return true
    }

    /** Bumped on every write of the selection table or its verified marker; the entry pool's roster cache keys on it. */
    private val rosterGen = java.util.concurrent.atomic.AtomicLong(0L)

    internal fun rosterGeneration(): Long = rosterGen.get()

    internal fun bumpRosterGeneration() {
        rosterGen.incrementAndGet()
    }

    fun loadSiNodes(context: Context): List<SiNode> =
        cache(context).siNodes()

    fun loadMailboxIp(context: Context): String =
        cache(context).mailboxIp()

    fun loadRoutePublicArmor(context: Context): String =
        cache(context).legacyRoute()

    /** Chain refresh writer. Does not require a user PGP private key. */
    fun storeChainRoster(context: Context, nodes: List<SiNode>, mailboxIp: String?): Boolean {
        if (nodes.isEmpty()) return false
        val ok = cache(context).storeRoster(nodes, mailboxIp)
        if (ok) rosterGen.incrementAndGet()
        return ok
    }

    fun parseSiNodes(raw: Any?): List<SiNode> {
        val arr = when (raw) {
            is JSONArray -> raw
            is String -> try {
                JSONArray(raw)
            } catch (_: Exception) {
                return emptyList()
            }
            else -> return emptyList()
        }
        val out = ArrayList<SiNode>()
        for (i in 0 until arr.length()) {
            val item = arr.opt(i)
            if (item is String) {
                val ip = BeamioSiCipherPost.normalizeIp(item) ?: continue
                out.add(SiNode(ip))
                continue
            }
            val obj = arr.optJSONObject(i) ?: continue
            val ip = BeamioSiCipherPost.normalizeIp(
                obj.optString("ip", "").ifBlank { obj.optString("ip_addr", "") },
            ) ?: continue
            out.add(
                SiNode(
                    ip = ip,
                    domain = obj.optString("domain", "").trim(),
                    region = obj.optString("region", "").trim(),
                    armoredPublicKey = obj.optString("armoredPublicKey", "").trim(),
                ),
            )
        }
        return out
    }

    /**
     * Entries a post or a listen may use: nodes with a PGP route key, by normalized IP, minus [exclude]. A node
     * without a key is skipped. It is never posted to unwrapped.
     */
    fun keyedEntries(nodes: List<SiNode>, exclude: Set<String>): Map<String, SiNode> {
        val out = LinkedHashMap<String, SiNode>()
        for (node in nodes) {
            if (!node.armoredPublicKey.contains("BEGIN PGP PUBLIC KEY")) continue
            val ip = BeamioSiCipherPost.normalizeIp(node.ip) ?: continue
            if (ip in exclude) continue
            out.putIfAbsent(ip, node)
        }
        return out
    }

    /**
     * The roster a background (no-page) listen starts from: the stored nodes that have a key. Null when none has one,
     * so the listen does not start. Opening the app once refreshes the roster with keys.
     */
    fun noPageRoster(stored: List<SiNode>): List<SiNode>? =
        keyedEntries(stored, emptySet()).values.toList().takeIf { it.isNotEmpty() }

    private fun decodeSiNodes(json: String?): List<SiNode> {
        if (json.isNullOrBlank()) return emptyList()
        return parseSiNodes(json)
    }

    internal fun encodeSiNodes(nodes: List<SiNode>): String {
        val arr = JSONArray()
        for (node in nodes) {
            arr.put(
                JSONObject()
                    .put("ip", node.ip)
                    .put("domain", node.domain)
                    .put("region", node.region)
                    .put("armoredPublicKey", node.armoredPublicKey),
            )
        }
        return arr.toString()
    }

    /**
     * The opened files and the decoded public material, over the functions that open a file by name. All reads and writes of the store go
     * through here.
     *
     * A decoded value is kept only when it was read from encrypted files and no write or [invalidate] happened since the read began
     * ([generation]); otherwise the read starts again, so it returns one consistent state of the files and never an older one. Reads wait
     * while a write runs. No lock is held while a file is decoded, and no caller code runs under a lock. A failed read is not kept.
     */
    internal class Cache(
        private val openSecure: (name: String) -> SharedPreferences,
        private val openPlain: (name: String) -> SharedPreferences,
    ) {
        /** An opened file. [secure] tells whether it is the encrypted file or the plain fallback. */
        class Store(val prefs: SharedPreferences, val secure: Boolean)

        /** The files one read uses; [allSecure] is false after a plain fallback. */
        private inner class Files {
            var allSecure = true
                private set

            fun open(suffix: String = ""): SharedPreferences {
                val store = this@Cache.open(suffix)
                if (!store.secure) allSecure = false
                return store.prefs
            }
        }

        /** Guards [stores]. Held while a file is opened, so that one file is not opened twice at the same time. */
        private val openLock = Any()
        private val stores = HashMap<String, Store>()

        /** Held for the whole of a write; the writes run one after the other. */
        private val writeLock = ReentrantLock()

        /** Guards the three fields below. Held for moments only. */
        private val stateLock = Any()
        private val snapshots = HashMap<String, Any>()
        private var generation = 0L
        private var writing = false

        /**
         * The legacy file, or the group file with the given [suffix]. Only an encrypted file is kept. The plain fallback holds roster and public
         * keys only, never a private key, and the next call tries the encrypted file again.
         */
        fun open(suffix: String = ""): Store = synchronized(openLock) {
            try {
                openEncrypted(suffix)
            } catch (error: Exception) {
                Log.w(TAG, "EncryptedSharedPreferences unavailable: ${error.javaClass.simpleName}")
                Store(openPlain(PREFS_PLAIN + suffix), secure = false)
            }
        }

        /** The encrypted file only, opened at most once; throws when it does not open. */
        private fun openEncrypted(suffix: String): Store = synchronized(openLock) {
            stores[suffix] ?: Store(openSecure(PREFS + suffix), secure = true).also { stores[suffix] = it }
        }

        fun invalidate() {
            synchronized(openLock) { stores.clear() }
            synchronized(stateLock) { dropSnapshots() }
        }

        /** The caller holds [stateLock]. */
        private fun dropSnapshots() {
            generation++
            snapshots.clear()
        }

        private fun <T : Any> read(key: String, decode: (Files) -> T): T {
            while (true) {
                var seen = -1L
                synchronized(stateLock) {
                    if (!writing) {
                        @Suppress("UNCHECKED_CAST")
                        snapshots[key]?.let { return it as T }
                        seen = generation
                    }
                }
                if (seen < 0L) {
                    check(!writeLock.isHeldByCurrentThread) { "read inside a write" }
                    writeLock.withLock { }
                    continue
                }
                val files = Files()
                val value = try {
                    decode(files)
                } catch (error: RuntimeException) {
                    // The opened file may be at fault: the next read opens it again.
                    invalidate()
                    throw error
                }
                synchronized(stateLock) {
                    if (generation == seen) {
                        if (files.allSecure) snapshots[key] = value
                        return value
                    }
                }
            }
        }

        /** Runs [block] as one write. The decoded material is dropped before and after it, also when it fails or throws. */
        private fun <T> write(block: () -> T): T = writeLock.withLock {
            setWriting(true)
            try {
                block()
            } finally {
                setWriting(false)
            }
        }

        private fun setWriting(active: Boolean) = synchronized(stateLock) {
            writing = active
            dropSnapshots()
        }

        /** One account's material is never kept under another account's key. */
        private fun groupKey(kind: String, account: String): String = "$kind:$account"

        private fun <T> fixed(list: List<T>): List<T> = Collections.unmodifiableList(ArrayList(list))

        private fun fixed(s: Secrets): Secrets = s.copy(entryDomains = fixed(s.entryDomains), siNodes = fixed(s.siNodes))

        @Throws(IOException::class)
        fun secrets(): Secrets = read("secrets") { fixed(loadFrom(it.open())) }

        fun siNodes(): List<SiNode> = read("siNodes") { fixed(decodeSiNodes(it.open().getString(KEY_SI_NODES, null))) }

        fun mailboxIp(): String = read("mailboxIp") { it.open().getString(KEY_MAILBOX_IP, "").orEmpty() }

        fun legacyRoute(): String = read("legacyRoute") { it.open().getString(KEY_ROUTE, "").orEmpty() }

        /** [account] is in the [ACCOUNT_RE] form, here and in [groupRoute]. */
        @Throws(IOException::class)
        fun accountSecrets(account: String): Secrets = read(groupKey("account", account)) { files ->
            fixed(accountSecretsFrom(files.open()) { files.open(groupSuffix(account)) })
        }

        fun groupRoute(account: String): String =
            read(groupKey("route", account)) { routeFromGroup(it.open(groupSuffix(account))) }

        /** See [publicRouteForCallee]. */
        fun calleeRoute(account: String): String? {
            return try {
                val canonical = account.trim().lowercase()
                if (account != canonical || !ACCOUNT_RE.matches(canonical)) return null
                // Stored active account must match the canonical account immediately before and after the group read.
                if (secrets().eoa.trim().lowercase() != canonical) return null
                val route = groupRoute(canonical)
                if (secrets().eoa.trim().lowercase() != canonical) return null
                if (!route.contains("BEGIN PGP PUBLIC KEY")) return null
                route
            } catch (_: Exception) {
                null
            }
        }

        /**
         * See [legacyPrivateArmorStrict]. The encrypted file is opened once and its value is read on every call: opening it costs Keystore operations,
         * reading it does not. Neither the value nor its absence is kept, and the plain fallback never answers. After a failure the answer is unknown
         * and the next call opens the file again.
         */
        fun strictPrivateArmor(): String? = try {
            openEncrypted("").prefs.getString(KEY_PRIVATE, "").orEmpty()
        } catch (_: Exception) {
            synchronized(openLock) { stores.remove("") }
            null
        }

        fun save(secrets: Secrets): Boolean = write {
            val store = open()
            saveInto(store.prefs, store.secure, secrets)
        }

        /** Writes the account's group and the legacy record as one write. Both must be encrypted files, otherwise neither is written. */
        fun upsert(body: JSONObject): Boolean = write {
            val legacy = open()
            val account = accountOf(body)
            val group = if (ACCOUNT_RE.matches(account)) open(groupSuffix(account)) else null
            // Without an account the upsert is refused before it asks for a group.
            upsertInto(legacy.prefs, legacy.secure && group?.secure != false, body) { group!!.prefs }
        }

        fun storeRoster(nodes: List<SiNode>, mailboxIp: String?): Boolean = write {
            val edit = open().prefs.edit().putString(KEY_SI_NODES, encodeSiNodes(nodes))
            if (!mailboxIp.isNullOrBlank()) edit.putString(KEY_MAILBOX_IP, mailboxIp)
            edit.commit()
        }
    }
}
