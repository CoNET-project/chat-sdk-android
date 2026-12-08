package network.conet.chat

import android.content.Context
import android.content.SharedPreferences
import android.util.Log
import androidx.security.crypto.EncryptedSharedPreferences
import androidx.security.crypto.MasterKey
import org.json.JSONArray
import org.json.JSONObject
import java.io.IOException

/**
 * Permanent store for the user **PGP** key, the mailbox route public key and the
 * Guardian **SI IP roster**. Used so a killed app can still decrypt a mailbox
 * `voice_offer_fetch` and POST to entries.
 *
 * Never stores the EOA private key, the mnemonic, or the PGP private key. The PGP private key lives in the native
 * vault (`nativekey.NativePgpVault`, spec §25.22.2). Only [legacyPrivateArmor] still reads an older copy, once, for
 * migration. Backed by EncryptedSharedPreferences.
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
    /** Marks, inside an account's group file, that the one-time copy from the legacy record has been made. */
    private const val KEY_COPIED = "legacyCopiedToGroup"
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

    /** True when [prefs] is the encrypted store (the PGP private key goes only there). */
    @Volatile
    private var lastPrefsSecure = true

    private fun prefs(context: Context) = try {
        val masterKey = MasterKey.Builder(context.applicationContext)
            .setKeyScheme(MasterKey.KeyScheme.AES256_GCM)
            .build()
        EncryptedSharedPreferences.create(
            context.applicationContext,
            PREFS,
            masterKey,
            EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,
            EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM,
        ).also { lastPrefsSecure = true }
    } catch (error: Exception) {
        // Roster and public keys only: the private key is never written here.
        Log.w(TAG, "EncryptedSharedPreferences unavailable: ${error.javaClass.simpleName}")
        lastPrefsSecure = false
        context.applicationContext.getSharedPreferences(PREFS_PLAIN, Context.MODE_PRIVATE)
    }


    /**
     * The EOA named by the legacy record L, for the account cleanup (25.52Y.91, `L` only of an old account). Null when there is no record;
     * throws when the store cannot be read.
     */
    internal fun legacyOwnerEoa(context: Context): String? =
        prefs(context).getString(KEY_EOA, "").orEmpty().trim().lowercase().ifEmpty { null }



    /** Legacy copy of the PGP private key (written before the vault held it). Read once, for migration only. */
    fun legacyPrivateArmor(context: Context): String =
        prefs(context).getString(KEY_PRIVATE, "").orEmpty()

    /**
     * The legacy armor for the adoption (2026-11-20, F2 fix): the secure store only. A store that cannot be opened or read is null (unknown),
     * never "" (absent): the plain fallback of [prefs] holds no private armor, so it must not answer absence. "" means the store was read and
     * holds no armor.
     */
    fun legacyPrivateArmorStrict(context: Context): String? = try {
        EncryptedSharedPreferences.create(
            context.applicationContext,
            PREFS,
            MasterKey.Builder(context.applicationContext).setKeyScheme(MasterKey.KeyScheme.AES256_GCM).build(),
            EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,
            EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM,
        ).getString(KEY_PRIVATE, "").orEmpty()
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
    fun legacyCopy(context: Context, currentEoa: String?): LegacyCopy? {
        val p = prefs(context)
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

    /** The owner (EOA) of the legacy record L when it holds a private armor, read only; empty or absent owner is null. Owner read only: no key is returned. */
    internal fun legacyCopyOwner(context: Context): String? {
        val p = prefs(context)
        if (p.getString(KEY_PRIVATE, "").orEmpty().isEmpty()) return null
        return p.getString(KEY_EOA, "").orEmpty().trim().lowercase().ifEmpty { null }
    }

    /**
     * Stored public material. Throws [IOException] when the stored entry domains cannot be read: that state is unknown,
     * not empty, so no caller may write it back as an empty list.
     */
    @Throws(IOException::class)
    fun load(context: Context): Secrets? = loadFrom(prefs(context))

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

    fun save(context: Context, secrets: Secrets): Boolean = saveInto(prefs(context), lastPrefsSecure, secrets)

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

    fun upsertFromWeb(context: Context, body: JSONObject): Boolean {
        val p = prefs(context)
        return upsertInto(p, lastPrefsSecure, body) { account -> groupPrefs(context, account) }
    }

    /** The account form of an EOA: lower-case `0x` and 40 hex digits. Only this form names a group file. */
    private val ACCOUNT_RE = Regex("^0x[0-9a-f]{40}$")

    /**
     * The name suffix of an account's group files. It comes from the account digest the chat history store uses, so one account's public key
     * and route never sit in another account's file. The account is always a required argument: there is no current-account default, so a
     * background task cannot write one account's rows into another account's group.
     */
    internal fun groupSuffix(eoa: String): String =
        "." + ChatHistoryFileNames.localDigestOf(ChatHistoryFileNames.localName(eoa))

    /** The group file of [eoa] for the public and route material (encrypted; the plain fallback holds no private key either). */
    private fun groupPrefs(context: Context, eoa: String): SharedPreferences {
        val suffix = groupSuffix(eoa)
        return try {
            EncryptedSharedPreferences.create(
                context.applicationContext,
                PREFS + suffix,
                MasterKey.Builder(context.applicationContext).setKeyScheme(MasterKey.KeyScheme.AES256_GCM).build(),
                EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,
                EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM,
            ).also { lastPrefsSecure = true }
        } catch (error: Exception) {
            Log.w(TAG, "group store unavailable: ${error.javaClass.simpleName}")
            lastPrefsSecure = false
            context.applicationContext.getSharedPreferences(PREFS_PLAIN + suffix, Context.MODE_PRIVATE)
        }
    }

    /**
     * Copies the legacy public and route material into the group of [eoa], once. Only a legacy record labelled with [eoa] as its owner
     * (KEY_EOA) is copied; unlabelled legacy material is not read. A group that already holds a public key keeps it. The legacy record is
     * never changed. The copy is marked in the group, so a later read does not repeat it. Returns true when the group was written.
     * No read path calls this helper: a legacy record is not copied by its label (decided 2026-12-08), so the helper stays unreferenced.
     */
    internal fun copyLegacyIntoGroup(legacy: SharedPreferences, group: SharedPreferences, eoa: String): Boolean {
        if (group.getString(KEY_COPIED, "").orEmpty().isNotEmpty()) return false
        val owner = legacy.getString(KEY_EOA, "").orEmpty().trim().lowercase()
        val legacyPublic = legacy.getString(KEY_PUBLIC, "").orEmpty()
        if (owner.isEmpty() || owner != eoa.lowercase() || legacyPublic.isEmpty()) return false
        val editor = group.edit().putString(KEY_COPIED, "1")
        if (group.getString(KEY_PUBLIC, "").orEmpty().isEmpty()) {
            editor.putString(KEY_PUBLIC, legacyPublic)
            val legacyRoute = legacy.getString(KEY_ROUTE, "").orEmpty()
            if (legacyRoute.isNotEmpty() && group.getString(KEY_ROUTE, "").orEmpty().isEmpty()) {
                editor.putString(KEY_ROUTE, legacyRoute)
            }
        }
        return editor.commit()
    }

    /**
     * The stored material of account [eoa]: its public and route armor come from its own group only, and the legacy record is never copied into
     * it by its label (decided 2026-12-08). The other fields come from the legacy record as before. Null for a value that is not an account.
     * Throws [IOException] like [load].
     */
    @Throws(IOException::class)
    fun loadForAccount(context: Context, eoa: String): Secrets? {
        val account = eoa.trim().lowercase()
        if (!ACCOUNT_RE.matches(account)) return null
        val legacy = prefs(context)
        val base = loadFrom(legacy)
        val group = groupPrefs(context, account)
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
    fun loadRouteForAccount(context: Context, eoa: String): String {
        val account = eoa.trim().lowercase()
        if (!ACCOUNT_RE.matches(account)) return ""
        val group = groupPrefs(context, account)
        return group.getString(KEY_ROUTE, "").orEmpty()
    }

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
        val account = body.optString("eoa", "").trim().lowercase()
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

    fun loadSiNodes(context: Context): List<SiNode> =
        decodeSiNodes(prefs(context).getString(KEY_SI_NODES, null))

    fun loadMailboxIp(context: Context): String =
        prefs(context).getString(KEY_MAILBOX_IP, "").orEmpty()

    fun loadRoutePublicArmor(context: Context): String =
        prefs(context).getString(KEY_ROUTE, "").orEmpty()

    /** Chain refresh writer. Does not require a user PGP private key. */
    fun storeChainRoster(context: Context, nodes: List<SiNode>, mailboxIp: String?): Boolean {
        if (nodes.isEmpty()) return false
        val edit = prefs(context).edit().putString(KEY_SI_NODES, encodeSiNodes(nodes))
        if (!mailboxIp.isNullOrBlank()) edit.putString(KEY_MAILBOX_IP, mailboxIp)
        return edit.commit()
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
}
