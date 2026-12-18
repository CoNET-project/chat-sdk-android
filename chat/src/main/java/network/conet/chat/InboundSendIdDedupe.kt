package network.conet.chat

import android.content.Context
import android.util.Log
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.io.IOException

/**
 * Inbound dedupe of ordinary chat messages by (recipient account, verified sender, sendId), lowercase addresses.
 *
 * The sender fans one message out to several entries, and each copy may carry other armor, so the armor hash alone does not stop a second
 * delivery, a second notification or a second stored row. The check runs after the signature is verified and before the message is handed to
 * the page. It is two-phase:
 *  - [begin] answers DUPLICATE when a committed record exists, IN_FLIGHT when another copy of the same key is being handled now, and START
 *    otherwise (the key is then in flight, in memory only).
 *  - [commit] runs once the copy is durably stored or delivered and acked. Only then is the record written to the file.
 *  - [abort] runs when the copy failed before that point. It only removes the in-flight mark; nothing is written.
 * So a copy that fails part way never blocks a later copy, and a copy that was in flight is never acked or delivered by a second copy.
 *
 * Bounds for committed records: at most [limit] (the oldest go first) and at most [ttlMs] of age. Consequence of a prune: a copy of a message
 * whose record was pruned is delivered again. A file that exists but cannot be read is unknown: the store then dedupes in memory only and is
 * never written over. Synthetic identifiers only; no key material.
 */
internal class InboundSendIdDedupe(
    private val file: File? = null,
    private val limit: Int = MAX_RECORDS,
    private val ttlMs: Long = TTL_MS,
    private val now: () -> Long = System::currentTimeMillis,
) {
    enum class Admit { START, DUPLICATE, IN_FLIGHT }

    private val lock = Any()
    // Insertion order is age order: the first entry is the oldest.
    private val records = LinkedHashMap<String, Long>()
    private val inFlight = HashSet<String>()
    private var loaded = false
    private var unreadable = false

    /** Phase 1. START puts the key in flight; the caller must end it with [commit] or [abort]. */
    fun begin(recipient: String, sender: String, sendId: String): Admit = synchronized(lock) {
        ensureLoaded()
        prune(now())
        val key = keyOf(recipient, sender, sendId)
        when {
            records.containsKey(key) -> Admit.DUPLICATE
            inFlight.contains(key) -> Admit.IN_FLIGHT
            else -> {
                inFlight.add(key)
                Admit.START
            }
        }
    }

    /** Phase 2: the copy is stored or delivered and acked. Writes the committed record. */
    fun commit(recipient: String, sender: String, sendId: String) = synchronized(lock) {
        ensureLoaded()
        val key = keyOf(recipient, sender, sendId)
        inFlight.remove(key)
        records[key] = now()
        while (records.size > limit) records.remove(records.keys.first())
        persist()
    }

    /** The copy failed before [commit]: only the in-flight mark goes. Nothing is written. */
    fun abort(recipient: String, sender: String, sendId: String) = synchronized(lock) {
        inFlight.remove(keyOf(recipient, sender, sendId))
    }

    /** One-step form for callers that deliver at once: `true` for a first copy, which is committed; `false` for a duplicate. */
    fun admit(recipient: String, sender: String, sendId: String): Boolean = when (begin(recipient, sender, sendId)) {
        Admit.START -> {
            commit(recipient, sender, sendId)
            true
        }
        else -> false
    }

    private fun keyOf(recipient: String, sender: String, sendId: String): String =
        JSONArray().put(recipient.trim().lowercase()).put(sender.trim().lowercase()).put(sendId).toString()

    private fun prune(t: Long) {
        val cutoff = t - ttlMs
        val it = records.entries.iterator()
        while (it.hasNext()) {
            if (it.next().value < cutoff) it.remove() else break
        }
    }

    private fun ensureLoaded() {
        if (loaded) return
        loaded = true
        val f = file ?: return
        if (!f.exists()) return
        try {
            val arr = JSONArray(f.readText())
            for (i in 0 until arr.length()) {
                val o = arr.optJSONObject(i) ?: continue
                records[keyOf(o.optString("r"), o.optString("s"), o.optString("d"))] = o.optLong("t")
            }
        } catch (e: Exception) {
            unreadable = true
            Log.e(TAG, "sendId dedupe store unreadable; kept in memory only")
        }
    }

    private fun persist() {
        val f = file ?: return
        if (unreadable) return
        val arr = JSONArray()
        for ((k, t) in records) {
            val parts = JSONArray(k)
            arr.put(JSONObject().put("r", parts.getString(0)).put("s", parts.getString(1)).put("d", parts.getString(2)).put("t", t))
        }
        try {
            val tmp = File(f.parentFile, f.name + ".tmp")
            tmp.writeText(arr.toString())
            if (!tmp.renameTo(f)) throw IOException("sendId dedupe store replace failed")
        } catch (e: IOException) {
            Log.e(TAG, "sendId dedupe store not updated; file kept")
        }
    }

    companion object {
        private const val TAG = "BeamioConetChat"
        const val FILE = "conet_chat_sendid_dedupe_v1.json"
        const val MAX_RECORDS = 4096
        const val TTL_MS = 7L * 24 * 60 * 60 * 1000
    }
}

/** The app-wide instance over `noBackupFilesDir`, one per process. */
internal object InboundSendIdDedupeStore {
    private val lock = Any()
    private var instance: InboundSendIdDedupe? = null

    private fun get(context: Context): InboundSendIdDedupe =
        instance ?: InboundSendIdDedupe(File(context.applicationContext.noBackupFilesDir, InboundSendIdDedupe.FILE)).also { instance = it }

    fun begin(context: Context, recipient: String, sender: String, sendId: String): InboundSendIdDedupe.Admit = synchronized(lock) {
        get(context).begin(recipient, sender, sendId)
    }

    fun commit(context: Context, recipient: String, sender: String, sendId: String) = synchronized(lock) {
        get(context).commit(recipient, sender, sendId)
    }

    fun abort(context: Context, recipient: String, sender: String, sendId: String) = synchronized(lock) {
        get(context).abort(recipient, sender, sendId)
    }
}
