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
 * delivery, a second notification or a second stored row. This store is consulted after the signature is verified and before the message is
 * handed to the page. Frames without a sendId and call-control frames never reach it.
 *
 * Bounds: at most [limit] records (the oldest go first) and at most [ttlMs] of age. Consequence of a prune: a copy of a message whose record
 * has been pruned is delivered again. The default limit and age are chosen to outlast the mailbox redelivery window in practice.
 *
 * The file is kept in `noBackupFilesDir`. A file that exists but cannot be read is unknown: the store then dedupes in memory only and is
 * never written over. Synthetic identifiers only; no key material.
 */
internal class InboundSendIdDedupe(
    private val file: File? = null,
    private val limit: Int = MAX_RECORDS,
    private val ttlMs: Long = TTL_MS,
    private val now: () -> Long = System::currentTimeMillis,
) {
    private val lock = Any()
    // Insertion order is age order: the first entry is the oldest.
    private val records = LinkedHashMap<String, Long>()
    private var loaded = false
    private var unreadable = false

    /** `true` the first time (recipient, sender, sendId) is seen within the bounds; `false` for a duplicate. Records the first one. */
    fun admit(recipient: String, sender: String, sendId: String): Boolean = synchronized(lock) {
        ensureLoaded()
        val t = now()
        prune(t)
        val key = keyOf(recipient, sender, sendId)
        if (records.containsKey(key)) return false
        records[key] = t
        while (records.size > limit) records.remove(records.keys.first())
        persist()
        true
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
                val key = keyOf(o.optString("r"), o.optString("s"), o.optString("d"))
                records[key] = o.optLong("t")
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

    fun admit(context: Context, recipient: String, sender: String, sendId: String): Boolean = synchronized(lock) {
        val d = instance ?: InboundSendIdDedupe(File(context.applicationContext.noBackupFilesDir, InboundSendIdDedupe.FILE)).also { instance = it }
        d.admit(recipient, sender, sendId)
    }
}
