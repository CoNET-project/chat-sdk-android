package network.conet.chat

import android.content.Context
import android.util.Log
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.io.IOException

/**
 * Inbound messages the app has not confirmed yet (no `ackInbound`), kept on
 * disk so a message received while the page is not running (call push, page
 * suspended or killed) reaches the page when it starts.
 *
 * Holds only the OpenPGP armor as received (still encrypted to the user PGP
 * key) plus its hash; it is decrypted again when handed over. Lives in
 * `noBackupFilesDir` (never in backups). The mailbox is confirmed as soon as the
 * copy is stored (plan S1), so from then on this file holds the only copy. An
 * entry therefore leaves only when the page confirms it ([remove]). There is no
 * time expiry. At [MAX_ENTRIES] a new copy is refused ([putAt] returns false and
 * the mailbox is not confirmed); old entries are never dropped.
 *
 * An inbox file that exists but cannot be read or parsed is unknown, not empty:
 * reads throw [IOException], and no caller writes the file back in that state.
 * The write never deletes the previous file before replacing it.
 */
internal object BeamioConetChatInboxStore {
    private const val TAG = "BeamioConetChat"
    private const val FILE = "conet_chat_inbox_v1.json"
    /** Same cap as iOS (BeamioConetChatInboxStore). Reached only by a page that never confirms. */
    private const val MAX_ENTRIES = 50_000

    data class Entry(val armorHash: String, val armor: String, val viaDomain: String, val at: Long)

    private val lock = Any()

    private val renameFile: (File, File) -> Boolean = { from, to -> from.renameTo(to) }

    private fun file(context: Context) = File(context.applicationContext.noBackupFilesDir, FILE)

    /**
     * A missing file is an empty inbox. A file that exists but cannot be read or
     * parsed throws [IOException]: the inbox is unknown, so the caller must not
     * treat it as empty and must not write it back.
     */
    internal fun readEntries(f: File): MutableList<Entry> {
        if (!f.exists()) return mutableListOf()
        val arr = try {
            JSONArray(f.readText())
        } catch (e: Exception) {
            throw IOException("inbox store unreadable", e)
        }
        return (0 until arr.length()).mapNotNull { i ->
            val o = arr.optJSONObject(i) ?: return@mapNotNull null
            val e = Entry(o.optString("h"), o.optString("a"), o.optString("v"), o.optLong("t"))
            e.takeIf { it.armorHash.isNotEmpty() && it.armor.contains("BEGIN PGP MESSAGE") }
        }.toMutableList()
    }

    /**
     * Replaces [f] with [entries] through a temporary file. The previous file is
     * never deleted first: when the replace fails the previous file and the
     * temporary file are kept and the failure is thrown.
     */
    internal fun writeEntries(f: File, entries: List<Entry>, replace: (File, File) -> Boolean = renameFile) {
        val arr = JSONArray()
        for (e in entries) {
            arr.put(JSONObject().put("h", e.armorHash).put("a", e.armor).put("v", e.viaDomain).put("t", e.at))
        }
        val tmp = File(f.parentFile, f.name + ".tmp")
        tmp.writeText(arr.toString())
        if (!replace(tmp, f)) throw IOException("inbox store replace failed; previous file kept")
    }

    /**
     * True when the copy is on disk after the call (stored now, or already there). False when it could not be stored: the
     * caller must then not confirm the message to the mailbox (plan S1).
     */
    internal fun putAt(
        f: File,
        armorHash: String,
        armor: String,
        viaDomain: String,
        limit: Int = MAX_ENTRIES,
        replace: (File, File) -> Boolean = renameFile,
    ): Boolean {
        try {
            val all = readEntries(f)
            if (all.any { it.armorHash == armorHash }) return true
            // At the cap the new copy is refused and nothing is dropped: the mailbox keeps it and is not confirmed.
            if (all.size >= limit) return false
            all.add(Entry(armorHash, armor, viaDomain, System.currentTimeMillis()))
            writeEntries(f, all, replace)
            return true
        } catch (e: IOException) {
            // Unknown or unwritable: the file is left as it is; the mailbox still holds the message until ACK.
            Log.e(TAG, "inbox store not updated; file kept")
            return false
        }
    }

    internal fun removeAt(f: File, armorHashes: Collection<String>, replace: (File, File) -> Boolean = renameFile) {
        try {
            val all = readEntries(f)
            if (all.removeAll { it.armorHash in armorHashes }) writeEntries(f, all, replace)
        } catch (e: IOException) {
            Log.e(TAG, "inbox store not updated; file kept")
        }
    }

    /** True when the copy is stored (see [putAt]). An input that cannot be stored, or the inbox is full, is false. */
    fun put(context: Context, armorHash: String, armor: String, viaDomain: String): Boolean {
        if (armorHash.isEmpty() || !armor.contains("BEGIN PGP MESSAGE")) return false
        return synchronized(lock) { putAt(file(context), armorHash, armor, viaDomain) }
    }

    fun remove(context: Context, armorHashes: Collection<String>) {
        if (armorHashes.isEmpty()) return
        synchronized(lock) { removeAt(file(context), armorHashes) }
    }

    /** Throws [IOException] when the inbox is unknown; callers must not read that as empty. */
    fun list(context: Context): List<Entry> = synchronized(lock) { readEntries(file(context)) }

    /** True only when the inbox file is gone (spec 25.52PY.8 (4)). */
    fun clear(context: Context): Boolean = synchronized(lock) {
        val f = file(context)
        runCatching { f.delete() }
        !f.exists()
    }
}
