package network.conet.chat.nativekey

import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.io.IOException

/**
 * The SDK's own per-account store of contact key pins. The SDK keeps its own fingerprints and does not sync them from the page; the store is a
 * plain file, not the Keychain. One file per account, `callkeys_v1/<eoa>.json`, format version `v` = 1:
 * `{v, eoa, updatedAt, contacts:{<contact>:{fp, encFp, recordKeyId, chainId, pinnedAt, via, prev?}}, pendingNotes:[…]}`.
 *
 * A file with an unknown `v`, or that does not parse, reads as "no record" ([Read.Unreadable]). Before a write would replace such a file it is
 * renamed to `.bad` (never silently overwritten). Contacts are capped at [MAX_CONTACTS] (the oldest pin is dropped), pending notes at [MAX_NOTES], and awaiting entries (denies waiting for their offer) at [MAX_AWAITING], counted apart.
 */
internal class CallKeyStore(val dir: File) {
    companion object {
        const val DIRECTORY = "callkeys_v1"
        const val VERSION = 1
        const val MAX_CONTACTS = 2048
        const val MAX_NOTES = 50

        /** The cap of the awaiting entries (denies waiting for their offer), separate from [MAX_NOTES]: the oldest awaiting entry is dropped. */
        const val MAX_AWAITING = 32
        const val MAX_SENT_NOTES = 200
        private const val SCHEME = "openpgp:"

        /** Guards the file of every account against a clear racing a write: both take this lock. */
        private val LOCK = Any()
        private val clearEpochs = HashMap<String, Long>()

        /** The clear generation of [eoa]. A clear raises it; a write started at an older generation is refused. */
        fun epochOf(eoa: String): Long = synchronized(LOCK) { clearEpochs[eoa.lowercase()] ?: 0L }
    }

    class Pin(
        val fp: String,
        val encFp: String,
        val recordKeyId: String,
        val chainId: Long,
        val pinnedAt: Long,
        val via: String,
        val prev: String?,
    )

    class Account(val eoa: String) {
        val contacts: LinkedHashMap<String, Pin> = LinkedHashMap()
        val notes: MutableList<JSONObject> = ArrayList()

        /** The sendIds of the notes already appended to the history (bounded by [MAX_SENT_NOTES]). A note whose sendId is here is not queued again. */
        val sentNoteIds: LinkedHashSet<String> = LinkedHashSet()

        fun wasSent(sendId: String): Boolean = sendId.isNotEmpty() && sendId in sentNoteIds

        fun markSent(sendId: String) {
            if (sendId.isEmpty()) return
            sentNoteIds.remove(sendId)
            sentNoteIds.add(sendId)
            while (sentNoteIds.size > MAX_SENT_NOTES) sentNoteIds.remove(sentNoteIds.first())
        }

        /** Sets the pin of [address] (lower case key); the newest pin goes last. Beyond [MAX_CONTACTS] the oldest pin is dropped. */
        fun pin(address: String, pin: Pin) {
            val key = address.lowercase()
            contacts.remove(key)
            contacts[key] = pin
            while (contacts.size > MAX_CONTACTS) {
                contacts.remove(contacts.keys.first())
            }
        }

        /** Queues a history note by its sendId. A note with the same sendId is not added twice. Beyond [MAX_NOTES] the oldest is dropped. */
        fun addNote(entry: JSONObject): Boolean {
            val sid = entry.optString("sendId", "")
            if (sid.isEmpty() || notes.any { it.optString("sendId", "") == sid }) return false
            notes.add(entry)
            trimTo(MAX_NOTES) { !it.has("awaitKey") }
            return true
        }

        /** Drops the oldest entries that match [which] while there are more than [max] of them. Entries that do not match are not counted. */
        private fun trimTo(max: Int, which: (JSONObject) -> Boolean) {
            while (notes.count(which) > max) notes.removeAt(notes.indexOfFirst(which))
        }

        fun removeNote(sendId: String): Boolean = notes.removeAll { it.optString("sendId", "") == sendId }

        /**
         * Queues a deny whose offer (and so its createdAt) is not known yet: an awaiting entry in the pending notes, keyed `callId:sessionId`, valid
         * until [untilMs]. An awaiting entry has no sendId, so the drain never writes it. A second one for the same key is not added.
         */
        fun addAwaiting(key: String, peer: String, untilMs: Long): Boolean {
            if (notes.any { it.optString("awaitKey", "") == key }) return false
            notes.add(JSONObject().put("awaitKey", key).put("peer", peer).put("until", untilMs))
            trimTo(MAX_AWAITING) { it.has("awaitKey") }
            return true
        }

        /** Removes and returns the awaiting entry of [key], or null when there is none. */
        fun takeAwaiting(key: String): JSONObject? {
            val i = notes.indexOfFirst { it.optString("awaitKey", "") == key }
            return if (i < 0) null else notes.removeAt(i)
        }

        /** Drops the awaiting entries whose time has passed: an offer that comes after that is not written. True when any was dropped. */
        fun dropExpiredAwaiting(nowMs: Long): Boolean = notes.removeAll { it.has("awaitKey") && it.optLong("until", 0L) < nowMs }
    }

    sealed class Read {
        class Ok(val account: Account) : Read()
        object Missing : Read()
        object Unreadable : Read()
    }

    private fun fileOf(eoa: String): File = File(dir, eoa.lowercase() + ".json")

    fun read(eoa: String): Read {
        val f = fileOf(eoa)
        if (!f.exists()) return Read.Missing
        val text = try {
            f.readText(Charsets.UTF_8)
        } catch (_: IOException) {
            return Read.Unreadable
        }
        val o = try {
            JSONObject(text)
        } catch (_: Exception) {
            return Read.Unreadable
        }
        if (o.optInt("v", -1) != VERSION || o.optString("eoa", "") != eoa.lowercase()) return Read.Unreadable
        val account = Account(eoa.lowercase())
        val contacts = o.optJSONObject("contacts") ?: return Read.Unreadable
        val keys = contacts.keys()
        while (keys.hasNext()) {
            val addr = keys.next()
            val pin = parsePin(contacts.optJSONObject(addr) ?: return Read.Unreadable) ?: return Read.Unreadable
            account.contacts[addr] = pin
        }
        val notes = o.optJSONArray("pendingNotes") ?: JSONArray()
        for (i in 0 until notes.length()) {
            account.notes.add(notes.optJSONObject(i) ?: return Read.Unreadable)
        }
        val sent = o.optJSONArray("sentNoteIds") ?: JSONArray()
        for (i in 0 until sent.length()) {
            val sid = sent.optString(i, "")
            if (sid.isNotEmpty()) account.sentNoteIds.add(sid)
        }
        return Read.Ok(account)
    }

    /**
     * Writes [account] in one staged replace ([MnemonicSetStore.writeVerified]: temp file, read back, rename). An unreadable file is first renamed
     * to `.bad`; if that rename fails nothing is written. Returns false on any failure.
     */
    fun write(account: Account, nowMs: Long): Boolean {
        return try {
            if (!dir.isDirectory && !dir.mkdirs()) return false
            val f = fileOf(account.eoa)
            if (f.exists() && read(account.eoa) is Read.Unreadable && !moveAsideBad(f, nowMs)) return false
            val contacts = JSONObject()
            for ((addr, pin) in account.contacts) contacts.put(addr, pinJson(pin))
            val notes = JSONArray()
            for (n in account.notes) notes.put(n)
            val sent = JSONArray()
            for (sid in account.sentNoteIds) sent.put(sid)
            val json = JSONObject().put("v", VERSION).put("eoa", account.eoa).put("updatedAt", nowMs)
                .put("contacts", contacts).put("pendingNotes", notes).put("sentNoteIds", sent)
            MnemonicSetStore.writeVerified(f, json.toString())
            true
        } catch (_: Exception) {
            false
        }
    }

    /**
     * [write] only when the account was not cleared since [epoch] was read ([epochOf]). The check and the write are one step under the store lock,
     * so a write that started before a clear cannot recreate the file. False when refused or when the write fails.
     */
    fun writeIfCurrent(account: Account, nowMs: Long, epoch: Long): Boolean = synchronized(LOCK) {
        if ((clearEpochs[account.eoa.lowercase()] ?: 0L) != epoch) false else write(account, nowMs)
    }

    /** Removes the file of [eoa] and starts a new clear generation for it. True when no file is left. */
    fun clear(eoa: String): Boolean = synchronized(LOCK) {
        val key = eoa.lowercase()
        clearEpochs[key] = (clearEpochs[key] ?: 0L) + 1
        val f = fileOf(eoa)
        !f.exists() || f.delete()
    }

    private fun moveAsideBad(f: File, nowMs: Long): Boolean {
        var bad = File(f.parentFile, f.name + ".bad")
        if (bad.exists()) bad = File(f.parentFile, f.name + ".bad." + nowMs)
        return f.renameTo(bad)
    }

    private fun parsePin(p: JSONObject): Pin? {
        val fp = p.optString("fp", "")
        if (!fp.startsWith(SCHEME)) return null
        return Pin(
            fp = fp,
            encFp = p.optString("encFp", ""),
            recordKeyId = p.optString("recordKeyId", ""),
            chainId = p.optLong("chainId", 0L),
            pinnedAt = p.optLong("pinnedAt", 0L),
            via = p.optString("via", ""),
            prev = if (p.has("prev")) p.optString("prev", "").ifEmpty { null } else null,
        )
    }

    private fun pinJson(p: Pin): JSONObject {
        val o = JSONObject().put("fp", p.fp).put("encFp", p.encFp).put("recordKeyId", p.recordKeyId)
            .put("chainId", p.chainId).put("pinnedAt", p.pinnedAt).put("via", p.via)
        if (p.prev != null) o.put("prev", p.prev)
        return o
    }
}
