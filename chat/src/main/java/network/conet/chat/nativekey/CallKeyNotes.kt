package network.conet.chat.nativekey

import android.content.Context
import network.conet.chat.BeamioConetChatHistoryStore
import org.json.JSONObject
import java.io.File

/**
 * The local history note of a call that was cut because the caller's key did not match. One entry per call, in the account's history. The SDK
 * writes no copy text: the page renders the note from `callRecord.failReason`.
 *
 * A note is queued in the account's pending notes first, then appended once the account's history is ready (it has adopted a head at least once,
 * the history is open). A note leaves the queue only when its append succeeds. An unconfirmed judgement writes nothing.
 */
internal object CallKeyNotes {
    const val KEY_MISMATCH = "key_mismatch"

    /** The kinds of a queued note: a key-mismatch note, or the busy note of a silenced call. A note without a kind is a key-mismatch note. */
    const val KIND_KEYJUDGE = "keyjudge"
    const val KIND_BUSY = "busy"

    /** The kind of a queued note. A note queued before kinds existed has none, and is read as a key-mismatch note. */
    fun kindOf(note: JSONObject): String = note.optString("kind", KIND_KEYJUDGE)

    /** A queued note with its kind and the session id it was queued for. Local only: these two fields never leave the queue. */
    fun pendingOf(entry: JSONObject, kind: String, sessionId: String): JSONObject =
        JSONObject(entry.toString()).put("kind", kind).put("sessionId", sessionId)

    /** The history entry of a queued note, without the queue-only fields, so the history keeps the entry shape it always had. */
    private fun historyEntryOf(note: JSONObject): JSONObject = JSONObject(note.toString()).apply {
        remove("kind")
        remove("sessionId")
    }

    /** The part of the history store the notes need, so the drain can be tested without the store. */
    interface Sink {
        fun ready(): Boolean
        fun append(entry: JSONObject, completion: (Boolean) -> Unit)
    }

    fun sinkFor(history: BeamioConetChatHistoryStore): Sink = object : Sink {
        override fun ready(): Boolean = history.isReady() && history.hasAdoptedHead()
        override fun append(entry: JSONObject, completion: (Boolean) -> Unit) = history.append(entry, completion)
    }

    fun shouldWrite(verdict: CallerKeyJudge.Verdict): Boolean = verdict == CallerKeyJudge.Verdict.DENY_MISMATCH

    /** The history entry of the note: an incoming, failed call record with the key mismatch reason. [ts] is the time of the verdict. */
    fun entryFor(callId: String, sessionId: String, peer: String, ts: Long): JSONObject {
        val sendId = "keyjudge:$callId:$sessionId"
        val peerLower = peer.lowercase()
        val record = JSONObject()
            .put("direction", "incoming")
            .put("status", "failed")
            .put("callId", callId)
            .put("sessionId", sessionId)
            .put("peerAddress", peerLower)
            .put("createdAt", ts)
            .put("failReason", KEY_MISMATCH)
        val body = JSONObject().put("from", "them").put("text", "").put("sendId", sendId).put("callRecord", record)
        return JSONObject().put("peer", peerLower).put("dir", "in").put("ts", ts).put("sendId", sendId).put("body", body.toString())
    }

    /**
     * The note of a first verdict, or null when the verdict writes none. The note time is the offer's createdAt, never the verdict time: the same
     * offer then yields the same entry in any judgement, and the history store keeps one of them.
     */
    fun noteEntry(verdict: CallerKeyJudge.Verdict, callId: String, sessionId: String, peer: String, createdAt: Long?): JSONObject? {
        if (!shouldWrite(verdict) || createdAt == null) return null
        return pendingOf(entryFor(callId, sessionId, peer, createdAt), KIND_KEYJUDGE, sessionId)
    }

    /** The expiry of an offer signal's JSON, or null when it is absent, not a number, or not JSON. */
    fun offerExpiresAt(signalJson: String?): Long? {
        if (signalJson == null) return null
        val offer = try {
            JSONObject(signalJson)
        } catch (_: Exception) {
            return null
        }
        return (offer.opt("expiresAt") as? Number)?.toLong()
    }

    /** The createdAt of an offer signal's JSON, or null when it is absent, not a number, or not JSON. */
    fun offerCreatedAt(signalJson: String?): Long? {
        if (signalJson == null) return null
        val offer = try {
            JSONObject(signalJson)
        } catch (_: Exception) {
            return null
        }
        return (offer.opt("createdAt") as? Number)?.toLong()
    }

    /**
     * Queues [entry] for [localEoa]. A note with the same sendId is not queued twice. True when the queue changed. The write is refused when the
     * account was cleared since [epoch] (see [CallKeyStore.writeIfCurrent]).
     */
    fun enqueue(
        store: CallKeyStore, localEoa: String, entry: JSONObject, nowMs: Long,
        epoch: Long = CallKeyStore.epochOf(localEoa),
    ): Boolean {
        val account = (store.read(localEoa) as? CallKeyStore.Read.Ok)?.account ?: CallKeyStore.Account(localEoa.lowercase())
        if (account.wasSent(entry.optString("sendId", ""))) return false
        if (!account.addNote(entry)) return false
        return store.writeIfCurrent(account, nowMs, epoch)
    }

    /**
     * Appends the queued notes of [localEoa] while [sink] is ready. A note leaves the queue only after its append succeeds; the removal goes through
     * [hop], which runs it on the judge's thread.
     */
    fun drain(
        store: CallKeyStore, localEoa: String, nowMs: Long, sink: Sink,
        epoch: Long = CallKeyStore.epochOf(localEoa), hop: (() -> Unit) -> Unit,
    ) {
        if (!sink.ready()) return
        val account = (store.read(localEoa) as? CallKeyStore.Read.Ok)?.account ?: return
        for (entry in account.notes.toList()) {
            val sendId = entry.optString("sendId", "")
            if (sendId.isEmpty()) continue
            // Both known kinds are appended as they are: a key-mismatch note was judged when it was queued, and a busy note never goes through a
            // judgement. A kind this build does not know stays queued and is not written.
            val kind = kindOf(entry)
            if (kind != KIND_KEYJUDGE && kind != KIND_BUSY) continue
            sink.append(historyEntryOf(entry)) { ok ->
                if (ok) hop { removeSent(store, localEoa, sendId, nowMs, epoch) }
            }
        }
    }

    /** The append of [sendId] succeeded: the note leaves the queue and its sendId is kept, so a replay of the same judgement is not queued again. */
    private fun removeSent(store: CallKeyStore, localEoa: String, sendId: String, nowMs: Long, epoch: Long) {
        val account = (store.read(localEoa) as? CallKeyStore.Read.Ok)?.account ?: return
        account.removeNote(sendId)
        account.markSent(sendId)
        store.writeIfCurrent(account, nowMs, epoch)
    }

    /**
     * The first verdict of a call, on the judge's thread. A denial whose offer is known is queued and written; a denial whose offer is not known
     * (the shell hands over no offer) waits as an awaiting entry until the offer is seen ([offerSeenNote]). Called once per call by the judgement flow.
     */
    fun onFirstVerdict(
        app: Context, localEoa: String, callId: String, sessionId: String, peer: String, createdAt: Long?, epoch: Long,
        verdict: CallerKeyJudge.Verdict, nowMs: Long, sinkOf: () -> Sink?,
    ) {
        if (!shouldWrite(verdict)) return
        CallKeyJudgeFlow.shared.serial {
            firstVerdictNote(storeOf(app), localEoa, callId, sessionId, peer, createdAt, epoch, verdict, nowMs, sinkOf()) { step ->
                CallKeyJudgeFlow.shared.serial(step)
            }
        }
    }

    /** An offer with its createdAt was seen on the listen or locked-screen path: see [offerSeenNote]. Runs on the judge's thread. */
    fun offerSeen(
        app: Context, localEoa: String, callId: String, sessionId: String, createdAt: Long, nowMs: Long, epoch: Long, sinkOf: () -> Sink?,
    ) {
        CallKeyJudgeFlow.shared.serial {
            offerSeenNote(storeOf(app), localEoa, callId, sessionId, createdAt, nowMs, epoch, sinkOf()) { step ->
                CallKeyJudgeFlow.shared.serial(step)
            }
        }
    }

    /**
     * The store part of [onFirstVerdict]. A known createdAt (the offer's, or one seen earlier on this device) gives the note now. Without one the
     * deny waits as an awaiting entry in the pending notes until [offerSeenNote] completes it.
     */
    fun firstVerdictNote(
        store: CallKeyStore, localEoa: String, callId: String, sessionId: String, peer: String, createdAt: Long?, epoch: Long,
        verdict: CallerKeyJudge.Verdict, nowMs: Long, sink: Sink?, hop: (() -> Unit) -> Unit,
    ) {
        if (!shouldWrite(verdict)) return
        val known = createdAt ?: rememberedCreatedAt(localEoa, callId, sessionId)
        val note = noteEntry(verdict, callId, sessionId, peer, known)
        if (note != null) {
            enqueue(store, localEoa, note, nowMs, epoch)
        } else if (known == null) {
            awaitOffer(store, localEoa, callId, sessionId, peer, nowMs, epoch)
        }
        sink?.let { drain(store, localEoa, nowMs, it, epoch, hop) }
    }

    /**
     * An offer with its createdAt was seen on this device. The createdAt is remembered for a verdict that comes later, and a deny waiting for this
     * offer is completed now, unless its time has passed (then it is dropped and nothing is written).
     */
    fun offerSeenNote(
        store: CallKeyStore, localEoa: String, callId: String, sessionId: String, createdAt: Long, nowMs: Long, epoch: Long,
        sink: Sink?, hop: (() -> Unit) -> Unit,
    ) {
        rememberCreatedAt(localEoa, callId, sessionId, createdAt)
        val account = (store.read(localEoa) as? CallKeyStore.Read.Ok)?.account ?: return
        val expired = account.dropExpiredAwaiting(nowMs)
        val waiting = account.takeAwaiting(awaitKeyOf(callId, sessionId))
        if (waiting != null) {
            val note = pendingOf(entryFor(callId, sessionId, waiting.optString("peer", ""), createdAt), KIND_KEYJUDGE, sessionId)
            account.addNote(note)
        }
        if (waiting != null || expired) store.writeIfCurrent(account, nowMs, epoch)
        if (waiting != null) sink?.let { drain(store, localEoa, nowMs, it, epoch, hop) }
    }

    private fun awaitOffer(store: CallKeyStore, localEoa: String, callId: String, sessionId: String, peer: String, nowMs: Long, epoch: Long) {
        val account = (store.read(localEoa) as? CallKeyStore.Read.Ok)?.account ?: CallKeyStore.Account(localEoa.lowercase())
        account.dropExpiredAwaiting(nowMs)
        // No time stands in for an offer that is not seen: the awaiting entry waits for that offer, as the iOS hint does.
        val until = Long.MAX_VALUE
        if (account.addAwaiting(awaitKeyOf(callId, sessionId), peer.lowercase(), until)) store.writeIfCurrent(account, nowMs, epoch)
    }

    private fun awaitKeyOf(callId: String, sessionId: String): String = "$callId:$sessionId"

    /** The createdAt of the offers seen on this device, per account and call (bounded). Guarded by its own lock. */
    private val seenCreatedAt = LinkedHashMap<String, Long>()
    private const val MAX_SEEN = 256

    private fun seenKey(localEoa: String, callId: String, sessionId: String): String = localEoa.lowercase() + "|" + awaitKeyOf(callId, sessionId)

    private fun rememberCreatedAt(localEoa: String, callId: String, sessionId: String, createdAt: Long) {
        synchronized(seenCreatedAt) {
            seenCreatedAt.remove(seenKey(localEoa, callId, sessionId))
            seenCreatedAt[seenKey(localEoa, callId, sessionId)] = createdAt
            while (seenCreatedAt.size > MAX_SEEN) seenCreatedAt.remove(seenCreatedAt.keys.first())
        }
    }

    private fun rememberedCreatedAt(localEoa: String, callId: String, sessionId: String): Long? =
        synchronized(seenCreatedAt) { seenCreatedAt[seenKey(localEoa, callId, sessionId)] }

    /** The history of [localEoa] adopted a head: the queued notes of that account are written now. */
    fun drainOnAdoption(app: Context, localEoa: String, sink: Sink) {
        val epoch = CallKeyStore.epochOf(localEoa)
        CallKeyJudgeFlow.shared.serial {
            drain(storeOf(app), localEoa, System.currentTimeMillis(), sink, epoch) { step -> CallKeyJudgeFlow.shared.serial(step) }
        }
    }

    /** The account store of the notes (the file directory of the SDK's key pins). Internal: the busy note uses the same queue. */
    internal fun storeOf(app: Context): CallKeyStore = CallKeyStore(File(app.noBackupFilesDir, CallKeyStore.DIRECTORY))
}
