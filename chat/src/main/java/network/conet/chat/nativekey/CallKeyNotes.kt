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
        return entryFor(callId, sessionId, peer, createdAt)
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
            sink.append(entry) { ok ->
                if (ok) hop { removeSent(store, localEoa, sendId, nowMs, epoch) }
            }
        }
    }

    private fun removeSent(store: CallKeyStore, localEoa: String, sendId: String, nowMs: Long, epoch: Long) {
        val account = (store.read(localEoa) as? CallKeyStore.Read.Ok)?.account ?: return
        if (account.removeNote(sendId)) store.writeIfCurrent(account, nowMs, epoch)
    }

    /**
     * The first verdict of a call. A denial queues its note and tries to write the queue now. Called once per call by the judgement flow, so a second
     * request path for the same call writes nothing more. [epoch] is the account's clear generation read when the call was requested.
     */
    fun onFirstVerdict(
        app: Context, localEoa: String, callId: String, sessionId: String, peer: String, createdAt: Long?, epoch: Long,
        verdict: CallerKeyJudge.Verdict, nowMs: Long, sinkOf: () -> Sink?,
    ) {
        val note = noteEntry(verdict, callId, sessionId, peer, createdAt) ?: return
        CallKeyJudgeFlow.shared.serial {
            val store = storeOf(app)
            enqueue(store, localEoa, note, nowMs, epoch)
            sinkOf()?.let { drain(store, localEoa, nowMs, it, epoch) { step -> CallKeyJudgeFlow.shared.serial(step) } }
        }
    }

    /** The history of [localEoa] adopted a head: the queued notes of that account are written now. */
    fun drainOnAdoption(app: Context, localEoa: String, sink: Sink) {
        val epoch = CallKeyStore.epochOf(localEoa)
        CallKeyJudgeFlow.shared.serial {
            drain(storeOf(app), localEoa, System.currentTimeMillis(), sink, epoch) { step -> CallKeyJudgeFlow.shared.serial(step) }
        }
    }

    private fun storeOf(app: Context): CallKeyStore = CallKeyStore(File(app.noBackupFilesDir, CallKeyStore.DIRECTORY))
}
