package network.conet.chat.nativekey

import org.json.JSONObject

/**
 * The local history note of an incoming call that was silenced because another call of this device was in progress. Its record and queue are the
 * same as the key-mismatch note ([CallKeyNotes]): one entry per call, queued in the account's pending notes and appended once the history is ready.
 * It is written on this device only; no signal is sent.
 *
 * The sendId is `phone:<sessionId||callId>:busy` (the session id, or the call id when there is no session id), the record status is `busy`, the
 * failReason is the empty string, and the body carries `createdAt`. The note time is the offer's createdAt when the offer gives one, else the time
 * the call was silenced. The same offer therefore always yields the same entry.
 */
internal object CallBusyNote {
    const val STATUS = "busy"

    /** The sendId of the busy note of a call. */
    fun sendIdOf(callId: String, sessionId: String): String = "phone:" + sessionId.ifEmpty { callId } + ":busy"

    /** The history entry of the busy note of a call. [createdAt] is the note time, the same value in the record and in the body. */
    fun entryFor(callId: String, sessionId: String, peer: String, createdAt: Long): JSONObject {
        val sendId = sendIdOf(callId, sessionId)
        val peerLower = peer.lowercase()
        val record = JSONObject()
            .put("direction", "incoming")
            .put("status", STATUS)
            .put("callId", callId)
            .put("sessionId", sessionId)
            .put("peerAddress", peerLower)
            .put("createdAt", createdAt)
            .put("failReason", "")
        val body = JSONObject()
            .put("from", "them")
            .put("text", "")
            .put("sendId", sendId)
            .put("createdAt", createdAt)
            .put("callRecord", record)
        return JSONObject()
            .put("peer", peerLower)
            .put("dir", "in")
            .put("ts", createdAt)
            .put("sendId", sendId)
            .put("body", body.toString())
    }

    /**
     * Queues the busy note of a silenced call and appends the queued notes while [sink] is ready. Synchronous; [write] runs it on the judge's thread.
     * [createdAt] null (the offer gives none) takes [nowMs] as the note time.
     */
    fun record(
        store: CallKeyStore, localEoa: String, callId: String, sessionId: String, peer: String, createdAt: Long?, nowMs: Long,
        epoch: Long, sink: CallKeyNotes.Sink?, hop: (() -> Unit) -> Unit,
    ) {
        val at = createdAt ?: nowMs
        val note = CallKeyNotes.pendingOf(entryFor(callId, sessionId, peer, at), CallKeyNotes.KIND_BUSY, sessionId)
        CallKeyNotes.enqueue(store, localEoa, note, nowMs, epoch)
        sink?.let { CallKeyNotes.drain(store, localEoa, nowMs, it, epoch, hop) }
    }

    /** [record] on the judge's thread. [sinkOf] is read there, when the history of the account is known. */
    fun write(
        store: CallKeyStore, localEoa: String, callId: String, sessionId: String, peer: String, createdAt: Long?, nowMs: Long,
        epoch: Long, sinkOf: () -> CallKeyNotes.Sink?,
    ) {
        CallKeyJudgeFlow.shared.serial {
            record(store, localEoa, callId, sessionId, peer, createdAt, nowMs, epoch, sinkOf()) { step ->
                CallKeyJudgeFlow.shared.serial(step)
            }
        }
    }
}
