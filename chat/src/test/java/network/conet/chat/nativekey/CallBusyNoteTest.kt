package network.conet.chat.nativekey

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.nio.file.Files

class CallBusyNoteTest {
    private val local = "0x" + "11".repeat(20)
    private val peer = "0x" + "AB".repeat(20)
    private val peerLower = "0x" + "ab".repeat(20)
    private val callId = "call-1"
    private val sessionId = "sess-1"
    private lateinit var dir: java.io.File

    /** A history sink whose readiness is set by the test; the appended entries are kept. */
    private class FakeSink(var isReady: Boolean = false) : CallKeyNotes.Sink {
        val appended = ArrayList<JSONObject>()
        override fun ready(): Boolean = isReady
        override fun append(entry: JSONObject, completion: (Boolean) -> Unit) {
            appended.add(entry)
            completion(true)
        }
    }

    @Before fun setUp() {
        dir = Files.createTempDirectory("callkeys-busy").toFile()
    }

    private fun store() = CallKeyStore(dir)
    private fun epoch() = CallKeyStore.epochOf(local)
    private fun pending(): List<JSONObject> = (store().read(local) as? CallKeyStore.Read.Ok)?.account?.notes?.toList() ?: emptyList()

    /** The canonical text of a JSON value: keys sorted at every level, so the text does not depend on the map order of the JSON library. */
    private fun canon(v: Any?): String = when (v) {
        is JSONObject -> v.keys().asSequence().sorted().joinToString(",", "{", "}") { JSONObject.quote(it) + ":" + canon(v.get(it)) }
        is String -> JSONObject.quote(v)
        else -> v.toString()
    }

    @Test fun theSendIdIsTheSessionIdAndFallsBackToTheCallId() {
        assertEquals("phone:$sessionId:busy", CallBusyNote.sendIdOf(callId, sessionId))
        assertEquals("phone:$callId:busy", CallBusyNote.sendIdOf(callId, ""))
    }

    @Test fun theEntryCarriesTheBusyRecordWithAnEmptyFailReason() {
        val entry = CallBusyNote.entryFor(callId, sessionId, peer, 1_000L)
        assertEquals("phone:$sessionId:busy", entry.getString("sendId"))
        assertEquals(peerLower, entry.getString("peer"))
        assertEquals("in", entry.getString("dir"))
        assertEquals(1_000L, entry.getLong("ts"))
        val body = JSONObject(entry.getString("body"))
        assertEquals("them", body.getString("from"))
        assertEquals("", body.getString("text"))
        assertEquals("phone:$sessionId:busy", body.getString("sendId"))
        val rec = body.getJSONObject("callRecord")
        assertEquals("incoming", rec.getString("direction"))
        assertEquals("busy", rec.getString("status"))
        assertEquals(callId, rec.getString("callId"))
        assertEquals(sessionId, rec.getString("sessionId"))
        assertEquals(peerLower, rec.getString("peerAddress"))
        assertEquals(1_000L, rec.getLong("createdAt"))
        assertTrue("failReason is present", rec.has("failReason"))
        assertEquals("", rec.getString("failReason"))
    }

    @Test fun theBodyCarriesCreatedAt() {
        val body = JSONObject(CallBusyNote.entryFor(callId, sessionId, peer, 1_000L).getString("body"))
        assertEquals(1_000L, body.getLong("createdAt"))
    }

    @Test fun theBodyMatchesTheSharedExpectedText() {
        val body = JSONObject(CallBusyNote.entryFor(callId, sessionId, peer, 1_000L).getString("body"))
        val expected = """{"callRecord":{"callId":"call-1","createdAt":1000,"direction":"incoming","failReason":"","peerAddress":"$peerLower","sessionId":"sess-1","status":"busy"},"createdAt":1000,"from":"them","sendId":"phone:sess-1:busy","text":""}"""
        assertEquals(expected, canon(body))
    }

    @Test fun theNoteWaitsUntilTheHistoryIsReadyThenAppendsOnce() {
        val sink = FakeSink(isReady = false)
        CallBusyNote.record(store(), local, callId, sessionId, peer, 1_000L, 1_000L, epoch(), sink) { it() }
        assertEquals(0, sink.appended.size)
        assertEquals(1, pending().size)
        sink.isReady = true
        CallKeyNotes.drain(store(), local, 1_001L, sink) { it() }
        assertEquals(1, sink.appended.size)
        assertEquals(0, pending().size)
        CallKeyNotes.drain(store(), local, 1_002L, sink) { it() }
        assertEquals("a second drain writes nothing more", 1, sink.appended.size)
    }

    @Test fun aSilencedCallWithoutAnOfferTimeUsesTheSilenceTime() {
        val sink = FakeSink(isReady = true)
        CallBusyNote.record(store(), local, callId, sessionId, peer, null, 7_000L, epoch(), sink) { it() }
        assertEquals(7_000L, sink.appended.single().getLong("ts"))
        assertFalse(pending().isNotEmpty())
    }

    // ---- queued items carry their kind and session id (local only) ----------------------------------------------------------

    @Test fun aQueuedBusyNoteCarriesItsKindAndSessionId() {
        CallBusyNote.record(store(), local, callId, sessionId, peer, 1_000L, 1_000L, epoch(), FakeSink(isReady = false)) { it() }
        val queued = pending().single()
        assertEquals("busy", queued.getString("kind"))
        assertEquals(sessionId, queued.getString("sessionId"))
    }

    @Test fun aQueuedBusyNoteReadsBackItsCallIdAndSessionId() {
        CallBusyNote.record(store(), local, callId, sessionId, peer, 1_000L, 1_000L, epoch(), FakeSink(isReady = false)) { it() }
        val queued = pending().single()
        assertEquals(sessionId, queued.getString("sessionId"))
        assertEquals(callId, JSONObject(queued.getString("body")).getJSONObject("callRecord").getString("callId"))
    }

    @Test fun aBusyNoteQueuedWhileTheHistoryIsNotReadyIsWrittenOnceAndWithoutTheQueueFields() {
        val sink = FakeSink(isReady = false)
        CallBusyNote.record(store(), local, callId, sessionId, peer, 1_000L, 1_000L, epoch(), sink) { it() }
        assertEquals(0, sink.appended.size)
        sink.isReady = true
        CallKeyNotes.drain(store(), local, 1_001L, sink) { it() }
        CallKeyNotes.drain(store(), local, 1_002L, sink) { it() }
        assertEquals("written once", 1, sink.appended.size)
        assertFalse("the history entry has no kind", sink.appended.single().has("kind"))
        assertFalse("the history entry has no session id", sink.appended.single().has("sessionId"))
    }

    @Test fun aPendingNoteWithoutAKindIsReadAsAKeyMismatchNote() {
        // The shape queued before kinds existed: no kind key, no session id key.
        CallKeyNotes.enqueue(store(), local, CallKeyNotes.entryFor(callId, sessionId, peer, 5L), 5L)
        assertFalse(pending().single().has("kind"))
        val sink = FakeSink(isReady = true)
        CallKeyNotes.drain(store(), local, 6L, sink) { it() }
        assertEquals(1, sink.appended.size)
        assertEquals("keyjudge:$callId:$sessionId", sink.appended.single().getString("sendId"))
        assertEquals(0, pending().size)
    }

    @Test fun aNewKeyMismatchNoteIsQueuedWithItsKindAndSessionId() {
        val note = CallKeyNotes.noteEntry(CallerKeyJudge.Verdict.DENY_MISMATCH, callId, sessionId, peer, 5L)
        assertEquals("keyjudge", note!!.getString("kind"))
        assertEquals(sessionId, note.getString("sessionId"))
    }

    @Test fun aQueuedNoteOfAnUnknownKindStaysQueuedAndIsNotWritten() {
        val unknown = CallKeyNotes.pendingOf(CallKeyNotes.entryFor(callId, sessionId, peer, 5L), "future", sessionId)
        CallKeyNotes.enqueue(store(), local, unknown, 5L)
        val sink = FakeSink(isReady = true)
        CallKeyNotes.drain(store(), local, 6L, sink) { it() }
        assertEquals(0, sink.appended.size)
        assertEquals(1, pending().size)
    }
}
