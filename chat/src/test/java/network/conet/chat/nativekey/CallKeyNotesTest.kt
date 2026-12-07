package network.conet.chat.nativekey

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.nio.file.Files

class CallKeyNotesTest {
    private val local = "0x" + "11".repeat(20)
    private val peer = "0x" + "AB".repeat(20)
    private val callId = "a1".repeat(16)
    private val sessionId = "b2".repeat(16)
    private lateinit var dir: java.io.File

    /** A history sink whose readiness and append outcome are set by the test; the appended entries are kept. */
    private class FakeSink(var isReady: Boolean = false, var appendOk: Boolean = true) : CallKeyNotes.Sink {
        val appended = ArrayList<JSONObject>()
        override fun ready(): Boolean = isReady
        override fun append(entry: JSONObject, completion: (Boolean) -> Unit) {
            appended.add(entry)
            completion(appendOk)
        }
    }

    @Before fun setUp() {
        dir = Files.createTempDirectory("callkeys-notes").toFile()
    }

    private fun store() = CallKeyStore(dir)
    private fun pendingCount(): Int = (store().read(local) as? CallKeyStore.Read.Ok)?.account?.notes?.size ?: 0

    @Test fun onlyADenyWritesANote() {
        assertTrue(CallKeyNotes.shouldWrite(CallerKeyJudge.Verdict.DENY_MISMATCH))
        assertFalse(CallKeyNotes.shouldWrite(CallerKeyJudge.Verdict.UNCONFIRMED))
        assertFalse(CallKeyNotes.shouldWrite(CallerKeyJudge.Verdict.PASS_SAME))
        assertFalse(CallKeyNotes.shouldWrite(CallerKeyJudge.Verdict.PASS_FIRST_CONTACT))
        assertFalse(CallKeyNotes.shouldWrite(CallerKeyJudge.Verdict.PASS_CHANGED))
    }

    @Test fun theEntryCarriesTheKeyMismatchRecordAndNoCopyText() {
        val entry = CallKeyNotes.entryFor(callId, sessionId, peer, 5L)
        assertEquals("keyjudge:$callId:$sessionId", entry.getString("sendId"))
        assertEquals(peer.lowercase(), entry.getString("peer"))
        assertEquals("in", entry.getString("dir"))
        assertEquals(5L, entry.getLong("ts"))
        val body = JSONObject(entry.getString("body"))
        assertEquals("them", body.getString("from"))
        assertEquals("", body.getString("text"))
        assertEquals("keyjudge:$callId:$sessionId", body.getString("sendId"))
        val rec = body.getJSONObject("callRecord")
        assertEquals("incoming", rec.getString("direction"))
        assertEquals("failed", rec.getString("status"))
        assertEquals(callId, rec.getString("callId"))
        assertEquals(sessionId, rec.getString("sessionId"))
        assertEquals(peer.lowercase(), rec.getString("peerAddress"))
        assertEquals("key_mismatch", rec.getString("failReason"))
    }

    @Test fun aNoteIsQueuedOnceBySendId() {
        val entry = CallKeyNotes.entryFor(callId, sessionId, peer, 5L)
        assertTrue(CallKeyNotes.enqueue(store(), local, entry, 5L))
        assertFalse(CallKeyNotes.enqueue(store(), local, entry, 6L))
        assertEquals(1, pendingCount())
    }

    @Test fun notesWaitUntilTheHistoryIsReadyThenLeaveTheQueue() {
        CallKeyNotes.enqueue(store(), local, CallKeyNotes.entryFor(callId, sessionId, peer, 5L), 5L)
        val sink = FakeSink(isReady = false)
        CallKeyNotes.drain(store(), local, 6L, sink) { it() }
        assertEquals(0, sink.appended.size)
        assertEquals(1, pendingCount())
        sink.isReady = true
        CallKeyNotes.drain(store(), local, 7L, sink) { it() }
        assertEquals(1, sink.appended.size)
        assertEquals(0, pendingCount())
    }

    @Test fun aFailedAppendKeepsTheNoteQueued() {
        CallKeyNotes.enqueue(store(), local, CallKeyNotes.entryFor(callId, sessionId, peer, 5L), 5L)
        val sink = FakeSink(isReady = true, appendOk = false)
        CallKeyNotes.drain(store(), local, 6L, sink) { it() }
        assertEquals(1, sink.appended.size)
        assertEquals(1, pendingCount())
    }
}
