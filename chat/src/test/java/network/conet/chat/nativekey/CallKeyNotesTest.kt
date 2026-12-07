package network.conet.chat.nativekey

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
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

    /** A history-like sink: an entry is stored once per writer key (sendId, peer, dir, ts, body), as the history store keeps it. */
    private class KeyedSink : CallKeyNotes.Sink {
        val stored = LinkedHashMap<String, JSONObject>()
        var appendCalls = 0
        override fun ready(): Boolean = true
        override fun append(entry: JSONObject, completion: (Boolean) -> Unit) {
            appendCalls++
            val key = listOf(
                entry.getString("sendId"), entry.getString("peer"), entry.getString("dir"),
                entry.getLong("ts").toString(), entry.getString("body"),
            ).joinToString("|")
            stored.putIfAbsent(key, entry)
            completion(true)
        }
    }

    @Test fun theNoteTimeIsTheOffersCreatedAtNotTheVerdictTime() {
        val note = CallKeyNotes.noteEntry(CallerKeyJudge.Verdict.DENY_MISMATCH, callId, sessionId, peer, 1_000L)
        assertNotNull(note)
        assertEquals(1_000L, note!!.getLong("ts"))
        assertEquals(1_000L, JSONObject(note.getString("body")).getJSONObject("callRecord").getLong("createdAt"))
    }

    @Test fun theOffersCreatedAtIsReadFromItsSignal() {
        assertEquals(1_700_000_000_000L, CallKeyNotes.offerCreatedAt("""{"type":"voice_call_offer_v1","createdAt":1700000000000}"""))
        assertNull(CallKeyNotes.offerCreatedAt("""{"type":"voice_call_offer_v1"}"""))
        assertNull(CallKeyNotes.offerCreatedAt("""{"createdAt":"soon"}"""))
        assertNull(CallKeyNotes.offerCreatedAt("not json"))
        assertNull(CallKeyNotes.offerCreatedAt(null))
    }

    @Test fun aJudgementAfterARestartWritesTheSameEntryOnce() {
        val first = CallKeyNotes.noteEntry(CallerKeyJudge.Verdict.DENY_MISMATCH, callId, sessionId, peer, 1_000L)!!
        Thread.sleep(2)
        val again = CallKeyNotes.noteEntry(CallerKeyJudge.Verdict.DENY_MISMATCH, callId, sessionId, peer, 1_000L)!!
        assertEquals(first.toString(), again.toString())
        val sink = KeyedSink()
        CallKeyNotes.enqueue(store(), local, first, 5_000L)
        CallKeyNotes.drain(store(), local, 5_000L, sink) { it() }
        CallKeyNotes.enqueue(store(), local, again, 8_000L)
        CallKeyNotes.drain(store(), local, 8_000L, sink) { it() }
        assertEquals(1, sink.stored.size)
        assertEquals(0, pendingCount())
    }

    @Test fun noNoteWithoutADenialOrWithoutTheOffersCreatedAt() {
        assertNull(CallKeyNotes.noteEntry(CallerKeyJudge.Verdict.UNCONFIRMED, callId, sessionId, peer, 1_000L))
        assertNull(CallKeyNotes.noteEntry(CallerKeyJudge.Verdict.PASS_SAME, callId, sessionId, peer, 1_000L))
        assertNull(CallKeyNotes.noteEntry(CallerKeyJudge.Verdict.DENY_MISMATCH, callId, sessionId, peer, null))
    }

    private fun epoch(): Long = CallKeyStore.epochOf(local)
    private fun awaitingCount(): Int = (store().read(local) as? CallKeyStore.Read.Ok)?.account?.notes?.count { it.has("awaitKey") } ?: 0

    @Test fun aDenyWithoutAnOfferWaitsInPendingNotesAndIsWrittenWhenTheOfferIsSeen() {
        val cid = "c1".repeat(16)
        val sink = KeyedSink()
        CallKeyNotes.firstVerdictNote(store(), local, cid, sessionId, peer, null, epoch(), CallerKeyJudge.Verdict.DENY_MISMATCH, 1_000L, sink) { it() }
        assertEquals(0, sink.appendCalls)
        assertEquals(1, awaitingCount())
        val waiting = (store().read(local) as CallKeyStore.Read.Ok).account.notes.single { it.has("awaitKey") }
        assertEquals("$cid:$sessionId", waiting.getString("awaitKey"))
        CallKeyNotes.offerSeenNote(store(), local, cid, sessionId, 1_700_000_000_000L, 2_000L, epoch(), sink) { it() }
        assertEquals(1, sink.appendCalls)
        assertEquals(1_700_000_000_000L, sink.stored.values.single().getLong("ts"))
        assertEquals(0, awaitingCount())
    }

    /** A deny whose offer is not seen waits for that offer: no time stands in for it, however late the offer comes. */
    @Test fun aDenyWithoutAnOfferWaitsForItsOfferHoweverLateItComes() {
        val cid = "c2".repeat(16)
        val sink = KeyedSink()
        CallKeyNotes.firstVerdictNote(store(), local, cid, sessionId, peer, null, epoch(), CallerKeyJudge.Verdict.DENY_MISMATCH, 1_000L, sink) { it() }
        val late = 1_000L + 10 * 1_200_000L
        CallKeyNotes.offerSeenNote(store(), local, cid, sessionId, 1_700_000_000_000L, late, epoch(), sink) { it() }
        assertEquals(1, sink.appendCalls)
        assertEquals(0, awaitingCount())
        assertEquals(0, pendingCount())
    }

    @Test fun anOfferSeenBeforeTheVerdictIsUsedForIt() {
        val cid = "c4".repeat(16)
        val sink = KeyedSink()
        CallKeyNotes.offerSeenNote(store(), local, cid, sessionId, 1_700_000_000_000L, 2_000L, epoch(), sink) { it() }
        CallKeyNotes.firstVerdictNote(store(), local, cid, sessionId, peer, null, epoch(), CallerKeyJudge.Verdict.DENY_MISMATCH, 2_000L, sink) { it() }
        assertEquals(1, sink.appendCalls)
        assertEquals(1_700_000_000_000L, sink.stored.values.single().getLong("ts"))
        assertEquals(0, awaitingCount())
    }

    /** The awaiting entries (denies waiting for their offer) are capped at 32 per account: the oldest is evicted, the newest kept. */
    @Test fun anAwaitingEntryIsCappedAt32AndTheOldestIsEvicted() {
        val sink = KeyedSink()
        for (i in 0 until 33) {
            val cid = "%02x".format(i).repeat(16)
            CallKeyNotes.firstVerdictNote(store(), local, cid, sessionId, peer, null, epoch(), CallerKeyJudge.Verdict.DENY_MISMATCH, 1_000L, sink) { it() }
        }
        assertEquals(32, awaitingCount())
        val keys = (store().read(local) as CallKeyStore.Read.Ok).account.notes.map { it.getString("awaitKey") }
        assertFalse(keys.contains("${"%02x".format(0).repeat(16)}:$sessionId"))
        assertTrue(keys.contains("${"%02x".format(32).repeat(16)}:$sessionId"))
        assertEquals(0, sink.appendCalls)
    }

    /** The awaiting cap is separate: 32 awaiting entries do not evict the notes that already hold a createdAt, which keep their own cap of 50. */
    @Test fun notesWithACreatedAtKeepTheirOwnCapBesideAwaitingEntries() {
        val sink = FakeSink(isReady = false)
        for (i in 0 until 32) {
            CallKeyNotes.firstVerdictNote(store(), local, "%02x".format(i).repeat(16), sessionId, peer, null, epoch(), CallerKeyJudge.Verdict.DENY_MISMATCH, 1_000L, sink) { it() }
        }
        for (i in 0 until 50) {
            val cid = "%02x".format(100 + i).repeat(16)
            CallKeyNotes.firstVerdictNote(store(), local, cid, sessionId, peer, 1_000L + i, epoch(), CallerKeyJudge.Verdict.DENY_MISMATCH, 1_000L, sink) { it() }
        }
        assertEquals(32, awaitingCount())
        assertEquals(50, pendingCount() - awaitingCount())
    }

    @Test fun aReplayedJudgementAfterARestartLeavesOneEntry() {
        val cid = "c5".repeat(16)
        val sink = KeyedSink()
        CallKeyNotes.firstVerdictNote(store(), local, cid, sessionId, peer, 1_000L, epoch(), CallerKeyJudge.Verdict.DENY_MISMATCH, 1_000L, sink) { it() }
        assertEquals(1, sink.appendCalls)
        // A restart: a new store over the same directory replays the same judgement of the same offer.
        CallKeyNotes.firstVerdictNote(store(), local, cid, sessionId, peer, 1_000L, epoch(), CallerKeyJudge.Verdict.DENY_MISMATCH, 9_000L, sink) { it() }
        assertEquals(1, sink.appendCalls)
        assertEquals(1, sink.stored.size)
        assertEquals(0, pendingCount())
    }
}
