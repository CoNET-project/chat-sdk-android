package network.conet.chat.nativekey

import network.conet.chat.VoiceV4CallStage
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.io.File
import java.nio.file.Files
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger

/**
 * The busy-first cases: a call that arrives while another call of this device is in progress is silenced, not judged, and leaves one busy note.
 * The names are the same in both SDKs. The shell's busy answer is a stand-in here ([ShellSim] behind [NativeBusyGate.register]): the SDK keeps no
 * occupancy of its own, so the placement of a call is the shell's. Each test uses its own callIds, because the silenced-offer memory is process-wide.
 */
class BusyFirstTest {
    private val local = "0x" + "11".repeat(20)
    private val peer = "0x" + "AB".repeat(20)
    private val now = 5_000L
    private val far = 10_000_000_000L
    private lateinit var dir: File

    /** A history sink that keeps what it is given by sendId, counts the appends, and records the peer of each appended row. */
    private class KeyedSink(var ready: Boolean = true) : CallKeyNotes.Sink {
        val stored = LinkedHashMap<String, JSONObject>()
        val threads = HashSet<String>()
        var appendCalls = 0
        override fun ready(): Boolean = ready
        override fun append(entry: JSONObject, completion: (Boolean) -> Unit) {
            appendCalls++
            threads.add(entry.getString("peer"))
            stored.putIfAbsent(entry.getString("sendId"), entry)
            completion(true)
        }
    }

    /** The shell's side of the busy answer: the calls of this device in progress, and their state. */
    private class ShellSim {
        enum class State { RINGING, ANSWERED }
        private val lock = Any()
        private val calls = LinkedHashMap<Pair<String, String>, State>()

        fun ring(c: String, s: String) {
            synchronized(lock) { calls[c to s] = State.RINGING }
        }

        fun hangUp(c: String, s: String) {
            synchronized(lock) { calls.remove(c to s) }
        }

        fun isRinging(c: String, s: String): Boolean = synchronized(lock) { calls[c to s] == State.RINGING }

        /** The provider's answer: another call of this device is in progress, ringing or answered. */
        fun busyExcept(c: String, s: String): Boolean = synchronized(lock) {
            calls.any { (key, state) -> key != (c to s) && (state == State.RINGING || state == State.ANSWERED) }
        }

        /** The answer and the placement of this call in one step, so two offers that arrive together cannot both find the line free. */
        fun claimOrBusy(c: String, s: String): Boolean = synchronized(lock) {
            val busy = calls.keys.any { it != (c to s) }
            if (!busy) calls[c to s] = State.RINGING
            busy
        }
    }

    @Before fun setUp() {
        dir = Files.createTempDirectory("busy-first").toFile()
        NativeBusyGate.unregister()
    }

    @After fun tearDown() {
        NativeBusyGate.unregister()
    }

    private fun store() = CallKeyStore(dir)

    /** A 32-hex id, the form the call stage accepts. */
    private fun hex(n: Long): String = "%032x".format(n)

    private fun writeBusyNote(callId: String, sessionId: String, sink: KeyedSink, createdAt: Long?) {
        CallBusyNote.record(store(), local, callId, sessionId, peer, createdAt, now, CallKeyStore.epochOf(local), sink) { it() }
    }

    /** The silent action of the inbound path: the call is ended on the stage, then its busy note is written. */
    private fun silentAction(callId: String, sessionId: String, sink: KeyedSink, createdAt: Long? = null): () -> Unit = {
        VoiceV4CallStage.markEnded(callId, sessionId)
        writeBusyNote(callId, sessionId, sink, createdAt)
    }

    @Test fun busyFirst_sameCallerRedialAfterHangupRings() {
        val shell = ShellSim()
        NativeBusyGate.register { c, s -> shell.busyExcept(c, s) }
        var judged = 0
        var silent = 0
        val firstC = hex(0x1101)
        val firstS = hex(0x1102)
        val redialC = hex(0x1103)
        val redialS = hex(0x1104)
        // The caller's first call rings: the shell holds the line while it rings.
        val first = NativeBusyGate.routeOffer(local, firstC, firstS, silent = { silent++ }, judge = { judged++; shell.ring(firstC, firstS) })
        assertFalse("the first call is not silenced", first)
        // The caller hangs up; the shell releases the line.
        shell.hangUp(firstC, firstS)
        // The same caller redials at once with a new callId: it rings.
        val redial = NativeBusyGate.routeOffer(local, redialC, redialS, silent = { silent++ }, judge = { judged++ })
        assertFalse("the redial is not silenced", redial)
        assertEquals("both calls are judged", 2, judged)
        assertEquals("no call is silenced", 0, silent)
    }

    @Test fun busyFirst_sameCallerNewCallWhileRingingIsSilentBusy() {
        val shell = ShellSim()
        NativeBusyGate.register { c, s -> shell.busyExcept(c, s) }
        val sink = KeyedSink()
        var judged = 0
        val firstC = hex(0x1201)
        val firstS = hex(0x1202)
        val secondC = hex(0x1203)
        val secondS = hex(0x1204)
        VoiceV4CallStage.retain(firstC, firstS, far, local)
        VoiceV4CallStage.retain(secondC, secondS, far, local)
        val first = NativeBusyGate.routeOffer(local, firstC, firstS, silent = { }, judge = { judged++; shell.ring(firstC, firstS) })
        assertFalse("the first call is not silenced", first)
        // The same caller calls again with a new callId while the first call still rings.
        val second = NativeBusyGate.routeOffer(local, secondC, secondS, silent = silentAction(secondC, secondS, sink), judge = { judged++ })
        assertTrue("the second call is silenced", second)
        assertEquals("only the first call is judged", 1, judged)
        assertTrue("the first call still rings", shell.isRinging(firstC, firstS))
        assertTrue("the first call stays retained on the stage", VoiceV4CallStage.hasRetained(firstC, firstS, now))
        assertFalse("the silenced call is ended on the stage", VoiceV4CallStage.hasRetained(secondC, secondS, now))
        assertEquals("one busy note is written", 1, sink.stored.size)
    }

    @Test fun busyFirst_twoNearlySimultaneousOffersOneRingsOneBusy() {
        val shell = ShellSim()
        NativeBusyGate.register { c, s -> shell.claimOrBusy(c, s) }
        val judged = AtomicInteger()
        val silent = AtomicInteger()
        val answers = arrayOfNulls<Boolean>(2)
        val go = CountDownLatch(1)
        val threads = (0..1).map { i ->
            Thread {
                go.await(5, TimeUnit.SECONDS)
                answers[i] = NativeBusyGate.routeOffer(
                    local, hex(0x1301L + 2 * i), hex(0x1302L + 2 * i),
                    silent = { silent.incrementAndGet() }, judge = { judged.incrementAndGet() },
                )
            }
        }
        threads.forEach { it.start() }
        go.countDown()
        threads.forEach { it.join(10_000) }
        assertTrue("both offers were answered", answers.all { it != null })
        assertEquals("exactly one offer rings", 1, judged.get())
        assertEquals("exactly one offer is silenced", 1, silent.get())
    }

    @Test fun busyFirst_thirdCallRingsAfterFirstEnds() {
        val shell = ShellSim()
        NativeBusyGate.register { c, s -> shell.busyExcept(c, s) }
        val sink = KeyedSink()
        var judged = 0
        val firstC = hex(0x1401)
        val firstS = hex(0x1402)
        val secondC = hex(0x1403)
        val secondS = hex(0x1404)
        val thirdC = hex(0x1405)
        val thirdS = hex(0x1406)
        val first = NativeBusyGate.routeOffer(local, firstC, firstS, silent = { }, judge = { judged++; shell.ring(firstC, firstS) })
        assertFalse(first)
        val second = NativeBusyGate.routeOffer(local, secondC, secondS, silent = silentAction(secondC, secondS, sink), judge = { judged++ })
        assertTrue("the second call is silenced while the first rings", second)
        // The first call ends.
        shell.hangUp(firstC, firstS)
        val third = NativeBusyGate.routeOffer(local, thirdC, thirdS, silent = silentAction(thirdC, thirdS, sink), judge = { judged++ })
        assertFalse("the third call rings after the first has ended", third)
        assertEquals("the first and the third calls are judged, the second is not", 2, judged)
        assertEquals("only the second call wrote a busy note", 1, sink.stored.size)
        assertTrue("the busy note is the second call's", sink.stored.containsKey("phone:$secondS:busy"))
    }

    @Test fun busyFirst_ringingCountsWithoutCallScreen() {
        val shell = ShellSim()
        NativeBusyGate.register { c, s -> shell.busyExcept(c, s) }
        var judged = 0
        val firstC = hex(0x1501)
        val firstS = hex(0x1502)
        val secondC = hex(0x1503)
        val secondS = hex(0x1504)
        // The first call rings on the shell alone: no call screen is up and nothing is answered.
        val first = NativeBusyGate.routeOffer(local, firstC, firstS, silent = { }, judge = { judged++; shell.ring(firstC, firstS) })
        assertFalse(first)
        assertTrue("the first call is still ringing", shell.isRinging(firstC, firstS))
        val second = NativeBusyGate.routeOffer(local, secondC, secondS, silent = { }, judge = { judged++ })
        assertTrue("a ringing call with no call screen still makes the line busy", second)
        assertEquals("only the first call is judged", 1, judged)
    }

    @Test fun busyFirst_silentOfferSkipsKeyJudgementAndWritesNoMismatchNote() {
        NativeBusyGate.register { _, _ -> true }
        val sink = KeyedSink()
        var judged = 0
        val c = hex(0x1601)
        val s = hex(0x1602)
        val silenced = NativeBusyGate.routeOffer(local, c, s, silent = silentAction(c, s, sink), judge = { judged++ })
        assertTrue(silenced)
        assertEquals("the key judgement is not run", 0, judged)
        assertTrue("no keyjudge note is queued", sink.stored.keys.none { it.startsWith("keyjudge:") })
        assertTrue("no key-mismatch text is written", sink.stored.values.none { it.getString("body").contains(CallKeyNotes.KEY_MISMATCH) })
        assertEquals("only the busy note is written", 1, sink.stored.size)
    }

    @Test fun busyFirst_silentOfferWritesOneBusyRowAndCreatesMissingThread() {
        NativeBusyGate.register { _, _ -> true }
        // The history is not ready when the call is silenced: the note waits in the queue.
        val sink = KeyedSink(ready = false)
        val c = hex(0x1701)
        val s = hex(0x1702)
        val offerAt = 7_777L
        val silenced = NativeBusyGate.routeOffer(local, c, s, silent = silentAction(c, s, sink, offerAt), judge = { })
        assertTrue(silenced)
        assertTrue("nothing is written while the history is not ready", sink.stored.isEmpty())
        assertTrue("no thread exists before the note", sink.threads.isEmpty())
        sink.ready = true
        CallKeyNotes.drain(store(), local, now + 1, sink) { it() }
        assertEquals("exactly one busy row is appended", 1, sink.appendCalls)
        val sendId = "phone:$s:busy"
        val note = sink.stored[sendId] ?: error("the busy row is keyed by phone:<sessionId>:busy")
        val body = JSONObject(note.getString("body"))
        assertEquals(sendId, body.getString("sendId"))
        assertEquals("the row carries the offer's createdAt", offerAt, body.getLong("createdAt"))
        val record = body.getJSONObject("callRecord")
        assertEquals("busy", record.getString("status"))
        assertEquals("", record.getString("failReason"))
        assertEquals(offerAt, record.getLong("createdAt"))
        assertEquals("the missing thread is created for the peer", setOf(peer.lowercase()), sink.threads)
        // The same offer again: it is silent and writes no second row.
        NativeBusyGate.routeOffer(local, c, s, silent = silentAction(c, s, sink, offerAt), judge = { })
        CallKeyNotes.drain(store(), local, now + 2, sink) { it() }
        assertEquals("a redelivery writes no second row", 1, sink.appendCalls)
    }

    @Test fun busyFirst_redeliveredSilentOfferStaysSilentAfterFirstEnds() {
        val shell = ShellSim()
        NativeBusyGate.register { c, s -> shell.busyExcept(c, s) }
        val sink = KeyedSink()
        var judged = 0
        val firstC = hex(0x1801)
        val firstS = hex(0x1802)
        val silencedC = hex(0x1803)
        val silencedS = hex(0x1804)
        shell.ring(firstC, firstS)
        val silenced = NativeBusyGate.routeOffer(local, silencedC, silencedS, silent = silentAction(silencedC, silencedS, sink), judge = { judged++ })
        assertTrue(silenced)
        assertEquals("one busy note is written", 1, sink.stored.size)
        // The first call ends: the line is free again.
        shell.hangUp(firstC, firstS)
        // The same offer arrives again (another armor, the same callId and sessionId): it stays silent, is not judged, and writes no second note.
        val again = NativeBusyGate.routeOffer(local, silencedC, silencedS, silent = silentAction(silencedC, silencedS, sink), judge = { judged++ })
        assertTrue("the redelivery stays silent", again)
        assertEquals("the redelivery is not judged", 0, judged)
        assertEquals("the note is appended once", 1, sink.appendCalls)
    }

    @Test fun busyFirst_redeliveredSilentOfferKeepsOneBusyRow() {
        NativeBusyGate.register { _, _ -> true }
        // The history is not ready: two deliveries of the same silent offer (a redelivery, or the same offer on a second route) queue one note.
        val sink = KeyedSink(ready = false)
        val c = hex(0x1901)
        val s = hex(0x1902)
        var judged = 0
        assertTrue(NativeBusyGate.routeOffer(local, c, s, silent = silentAction(c, s, sink, 9_000L), judge = { judged++ }))
        assertTrue(NativeBusyGate.routeOffer(local, c, s, silent = silentAction(c, s, sink, 9_000L), judge = { judged++ }))
        sink.ready = true
        CallKeyNotes.drain(store(), local, now + 1, sink) { it() }
        assertEquals("the two deliveries write one busy row", 1, sink.appendCalls)
        // A delivery after the row is written writes no second row.
        assertTrue(NativeBusyGate.routeOffer(local, c, s, silent = silentAction(c, s, sink, 9_000L), judge = { judged++ }))
        CallKeyNotes.drain(store(), local, now + 2, sink) { it() }
        assertEquals("a later delivery writes no second row", 1, sink.appendCalls)
        assertEquals("the one row is the busy row of this call", setOf("phone:$s:busy"), sink.stored.keys)
        assertEquals("the offer is never judged", 0, judged)
    }
}
