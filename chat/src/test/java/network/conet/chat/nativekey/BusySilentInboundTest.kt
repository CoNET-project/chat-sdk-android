package network.conet.chat.nativekey

import network.conet.chat.BeamioConetChatModule
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.io.File
import java.nio.file.Files

/**
 * A busy device silences an incoming offer (contract G1, H1, I1): no key judgement, no mismatch note, one busy note, the page told it is silent. A
 * redelivery stays silent. The wiring of the two entries (the module's inbound path and the locked-screen path) is pinned by source guards, because
 * the inbound path needs a live Android context that a unit test does not have.
 */
class BusySilentInboundTest {
    private val local = "0x" + "11".repeat(20)
    private val peer = "0x" + "AB".repeat(20)
    private lateinit var dir: File

    /** A history sink that keeps what it is given, keyed by sendId, and counts the appends. */
    private class KeyedSink(var ready: Boolean = true) : CallKeyNotes.Sink {
        val stored = LinkedHashMap<String, JSONObject>()
        var appendCalls = 0
        override fun ready(): Boolean = ready
        override fun append(entry: JSONObject, completion: (Boolean) -> Unit) {
            appendCalls++
            stored.putIfAbsent(entry.getString("sendId"), entry)
            completion(true)
        }
    }

    @Before fun setUp() {
        dir = Files.createTempDirectory("callkeys-silent").toFile()
        NativeBusyGate.unregister()
    }

    @After fun tearDown() {
        NativeBusyGate.unregister()
    }

    private fun store() = CallKeyStore(dir)

    /** The silent action of the inbound path, as the module runs it: one busy note, through the same queue. */
    private fun silentAction(callId: String, sessionId: String, sink: KeyedSink): () -> Unit = {
        CallBusyNote.record(store(), local, callId, sessionId, peer, 5_000L, 5_000L, CallKeyStore.epochOf(local), sink) { it() }
    }

    @Test fun aSilencedOfferWritesOneBusyNoteAndIsNeverJudged() {
        NativeBusyGate.register { _, _ -> true }
        val sink = KeyedSink()
        var judged = 0
        val silenced = NativeBusyGate.routeOffer(local, "call-s-one", "sess-s-one", silent = silentAction("call-s-one", "sess-s-one", sink), judge = { judged++ })
        assertTrue(silenced)
        assertEquals("the key judgement is not run", 0, judged)
        assertEquals("exactly one note is written", 1, sink.stored.size)
        val note = sink.stored.values.single()
        assertEquals("phone:sess-s-one:busy", note.getString("sendId"))
        val rec = JSONObject(note.getString("body")).getJSONObject("callRecord")
        assertEquals("busy", rec.getString("status"))
        assertFalse("no key-mismatch note is written", note.getString("body").contains("key_mismatch"))
        assertFalse("no keyjudge note is written", sink.stored.keys.any { it.startsWith("keyjudge:") })
    }

    @Test fun aRedeliveredSilentOfferWritesNothingMore() {
        NativeBusyGate.register { _, _ -> true }
        val sink = KeyedSink()
        NativeBusyGate.routeOffer(local, "call-s-redo", "sess-s-redo", silent = silentAction("call-s-redo", "sess-s-redo", sink), judge = {})
        // The first call has ended; the same offer arrives again. It must not ring, and it must not write a second note.
        NativeBusyGate.register { _, _ -> false }
        var judged = 0
        val again = NativeBusyGate.routeOffer(local, "call-s-redo", "sess-s-redo", silent = silentAction("call-s-redo", "sess-s-redo", sink), judge = { judged++ })
        assertTrue(again)
        assertEquals(0, judged)
        assertEquals("one note in the history", 1, sink.stored.size)
        assertEquals("the note is appended once", 1, sink.appendCalls)
    }

    @Test fun anOfferWithNoBusyCallIsJudgedAndWritesNoBusyNote() {
        NativeBusyGate.register { _, _ -> false }
        val sink = KeyedSink()
        var judged = 0
        val silenced = NativeBusyGate.routeOffer(local, "call-s-free", "sess-s-free", silent = silentAction("call-s-free", "sess-s-free", sink), judge = { judged++ })
        assertFalse(silenced)
        assertEquals(1, judged)
        assertTrue("no busy note is written", sink.stored.isEmpty())
    }

    @Test fun aBusyNoteWaitsForTheHistoryThenIsWrittenOnce() {
        NativeBusyGate.register { _, _ -> true }
        val sink = KeyedSink(ready = false)
        NativeBusyGate.routeOffer(local, "call-s-wait", "sess-s-wait", silent = silentAction("call-s-wait", "sess-s-wait", sink), judge = {})
        assertTrue(sink.stored.isEmpty())
        sink.ready = true
        CallKeyNotes.drain(store(), local, 5_001L, sink) { it() }
        assertEquals(1, sink.stored.size)
    }

    @Test fun theSilentMarkIsOnlyOnASilencedOffer() {
        val silent = BeamioConetChatModule.inboundPayload("line-text", "0xfrom", "hash-1", "domain-1", silentBusy = true)
        assertTrue(silent.getBoolean("silentBusy"))
        assertEquals("line-text", silent.getString("line"))
        assertEquals("0xfrom", silent.getString("from"))
        assertEquals("hash-1", silent.getString("armorHash"))
        assertEquals("domain-1", silent.getString("viaDomain"))
        assertFalse(silent.getBoolean("plain"))
        val plain = BeamioConetChatModule.inboundPayload("line-text", "0xfrom", "hash-1", "domain-1")
        assertFalse("an ordinary offer carries no silentBusy key", plain.has("silentBusy"))
    }

    // ---- wiring guards: both entries ask the busy gate before the judgement ---------------------------------------------------

    private fun stripComments(src: String): String =
        src.replace(Regex("/\\*[\\s\\S]*?\\*/"), "").lines().joinToString("\n") { it.replace(Regex("//.*$"), "") }

    /** The text from [start] to the next member declaration at the same indentation. */
    private fun memberBody(src: String, start: String): String {
        val at = src.indexOf(start)
        assertTrue("$start exists", at >= 0)
        val ends = listOf("\n    fun ", "\n    internal fun ", "\n    private fun ", "\n    /**").map { src.indexOf(it, at + start.length) }.filter { it >= 0 }
        return src.substring(at, ends.minOrNull() ?: src.length)
    }

    /**
     * The silent route comes before the only judgement request of the body, and the silent path writes the busy note. With [pagePath], the silent
     * path also hands the offer to the page marked silentBusy; the locked-screen path returns Verified to the shell and does not reach the page.
     */
    private fun assertBusyFirst(body: String, what: String, pagePath: Boolean) {
        val route = body.indexOf("NativeBusyGate.routeOffer(")
        // The listen path asks the flow with request; the locked-screen path asks it with request or through gateVerified.
        val asks = if (pagePath) listOf("CallKeyJudgeFlow.shared.request(") else listOf("CallKeyJudgeFlow.shared.request(", "gateVerified(")
        val judge = asks.map { body.indexOf(it) }.filter { it >= 0 }.minOrNull() ?: -1
        assertTrue("$what routes through the busy gate", route >= 0)
        assertTrue("$what judges only after the gate", judge > route)
        assertTrue("$what writes the busy note on the silent path", body.indexOf("CallBusyNote.write(") in route until judge)
        if (pagePath) {
            assertTrue("$what marks the page silentBusy on the silent path", body.indexOf("deliverFrame(silentBusy = true)") in route until judge)
        }
    }

    @Test fun theInboundOfferPathRoutesThroughTheBusyGateBeforeTheJudgement() {
        val module = stripComments(File("src/main/java/network/conet/chat/BeamioConetChatModule.kt").readText(Charsets.UTF_8))
        assertBusyFirst(memberBody(module, "    private fun handleInbound("), "handleInbound", pagePath = true)
    }

    @Test fun theLockedScreenPathRoutesThroughTheBusyGateBeforeTheJudgement() {
        val decrypt = stripComments(File("src/main/java/network/conet/chat/nativekey/VoiceOfferDecrypt.kt").readText(Charsets.UTF_8))
        assertBusyFirst(memberBody(decrypt, "    fun decryptVerifiedV4Offer("), "decryptVerifiedV4Offer", pagePath = false)
    }
}
