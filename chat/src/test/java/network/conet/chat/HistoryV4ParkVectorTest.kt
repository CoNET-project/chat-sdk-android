package network.conet.chat

import network.conet.chat.localread.LocalPage
import network.conet.chat.localread.LocalViewport
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.security.MessageDigest

/**
 * Drives the two G1 page rows of `spec/gate-state-vectors.v4.json` (G1-NK-K23 historyOpenConversation, G1-NK-K24 historyLoadOlder) through
 * [HistoryWaitCore] (protocol item 4, ⑩ F5). v4 is v3 with only these two rows changed. Both files are read and pinned by sha256; the v3 test
 * (HistoryV3ParkVectorTest) is unchanged.
 *
 * The rows park SESSION with no payload read, as K13 and K14 do. A failed startFromStore ends them with history_read_failed (kind PAGE). iOS loads v1
 * and v2 only (sha-pinned), so v3 and v4 are not registered there.
 */
class HistoryV4ParkVectorTest {
    private val pinnedV4 = "ff6114e54b5e034b0a89a2c7d8ace2293b76e6c9ff106de7642032be2ab73283"
    private val pinnedV3 = "4b50ba5fd718a5a57f29156f6d00525617246fc4a36fd2b0c8ea44e226c70d1e"
    private val viewport = LocalViewport(widthPt = 320.0, heightPt = 640.0, orientation = "portrait", fontScale = 1.0, layoutVersion = 1)

    private class Owner {
        var store: HistoryStorePort? = null
    }

    /** A store whose page reads are counted; the page is never found ready, so the request waits for the prepare. */
    private class FakeStore : HistoryStorePort {
        var pageReads = 0

        override fun isReady(): Boolean = false

        override fun readLocalThenRestore(options: JSONObject?, completion: (BeamioConetChatHistoryStore.ReadOutcome) -> Unit) {
            completion(BeamioConetChatHistoryStore.ReadOutcome.NotReady)
        }

        override fun load(
            options: JSONObject?,
            emitBuffer: (peer: String, entries: List<BeamioConetChatHistoryStore.Entry>, isTail: Boolean) -> Unit,
            done: (BeamioConetChatHistoryStore.LoadOutcome) -> Unit,
        ) {
            done(BeamioConetChatHistoryStore.LoadOutcome.NOT_READY)
        }

        override fun openPage(convKey: String, vp: LocalViewport): LocalPage? {
            pageReads++
            return null
        }

        override fun olderPage(convKey: String, cursor: String, vp: LocalViewport): LocalPage? {
            pageReads++
            return null
        }
    }

    private class Reply {
        val calls = ArrayList<Triple<Boolean, Any?, String?>>()
        fun take(ok: Boolean, result: Any?, error: String?) {
            calls.add(Triple(ok, result, error))
        }
    }

    private class Harness {
        var current: Owner? = null
        val core = HistoryWaitCore<Owner>(
            post = { task -> task() },
            currentOwner = { current },
            isDestroyed = { false },
            storeOf = { it.store },
            warmOf = { null },
            emitRows = { _, _, _ -> },
            renderPage = { "page" },
        )
    }

    /** Reads a spec file, checks its pinned sha256, and returns its root object. */
    private fun specRoot(path: String, pinned: String): JSONObject {
        val bytes = File(path).readBytes()
        val digest = MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }
        assertEquals("$path is the pinned revision", pinned, digest)
        return JSONObject(String(bytes, Charsets.UTF_8))
    }

    private fun row(root: JSONObject, id: String): JSONObject {
        val cases: JSONArray = root.getJSONArray("cases")
        for (i in 0 until cases.length()) {
            val c = cases.getJSONObject(i)
            if (c.getString("id") == id) return c
        }
        throw AssertionError("row $id is not in the file")
    }

    private fun v4(): JSONObject = specRoot("../spec/gate-state-vectors.v4.json", pinnedV4)

    @Test
    fun v4IsThePinnedRevisionSupersedingV3AndItsTwoPageRowsSuspendOnTheSession() {
        val root = v4()
        assertEquals("gate-state-vectors.v3.json", root.getString("supersedes"))
        for ((id, command) in listOf("G1-NK-K23" to "historyOpenConversation", "G1-NK-K24" to "historyLoadOlder")) {
            val r = row(root, id)
            assertEquals(command, r.getString("command"))
            assertEquals("G1", r.getString("state"))
            val expect = r.getJSONObject("expect")
            assertEquals("SESSION", expect.getString("park"))
            assertEquals("session_established", expect.getString("until"))
            assertFalse("a v4 G1 page row carries no not_ready code", expect.has("code"))
            assertFalse("a parked page reads no payload", expect.getBoolean("payloadRead"))
            assertEquals("history_read_failed", expect.getString("onStartFromStoreFailed"))
        }
    }

    @Test
    fun v4DiffersFromV3OnlyInTheTwoPageRows() {
        val a = specRoot("../spec/gate-state-vectors.v3.json", pinnedV3)
        val b = v4()
        val ca = a.getJSONArray("cases")
        val cb = b.getJSONArray("cases")
        assertEquals(ca.length(), cb.length())
        val changed = ArrayList<String>()
        for (i in 0 until ca.length()) {
            if (ca.getJSONObject(i).toString() != cb.getJSONObject(i).toString()) changed.add(ca.getJSONObject(i).getString("id"))
        }
        assertEquals(listOf("G1-NK-K23", "G1-NK-K24"), changed)
        assertEquals(a.getJSONObject("counts").toString(), b.getJSONObject("counts").toString())
    }

    @Test
    fun v4RowG1K23ParksOnTheSessionWithoutReadingAndEndsWithTheRowsCode() {
        // G3 (PM ruling a): both endpoints check their parameters before they wait, so the empty payload {} gets bad_request there. The v4 vector has no
        // parameter validation; this test drives the core only and therefore reaches the SESSION park. See r6 section 3.
        val code = row(v4(), "G1-NK-K23").getJSONObject("expect").getString("onStartFromStoreFailed")
        val h = Harness()
        val reply = Reply()
        var reads = 0
        h.core.start("p", HistoryParkRegistry.Kind.PAGE, HistoryParkRegistry.Wait.SESSION, reply::take) { e ->
            h.core.servePage(e, HistoryParkRegistry.Wait.SESSION) { s -> reads++; s.openPage("conv", viewport) }
        }
        assertEquals(1, h.core.registry.size())
        assertEquals("a parked page reads nothing before the session", 0, reads)
        h.core.onStartFromStoreFailed()
        assertEquals(0, h.core.registry.size())
        assertEquals(listOf(Triple(false, null, code)), reply.calls)
    }

    @Test
    fun v4RowG1K24ParksOnTheSessionWithoutReadingAndEndsWithTheRowsCode() {
        // G3 (PM ruling a): both endpoints check their parameters before they wait, so the empty payload {} gets bad_request there. The v4 vector has no
        // parameter validation; this test drives the core only and therefore reaches the SESSION park. See r6 section 3.
        val code = row(v4(), "G1-NK-K24").getJSONObject("expect").getString("onStartFromStoreFailed")
        val h = Harness()
        val reply = Reply()
        var reads = 0
        h.core.start("p", HistoryParkRegistry.Kind.PAGE, HistoryParkRegistry.Wait.SESSION, reply::take) { e ->
            h.core.servePage(e, HistoryParkRegistry.Wait.SESSION) { s -> reads++; s.olderPage("conv", "cursor", viewport) }
        }
        assertEquals(1, h.core.registry.size())
        assertEquals(0, reads)
        h.core.onStartFromStoreFailed()
        assertEquals(listOf(Triple(false, null, code)), reply.calls)
    }

    @Test
    fun v4RowG1K23AfterTheSessionIsEstablishedReadsTheStoreOnceAndWaitsForItsPrepare() {
        val h = Harness()
        val store = FakeStore()
        val owner = Owner().apply { this.store = store }
        val reply = Reply()
        h.core.start("p", HistoryParkRegistry.Kind.PAGE, HistoryParkRegistry.Wait.SESSION, reply::take) { e ->
            h.core.servePage(e, HistoryParkRegistry.Wait.SESSION) { s -> s.openPage("conv", viewport) }
        }
        h.current = owner
        h.core.adopt(owner)
        assertEquals("the store is not prepared: the request waits for its prepare", 1, h.core.registry.size())
        assertEquals("the store was read once, to find it not ready", 1, store.pageReads)
        assertTrue(reply.calls.isEmpty())
    }
}
