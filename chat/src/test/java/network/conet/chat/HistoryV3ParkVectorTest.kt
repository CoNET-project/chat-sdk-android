package network.conet.chat

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.security.MessageDigest

/**
 * Drives the two G1 history rows of `spec/gate-state-vectors.v3.json` (G1-NK-K13 historyRead, G1-NK-K14 historyLoad) through [HistoryWaitCore],
 * the seam the module uses (protocol item 4, commit 8). The file is read and pinned by its sha256, so v3 is not an unverified file.
 *
 * Table r3 (J71): with no session the request waits SESSION and reads nothing; the session being established ends the wait with a re-read; a
 * failed startFromStore ends it with the row's `onStartFromStoreFailed` code. The gate function (NoKeyGate) is not involved here. The module-level
 * override that routes these commands to a wait is routeHistoryWait; its source guards are in HistoryWarmWiringTest.
 */
class HistoryV3ParkVectorTest {
    private val pinnedSha = "4b50ba5fd718a5a57f29156f6d00525617246fc4a36fd2b0c8ea44e226c70d1e"

    private class Owner {
        var destroyed = false
        var store: HistoryStorePort? = null
        var warm: HistoryStorePort? = null
    }

    /** A store whose reads are counted, so a test can show that a parked SESSION request reads nothing. */
    private class FakeStore : HistoryStorePort {
        var ready = false
        var read: BeamioConetChatHistoryStore.ReadOutcome = BeamioConetChatHistoryStore.ReadOutcome.NotReady
        var readCalls = 0
        var load: BeamioConetChatHistoryStore.LoadOutcome = BeamioConetChatHistoryStore.LoadOutcome.ACCEPTED

        override fun isReady(): Boolean = ready

        override fun readLocalThenRestore(options: JSONObject?, completion: (BeamioConetChatHistoryStore.ReadOutcome) -> Unit) {
            readCalls++
            completion(read)
        }

        override fun load(
            options: JSONObject?,
            emitBuffer: (peer: String, entries: List<BeamioConetChatHistoryStore.Entry>, isTail: Boolean) -> Unit,
            done: (BeamioConetChatHistoryStore.LoadOutcome) -> Unit,
        ) {
            emitBuffer("peer", emptyList(), true)
            done(load)
        }

        override fun openPage(convKey: String, vp: network.conet.chat.localread.LocalViewport) = null

        override fun olderPage(convKey: String, cursor: String, vp: network.conet.chat.localread.LocalViewport) = null
    }

    private class Reply {
        val calls = ArrayList<Triple<Boolean, Any?, String?>>()
        fun take(ok: Boolean, result: Any?, error: String?) {
            calls.add(Triple(ok, result, error))
        }
    }

    private class Harness {
        var current: Owner? = null
        val rows = ArrayList<String>()
        val core = HistoryWaitCore<Owner>(
            post = { task -> task() },
            currentOwner = { current },
            isDestroyed = { it.destroyed },
            storeOf = { it.store },
            warmOf = { it.warm },
            emitRows = { peer, entries, _ -> rows.add("$peer:${entries.size}") },
            renderPage = { page -> "page:${page.items.size}" },
        )

        fun read(reply: Reply, hint: HistoryParkRegistry.Wait) {
            core.start("r", HistoryParkRegistry.Kind.READ, hint, reply::take) { e -> core.serveRead(e, null, hint) }
        }

        fun load(reply: Reply, hint: HistoryParkRegistry.Wait) {
            core.start("l", HistoryParkRegistry.Kind.LOAD, hint, reply::take) { e -> core.serveLoad(e, null, hint) }
        }
    }

    private fun entry() = BeamioConetChatHistoryStore.Entry(seq = 1, ts = 1L, peer = "p", dir = "in", sendId = "s", body = "b")

    /** Reads the v3 file, checks its pinned sha256, and returns the row with [id]. */
    private fun v3Row(id: String): JSONObject {
        val bytes = File("../spec/gate-state-vectors.v3.json").readBytes()
        val digest = MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }
        assertEquals("gate-state-vectors.v3.json is the pinned revision", pinnedSha, digest)
        val root = JSONObject(String(bytes, Charsets.UTF_8))
        assertEquals("gate-state-vectors.v2.json", root.getString("supersedes"))
        val cases: JSONArray = root.getJSONArray("cases")
        for (i in 0 until cases.length()) {
            val c = cases.getJSONObject(i)
            if (c.getString("id") == id) return c
        }
        throw AssertionError("row $id is not in gate-state-vectors.v3.json")
    }

    @Test
    fun v3FileIsThePinnedRevisionAndItsTwoG1HistoryRowsSuspendOnTheSession() {
        for ((id, command) in listOf("G1-NK-K13" to "historyRead", "G1-NK-K14" to "historyLoad")) {
            val row = v3Row(id)
            assertEquals(command, row.getString("command"))
            assertEquals("G1", row.getString("state"))
            val expect = row.getJSONObject("expect")
            assertEquals("SESSION", expect.getString("park"))
            assertEquals("session_established", expect.getString("until"))
            assertFalse("a v3 G1 history row carries no not_ready code", expect.has("code"))
            assertFalse("a parked read reads no payload", expect.getBoolean("payloadRead"))
        }
        assertEquals("history_read_failed", v3Row("G1-NK-K13").getJSONObject("expect").getString("onStartFromStoreFailed"))
        assertEquals("history_load_incomplete", v3Row("G1-NK-K14").getJSONObject("expect").getString("onStartFromStoreFailed"))
    }

    @Test
    fun v3RowG1K13HistoryReadWaitsForTheSessionAndAnswersAfterItIsEstablished() {
        val expect = v3Row("G1-NK-K13").getJSONObject("expect")
        assertEquals("SESSION", expect.getString("park"))
        val h = Harness()
        val store = FakeStore()
        val reply = Reply()
        // no session yet: the request waits SESSION and reads nothing
        h.read(reply, HistoryParkRegistry.Wait.SESSION)
        assertEquals(1, h.core.registry.size())
        assertTrue(reply.calls.isEmpty())
        assertEquals("a parked SESSION read reads no payload", 0, store.readCalls)
        // the session is established: the wait is served again; the store is not yet prepared, so it waits for the prepare
        val owner = Owner().apply { this.store = store }
        h.current = owner
        h.core.adopt(owner)
        assertEquals(1, h.core.registry.size())
        assertTrue(reply.calls.isEmpty())
        // the prepare completes and the store reads: the request is answered once with its rows
        store.ready = true
        store.read = BeamioConetChatHistoryStore.ReadOutcome.Available(listOf(entry()))
        h.core.onPrepared(owner, true)
        assertEquals(0, h.core.registry.size())
        assertEquals(1, reply.calls.size)
        assertTrue(reply.calls[0].first)
        assertEquals(1, (reply.calls[0].second as JSONArray).length())
        assertEquals(1, store.readCalls)
    }

    @Test
    fun v3RowG1K13FailedStartFromStoreEndsTheWaitWithTheRowsCode() {
        val code = v3Row("G1-NK-K13").getJSONObject("expect").getString("onStartFromStoreFailed")
        val h = Harness()
        val reply = Reply()
        h.read(reply, HistoryParkRegistry.Wait.SESSION)
        assertEquals(1, h.core.registry.size())
        h.core.onStartFromStoreFailed()
        assertEquals(0, h.core.registry.size())
        assertEquals(1, reply.calls.size)
        assertFalse(reply.calls[0].first)
        assertEquals(code, reply.calls[0].third)
    }

    @Test
    fun v3RowG1K14HistoryLoadWaitsForTheSessionAndAnswersNullAfterItIsEstablished() {
        val expect = v3Row("G1-NK-K14").getJSONObject("expect")
        assertEquals("SESSION", expect.getString("park"))
        val h = Harness()
        val store = FakeStore()
        val reply = Reply()
        h.load(reply, HistoryParkRegistry.Wait.SESSION)
        assertEquals(1, h.core.registry.size())
        assertTrue(reply.calls.isEmpty())
        val owner = Owner().apply { this.store = store }
        h.current = owner
        h.core.adopt(owner)
        assertEquals(1, h.core.registry.size())
        // a prepared store completes the load: ok with a null result; the rows arrive as historyBuffer events
        store.ready = true
        h.core.onPrepared(owner, true)
        assertEquals(0, h.core.registry.size())
        assertEquals(1, reply.calls.size)
        assertTrue(reply.calls[0].first)
        assertEquals(JSONObject.NULL, reply.calls[0].second)
        assertTrue("the buffer event was emitted", h.rows.isNotEmpty())
    }

    @Test
    fun v3RowG1K14FailedStartFromStoreEndsTheWaitWithTheRowsCode() {
        val code = v3Row("G1-NK-K14").getJSONObject("expect").getString("onStartFromStoreFailed")
        val h = Harness()
        val reply = Reply()
        h.load(reply, HistoryParkRegistry.Wait.SESSION)
        assertEquals(1, h.core.registry.size())
        h.core.onStartFromStoreFailed()
        assertEquals(0, h.core.registry.size())
        assertEquals(1, reply.calls.size)
        assertFalse(reply.calls[0].first)
        assertEquals(code, reply.calls[0].third)
    }
}
