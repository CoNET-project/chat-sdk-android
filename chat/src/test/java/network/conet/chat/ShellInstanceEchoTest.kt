package network.conet.chat

import android.content.Context
import android.content.ContextWrapper
import java.io.File
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Before
import org.junit.Test

class ShellInstanceEchoTest {
    private lateinit var context: Context
    private lateinit var dir: File

    private class TestContext(private val root: File) : ContextWrapper(null) {
        override fun getApplicationContext(): Context = this
        override fun getFilesDir(): File = root
        override fun getCacheDir(): File = root
    }

    @Before fun setUp() {
        dir = kotlin.io.path.createTempDirectory("shell-inst").toFile(); File(dir, "conet-chat").mkdirs()
        context = TestContext(dir); MainPoster.runner = { it.run() }
    }

    @After fun tearDown() { MainPoster.runner = null; dir.deleteRecursively() }

    @Test fun markOfReadsOnlyANonNegativeInteger() {
        assertEquals(41L, ShellInstanceEcho.markOf(JSONObject().put("shellInst", 41)))
        assertEquals(0L, ShellInstanceEcho.markOf(JSONObject().put("shellInst", 0L)))
        assertNull(ShellInstanceEcho.markOf(JSONObject()))
        assertNull(ShellInstanceEcho.markOf(JSONObject().put("shellInst", -1)))
        assertNull(ShellInstanceEcho.markOf(JSONObject().put("shellInst", "5")))
        assertNull(ShellInstanceEcho.markOf(JSONObject().put("shellInst", 1.5)))
        assertNull(ShellInstanceEcho.markOf(JSONObject().put("shellInst", JSONObject.NULL)))
    }

    private fun answerOf(cmd: JSONObject): JSONObject {
        val out = java.util.Collections.synchronizedList(mutableListOf<JSONObject>())
        BeamioConetChatModule.handleCommand(context, cmd) { out.add(it) }
        fun ackNow(): JSONObject? = synchronized(out) { out.mapNotNull { it.optJSONObject("event") }.lastOrNull { it.optString("type") == "ack" } }
        for (i in 0 until 60) { if (ackNow() != null) break; Thread.sleep(50) }
        return assertNotNull(ackNow()).let { ackNow()!! }
    }

    @Test fun aSendAnswerCarriesTheMarkOfItsOwnCommand() {
        val a = answerOf(JSONObject().put("type", "send").put("reqId", 7).put("shellInst", 41).put("to", JSONObject()).put("payload", "x"))
        assertEquals(7, a.getInt("reqId")); assertFalse(a.getBoolean("ok"))
        assertEquals(41L, a.getLong("shellInst"))
    }

    @Test fun aSendWithoutAMarkIsAnsweredWithoutOne() {
        val a = answerOf(JSONObject().put("type", "send").put("reqId", 8).put("to", JSONObject()).put("payload", "x"))
        assertFalse(a.has("shellInst"))
    }

    @Test fun aMarkOnAnotherCommandIsNotEchoed() {
        val a = answerOf(JSONObject().put("type", "walletStatus").put("reqId", 9).put("shellInst", 5))
        assertFalse(a.has("shellInst"))
    }

    @Test fun twoSendsWithTheSameRequestNumberEachKeepTheirOwnMark() {
        val a = answerOf(JSONObject().put("type", "send").put("reqId", 7).put("shellInst", 1).put("to", JSONObject()).put("payload", "x"))
        val b = answerOf(JSONObject().put("type", "send").put("reqId", 7).put("shellInst", 2).put("to", JSONObject()).put("payload", "x"))
        assertEquals(1L, a.getLong("shellInst")); assertEquals(2L, b.getLong("shellInst"))
    }
}
