package network.conet.chat

import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

class ShellInstanceEchoTest {
    private var now = 1_000L

    @Before fun setUp() { ShellInstanceEcho.resetForTest(); ShellInstanceEcho.clock = { now } }
    @After fun tearDown() { ShellInstanceEcho.resetForTest(); ShellInstanceEcho.clock = { System.currentTimeMillis() } }

    private fun cmd(reqId: Int, inst: Any?) = JSONObject().put("type", "send").put("reqId", reqId).also { if (inst != null) it.put("shellInst", inst) }
    private fun ack(reqId: Int) = JSONObject().put("type", "ack").put("reqId", reqId).put("ok", true)

    @Test fun ackCarriesTheMarkOfItsCommand() {
        ShellInstanceEcho.register(cmd(7, 41)); val a = ack(7); ShellInstanceEcho.stamp(a)
        assertEquals(41L, a.getLong("shellInst"))
    }

    @Test fun commandWithoutMarkLeavesAckUnchanged() {
        ShellInstanceEcho.register(cmd(7, null)); val a = ack(7); ShellInstanceEcho.stamp(a)
        assertFalse(a.has("shellInst"))
    }

    @Test fun nonNumericMarkOrMissingReqIdRegistersNothing() {
        ShellInstanceEcho.register(cmd(7, "x")); ShellInstanceEcho.register(JSONObject().put("type", "send").put("shellInst", 5))
        val a = ack(7); ShellInstanceEcho.stamp(a); assertFalse(a.has("shellInst"))
    }

    @Test fun sameRequestIdMarksAreAnsweredInArrivalOrderAndEachOnce() {
        ShellInstanceEcho.register(cmd(7, 1)); ShellInstanceEcho.register(cmd(7, 2))
        val a1 = ack(7); ShellInstanceEcho.stamp(a1); val a2 = ack(7); ShellInstanceEcho.stamp(a2); val a3 = ack(7); ShellInstanceEcho.stamp(a3)
        assertEquals(1L, a1.getLong("shellInst")); assertEquals(2L, a2.getLong("shellInst")); assertFalse(a3.has("shellInst"))
    }

    @Test fun otherRequestIdIsNotTouched() {
        ShellInstanceEcho.register(cmd(7, 1)); val a = ack(8); ShellInstanceEcho.stamp(a)
        assertFalse(a.has("shellInst"))
    }

    @Test fun staleMarkExpiresSoItCannotMislabelALaterAck() {
        ShellInstanceEcho.register(cmd(7, 1)); now += ShellInstanceEcho.HOLD_MS + 1; ShellInstanceEcho.register(cmd(7, 2))
        val a = ack(7); ShellInstanceEcho.stamp(a); assertEquals(2L, a.getLong("shellInst"))
    }

    @Test fun onlyAcksAreStampedAndAMarkAlreadyThereIsKept() {
        ShellInstanceEcho.register(cmd(7, 1))
        val ev = JSONObject().put("type", "event:status").put("reqId", 7); ShellInstanceEcho.stamp(ev); assertFalse(ev.has("shellInst"))
        val pre = ack(7).put("shellInst", 99); ShellInstanceEcho.stamp(pre); assertEquals(99L, pre.getLong("shellInst"))
        assertTrue(ack(7).also { ShellInstanceEcho.stamp(it) }.has("shellInst"))
    }
}
