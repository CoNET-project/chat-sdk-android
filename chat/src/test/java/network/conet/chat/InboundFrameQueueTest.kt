package network.conet.chat

import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.FutureTask
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit

/**
 * The encrypted frames of a listen are decrypted apart from the thread that reads the stream: in order, one at a time, none lost when the queue is
 * full, and none delivered after the listen, its session or its owner changed. The source guards at the end cover the wiring in the listen session,
 * which needs an Android Context.
 */
class InboundFrameQueueTest {
    private companion object {
        const val WAIT_S = 10L
    }

    /** Stands in for the main thread: the posted deliveries run when [drainMain] is called. */
    private val main = LinkedBlockingQueue<() -> Unit>()
    @Volatile private var alive = true
    private val release = CountDownLatch(1)
    private val queues = ArrayList<InboundFrameQueue>()

    private fun queue(capacity: Int = 64) = InboundFrameQueue({ alive }, { main.add(it) }, capacity).also { queues += it }

    /** Runs [count] posted deliveries, waiting for each. */
    private fun drainMain(count: Int) = repeat(count) {
        val delivery = main.poll(WAIT_S, TimeUnit.SECONDS) ?: throw AssertionError("delivery ${it + 1} of $count was not posted")
        delivery()
    }

    private fun hold() { assertTrue("the held decrypt was released", release.await(WAIT_S * 2, TimeUnit.SECONDS)) }

    /** The read thread: [block] on a thread of its own, with its answer. */
    private fun <T> onReadThread(block: () -> T): FutureTask<T> = FutureTask(block).also { Thread(it).apply { isDaemon = true; start() } }

    private fun assertEnds(thread: Thread) {
        thread.join(TimeUnit.SECONDS.toMillis(WAIT_S))
        assertFalse("the decrypting thread ends", thread.isAlive)
    }

    @After
    fun endTheThreads() {
        release.countDown()
        queues.forEach { it.close() }
    }

    @Test
    fun framesAreDeliveredInArrivalOrderFromOneThread() {
        val q = queue()
        val threads = CopyOnWriteArrayList<Thread>()
        val delivered = ArrayList<Int>()
        repeat(50) { n -> assertTrue(q.submit({ threads += Thread.currentThread(); n }) { delivered += it }) }
        drainMain(50)
        assertEquals((0 until 50).toList(), delivered)
        assertEquals(1, threads.toSet().size)
    }

    @Test
    fun aSlowDecryptDoesNotHoldTheReadThread() {
        val q = queue()
        val delivered = ArrayList<String>()
        val started = CountDownLatch(1)
        val read = onReadThread {
            q.submit({ started.countDown(); hold(); "first" }) { delivered += it }
            q.submit({ "second" }) { delivered += it }
            "a heartbeat"
        }
        assertEquals("the read goes on while a decrypt runs", "a heartbeat", runCatching { read.get(5, TimeUnit.SECONDS) }.getOrNull())
        assertTrue(started.await(WAIT_S, TimeUnit.SECONDS))
        assertTrue("nothing is delivered before its decrypt ended", main.isEmpty())
        release.countDown()
        drainMain(2)
        assertEquals(listOf("first", "second"), delivered)
    }

    @Test
    fun aFullQueueHoldsTheReadThreadAndLosesNothing() {
        val q = queue(capacity = 2)
        val delivered = ArrayList<Int>()
        val started = CountDownLatch(1)
        q.submit({ started.countDown(); hold(); 0 }) { delivered += it }
        assertTrue(started.await(WAIT_S, TimeUnit.SECONDS))
        val filled = CountDownLatch(2)
        val read = onReadThread { (1..6).map { n -> q.submit({ n }) { delivered += it }.also { filled.countDown() } } }
        assertTrue(filled.await(WAIT_S, TimeUnit.SECONDS))
        assertFalse("the third waits for room", runCatching { read.get(600, TimeUnit.MILLISECONDS) }.isSuccess)
        release.countDown()
        assertEquals(List(6) { true }, read.get(WAIT_S, TimeUnit.SECONDS))
        drainMain(7)
        assertEquals((0..6).toList(), delivered)
    }

    /** A pause, a stop and a new start close the queue; an owner change alone is noticed as well. */
    @Test
    fun aWaitingReadThreadIsReleasedWhenTheListenEnds() {
        for (end in listOf<(InboundFrameQueue) -> Unit>({ it.close() }, { alive = false })) {
            alive = true
            val q = queue(capacity = 1)
            val started = CountDownLatch(1)
            q.submit({ started.countDown(); hold() }) { }
            assertTrue(started.await(WAIT_S, TimeUnit.SECONDS))
            assertTrue(q.submit({ }) { })
            val read = onReadThread { q.submit({ }) { } }
            assertFalse(runCatching { read.get(300, TimeUnit.MILLISECONDS) }.isSuccess)
            end(q)
            assertFalse("the frame was not taken", read.get(5, TimeUnit.SECONDS))
        }
    }

    @Test
    fun aFrameOfAnEndedListenIsNeitherDecryptedNorDelivered() {
        val q = queue()
        val delivered = ArrayList<String>()
        val decrypted = CopyOnWriteArrayList<String>()
        val started = CountDownLatch(1)
        var worker: Thread? = null

        // Ended during a decrypt: its result is dropped, and the frame behind it is not decrypted.
        q.submit({ worker = Thread.currentThread(); started.countDown(); hold(); "during" }) { delivered += it }
        q.submit({ decrypted += "behind"; "behind" }) { delivered += it }
        assertTrue(started.await(WAIT_S, TimeUnit.SECONDS))
        alive = false
        release.countDown()
        assertFalse("a later frame is not taken", q.submit({ "late" }) { delivered += it })
        q.close()
        assertEnds(worker!!)
        assertTrue(main.isEmpty())
        assertTrue(decrypted.isEmpty())

        // Ended between the decrypt and the main thread.
        alive = true
        queue().submit({ "posted" }) { delivered += it }
        val delivery = main.poll(WAIT_S, TimeUnit.SECONDS)!!
        alive = false
        delivery()
        assertTrue(delivered.isEmpty())
    }

    @Test
    fun aCloseDropsTheWaitingFramesAndEndsTheThread() {
        val q = queue()
        val decrypted = CopyOnWriteArrayList<Int>()
        val started = CountDownLatch(1)
        var worker: Thread? = null
        q.submit({ worker = Thread.currentThread(); started.countDown(); hold() }) { }
        repeat(5) { n -> q.submit({ decrypted += n }) { } }
        assertTrue(started.await(WAIT_S, TimeUnit.SECONDS))
        q.close()
        release.countDown()
        assertEnds(worker!!)
        assertTrue(decrypted.isEmpty())
        assertTrue("the decrypt that was running is not delivered", main.isEmpty())
        assertFalse(q.submit({ }) { })

        val idle = queue()
        idle.submit({ worker = Thread.currentThread() }) { }
        drainMain(1)
        idle.close()
        assertEnds(worker!!)
    }

    // ---- wiring ----

    private val listen = File("src/main/java/network/conet/chat/BeamioConetChatListenSession.kt").readText(Charsets.UTF_8)

    @Test
    fun theReadThreadHandsEveryEncryptedFrameToTheQueue() {
        val body = listen.substringAfter("private fun handleSsePayload(").substringBefore("private var lastDecryptRestartMs")
        assertTrue(body.contains("inbound.submit({ decryptOutcome(app, session, armored) })"))
        assertTrue("a failed decrypt still reopens the listen", body.contains("onFailure = { restartAfterDecryptFailure() }"))
        assertFalse("no decrypt on the read thread", body.contains("decryptArmor(") || body.contains("NativeWallet"))
        assertTrue("the handshake and the heartbeat are answered before", body.indexOf("\"heartbeat\"") < body.indexOf("inbound.submit("))
    }

    @Test
    fun theQueueBelongsToOneGenerationSessionAndOwner() {
        val start = listen.substringAfter("    fun start(\n").substringBefore("\n    fun stop()")
        assertTrue(
            start.contains("stillAlive(gen) && !session.destroyed && AccountPointerEvents.owns(session.eoa, session.walletGeneration)"),
        )
        for (name in listOf("pause", "stop")) {
            assertTrue(name, listen.substringAfter("    fun $name() {").substringBefore("\n    }\n").contains("closeInboundFrames()"))
        }
        assertTrue("a new start closes the queue before it", start.contains("closeInboundFrames()"))
        assertTrue("the end of the listen loop closes its own", start.substringAfter("} finally {").contains("inbound.close()"))
    }
}
