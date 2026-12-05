package network.conet.chat

import network.conet.chat.nativekey.StaleSession
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.util.concurrent.CountDownLatch
import java.util.concurrent.atomic.AtomicInteger

/**
 * G5 concurrency tests for the listen start path (G1, G2, G3). Model plus wiring guard.
 *
 * The model tests run the production pure gates ([ListenGate], [StaleSession]) with real threads against stand-in locks and stand-in state.
 * They show the gate's logic under interleavings. They do not run the module: the module needs an Android Context at start, and this module has
 * no Robolectric. That the module takes its lock around the owned-branch and foreground check-then-act, and that openSse installs its stream
 * handle only under the lock, is checked by the source guards at the end of this file, not by the model tests.
 */
class ListenConcurrencyGateTest {
    private val module = stripComments(File("src/main/java/network/conet/chat/BeamioConetChatModule.kt").readText(Charsets.UTF_8))
    private val listenSrc = stripComments(File("src/main/java/network/conet/chat/BeamioConetChatListenSession.kt").readText(Charsets.UTF_8))

    private fun stripComments(src: String): String =
        src.replace(Regex("/\\*[\\s\\S]*?\\*/"), "").lines().joinToString("\n") { it.replace(Regex("//.*$"), "") }

    /** The text of the module function [name], from its declaration to the next member at the same indentation (as PendingStartGuardTest). */
    private fun fn(name: String): String {
        val start = Regex("\\n    (?:private |internal )?fun $name\\(").find(module)?.range?.first
            ?: error("$name is not declared")
        val next = Regex("\\n    [A-Za-z@/}]").find(module, start + 1)?.range?.first ?: module.length
        return module.substring(start, next)
    }

    private fun openSseBody(): String {
        val s = listenSrc.indexOf("private fun openSse(")
        val e = listenSrc.indexOf("private fun handleSsePayload(", s)
        assertTrue("openSse is declared", s >= 0 && e > s)
        return listenSrc.substring(s, e)
    }

    @Test
    fun theLivenessRuleAdmitsOnlyTheCurrentRunningUnpausedGeneration() {
        assertTrue(ListenGate.alive(running = true, generation = 2, gen = 2, paused = false))
        assertFalse(ListenGate.alive(running = true, generation = 3, gen = 2, paused = false))
        assertFalse(ListenGate.alive(running = false, generation = 2, gen = 2, paused = false))
        assertFalse(ListenGate.alive(running = true, generation = 2, gen = 2, paused = true))
    }

    /** Stand-in for one listen session's stream slot: ListenGate under a stand-in lock, with the same start-then-install order. */
    private class SlotModel {
        val lock = Any()
        var running = false
        var paused = false
        var generation = 0
        var sseHandle: Any? = null

        fun start(): Int = synchronized(lock) {
            generation += 1
            running = true
            paused = false
            sseHandle = null
            generation
        }

        fun install(gen: Int, handle: Any): Boolean = synchronized(lock) {
            if (ListenGate.alive(running, generation, gen, paused)) {
                sseHandle = handle
                true
            } else {
                false
            }
        }
    }

    @Test
    fun aLateInstallFromAnOlderGenerationNeverReplacesTheNewerHandle() {
        repeat(2_000) {
            val m = SlotModel()
            val oldGen = m.start()
            val oldHandle = Any()
            val newHandle = Any()
            val go = CountDownLatch(1)
            val restart = Thread {
                go.await()
                val g = m.start()
                m.install(g, newHandle)
            }
            val late = Thread {
                go.await()
                m.install(oldGen, oldHandle)
            }
            restart.start()
            late.start()
            go.countDown()
            restart.join()
            late.join()
            assertTrue("the newer generation's handle is the one installed", m.sseHandle === newHandle)
        }
    }

    /** Stand-in for the module's session pointer and wallet owner, guarded by one stand-in lock. Session "A" is stale: the wallet is "B". */
    private class SessionModel {
        val lock = Any()
        var session: String? = "A"
        var owner: String = "B"
        var voiceClears = 0

        fun clearStale(): StaleSession.Verdict = synchronized(lock) {
            val verdict = StaleSession.verdict(stillCurrent = session == "A", owns = owner == "A")
            if (verdict == StaleSession.Verdict.CLEAR) {
                voiceClears += 1
                session = null
            }
            verdict
        }

        fun install() {
            synchronized(lock) {
                session = "B"
                owner = "B"
            }
        }
    }

    @Test
    fun aStaleClearNeverDropsTheSessionInstalledByTheNewAccount() {
        repeat(2_000) {
            val m = SessionModel()
            val go = CountDownLatch(1)
            val verdict = arrayOfNulls<StaleSession.Verdict>(1)
            val clearer = Thread {
                go.await()
                verdict[0] = m.clearStale()
            }
            val installer = Thread {
                go.await()
                m.install()
            }
            clearer.start()
            installer.start()
            go.countDown()
            clearer.join()
            installer.join()
            assertEquals("the new account's session survives the stale clear", "B", m.session)
            assertEquals(
                "the voice state is cleared only on a CLEAR verdict",
                if (verdict[0] == StaleSession.Verdict.CLEAR) 1 else 0,
                m.voiceClears,
            )
        }
    }

    /** Stand-in for the owned branch: the check (is the listen running?) and the act (start it) under one stand-in lock. */
    private class OwnedBranchModel {
        val lock = Any()
        var running = false
        val starts = AtomicInteger(0)

        fun owned() {
            synchronized(lock) {
                if (!running) {
                    running = true
                    starts.incrementAndGet()
                }
            }
        }
    }

    @Test
    fun concurrentOwnedBranchCallsStartTheListenOnce() {
        repeat(500) {
            val m = OwnedBranchModel()
            val threads = (1..8).map { Thread { m.owned() } }
            threads.forEach { it.start() }
            threads.forEach { it.join() }
            assertEquals(1, m.starts.get())
        }
    }

    @Test
    fun theOwnedBranchChecksAndActsUnderTheModuleLock() {
        val sfi = fn("startFromStoreInner")
        val owned = sfi.indexOf("if (listen.isRunning() && !listenConnected)")
        val lockAt = sfi.lastIndexOf("synchronized(lock)", owned)
        assertTrue("the owned branch takes the module lock before its check", owned > 0 && lockAt >= 0)
        assertTrue("the owner check is inside that lock", sfi.indexOf("if (sessionOwnsWallet(existing))") > lockAt)
        assertTrue("the resume act is inside that lock", sfi.indexOf("listen.resume(ctx, existing") > lockAt)
    }

    @Test
    fun theForegroundCheckAndActUnderTheModuleLock() {
        val fg = fn("appForeground")
        val lockAt = fg.indexOf("synchronized(lock)")
        assertTrue("appForeground takes the module lock", lockAt >= 0)
        assertTrue("the owner check is inside that lock", fg.indexOf("if (!sessionOwnsWallet(s))") > lockAt)
        assertTrue("the resume act is inside that lock", fg.indexOf("listen.resume(ctx, s") > lockAt)
        assertTrue("the retry act is inside that lock", fg.indexOf("listen.retryNow()") > lockAt)
    }

    @Test
    fun openSseInstallsItsHandleOnlyWhileItsGenerationIsAliveUnderTheLock() {
        val o = openSseBody()
        val install = o.indexOf("sseHandle = handle")
        val lockAt = o.lastIndexOf("synchronized(lock)", install)
        assertTrue("the handle is installed under the lock", install > 0 && lockAt >= 0)
        assertTrue("liveness is checked under the same lock before the install", o.substring(lockAt, install).contains("stillAlive(gen)"))
        assertTrue("an uninstalled handle is cancelled before the open wait", o.indexOf("handle.cancel()") < o.indexOf("openLatch.await"))
        assertFalse("no unconditional install remains", listenSrc.contains("synchronized(lock) { sseHandle = handle }"))
        assertTrue(
            "stillAlive is the ListenGate rule",
            listenSrc.contains("synchronized(lock) { ListenGate.alive(running, generation, gen, paused) }"),
        )
    }
}
