package network.conet.chat

import network.conet.chat.localread.JdbcSqlDb
import network.conet.chat.localread.LocalChatIds
import network.conet.chat.localread.LocalViewport
import network.conet.chat.localread.SqlDb
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import java.math.BigInteger
import java.security.MessageDigest
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

/**
 * Protocol item 4 (no-page history prewarm), store side: M1 (destroy against an in-flight prepare), the warm pass's results and its budget,
 * F-1 (autoFlush off), F-2 (a replaced prewarm store is destroyed first), S-1 (prepare after destroy). Every store here is built by
 * [HistoryWarm.newStore], the same function the module's buildWarmStore calls, so the tests see the production construction. They run the real
 * store with a deterministic signer and JDBC SQLite; the net is a stub or an in-memory chain. They do not run the module and do not reach the network.
 * The record-by-record budget stop inside a real ingest is not covered: the warm OK case takes two records, with no budget cut between them.
 */
class HistoryWarmStoreTest {
    @get:Rule
    val tmp = TemporaryFolder()

    private val eoa = "0x" + "a1".repeat(20)
    private val peer = "0x" + "c3".repeat(20)
    private val testKey = ConetChatCryptoUtil.hexToBytes("78c08ce2d2b3fcc5674235d61587b11daebeb0bd4b44a263b827f0ba7743b0bd")!!

    private object TestSigner : HistorySigner {
        private fun digest(text: String): String =
            "0x" + ConetChatCryptoUtil.toHex(MessageDigest.getInstance("SHA-256").digest(text.toByteArray(Charsets.UTF_8)))

        override fun eip191(message: String): String = digest("191|$message")
        override fun eip712(typedData: JSONObject): String = digest("712|$typedData")
    }

    private object FixedClock : HistoryClock {
        override fun now(): Long = 1_767_300_000_000L
        override fun random(): Double = 0.5
        override fun sleep(ms: Long) {}
    }

    /** Pointer answers only: a zero head (`indexHash == null`) or a null read. No record is ever fetched, so no index fixture is needed. */
    private class StubNet(var snapshot: HistorySnapshot?) : HistoryNet {
        val reads = AtomicInteger(0)
        var onRead: () -> Unit = {}

        override fun readSnapshot(owner: String): HistorySnapshot? {
            reads.incrementAndGet()
            onRead()
            return snapshot
        }

        override fun fetchFragment(hash: String): String? = null

        override fun uploadFragment(cipherB64: String, legacy: LegacyUploadCredential?): HistoryBatch.UploadResult =
            error("not used by prewarm")

        override fun submitPointer(
            owner: String,
            indexHash: String,
            ts: String,
            seq: String,
            nonce: String,
            signature: String,
        ): HistoryBatch.SubmitResult = error("not used by prewarm")
    }

    /** The real construction path of a prewarm store: [HistoryWarm.newStore], which the module's buildWarmStore also calls (F-1). */
    private fun store(
        dir: File?,
        net: HistoryNet,
        signer: HistorySigner = TestSigner,
        sql: (File?) -> SqlDb = { JdbcSqlDb.open(it) },
        replace: (File, File) -> Boolean = { from, to -> from.renameTo(to) },
    ): BeamioConetChatHistoryStore = HistoryWarm.newStore(
        eoa = eoa, chainId = 224422, conetRpcUrl = "", ipfsBaseUrl = "", ipfsWriteBaseUrl = null, apiBaseUrl = "",
        registryAddress = "0x1511Caa71081C84d8a591490D1b83879088EED72", log = { _, _ -> }, storageDir = dir,
        net = net, clock = FixedClock, signer = signer,
        dbRootProvider = { LocalChatIds.rootDbFromPrivateKey(testKey, eoa, "default") },
        sqlDbFactory = sql, replaceFile = replace,
    )

    /** R-3: a writer for the tests that need one. The prewarm factory never writes, so this is built through the constructor with writesEnabled = true. */
    private fun writer(dir: File?, net: HistoryNet, sql: (File?) -> SqlDb = { JdbcSqlDb.open(it) }): BeamioConetChatHistoryStore =
        BeamioConetChatHistoryStore(
            eoa = eoa, chainId = 224422, conetRpcUrl = "", ipfsBaseUrl = "", ipfsWriteBaseUrl = null, apiBaseUrl = "",
            registryAddress = "0x1511Caa71081C84d8a591490D1b83879088EED72", log = { _, _ -> }, storageDir = dir,
            net = net, clock = FixedClock, signer = TestSigner, autoFlush = false,
            dbRootProvider = { LocalChatIds.rootDbFromPrivateKey(testKey, eoa, "default") },
            sqlDbFactory = sql, writesEnabled = true, replaceFile = { from, to -> from.renameTo(to) },
        )

    /** A stand-in chain of one account: its fragments and head pointer, shared by a writer store and a prewarm store. */
    private class Chain {
        val frags = ConcurrentHashMap<String, String>()

        @Volatile
        var head: HistorySnapshot? = null
    }

    private class ChainNet(val chain: Chain) : HistoryNet {
        override fun readSnapshot(owner: String): HistorySnapshot? = chain.head ?: HistorySnapshot(null, "0", "0", "0")

        override fun fetchFragment(hash: String): String? = chain.frags[hash]

        override fun uploadFragment(cipherB64: String, legacy: LegacyUploadCredential?): HistoryBatch.UploadResult {
            chain.frags[ConetChatCryptoUtil.keccakUtf8Hex(cipherB64)] = cipherB64
            return HistoryBatch.UploadResult.Ok
        }

        override fun submitPointer(
            owner: String,
            indexHash: String,
            ts: String,
            seq: String,
            nonce: String,
            signature: String,
        ): HistoryBatch.SubmitResult {
            chain.head = HistorySnapshot(indexHash, ts, seq, BigInteger(nonce).add(BigInteger.ONE).toString())
            return HistoryBatch.SubmitResult.OK
        }
    }

    /** Counts the SQLite handles open at once: a handle is counted when a store opens it and uncounted when that store closes it. */
    private class Handles {
        val live = AtomicInteger(0)
        val peak = AtomicInteger(0)

        fun open(file: File?): SqlDb {
            peak.accumulateAndGet(live.incrementAndGet()) { a, b -> maxOf(a, b) }
            return Counted(JdbcSqlDb.open(file), this)
        }
    }

    private class Counted(private val inner: SqlDb, private val handles: Handles) : SqlDb {
        private val closed = AtomicBoolean(false)

        override fun execute(sql: String, args: Array<Any?>) = inner.execute(sql, args)

        override fun query(sql: String, args: Array<Any?>): List<Array<Any?>> = inner.query(sql, args)

        override fun <T> transaction(block: () -> T): T = inner.transaction(block)

        override fun close() {
            if (closed.compareAndSet(false, true)) {
                handles.live.decrementAndGet()
                inner.close()
            }
        }
    }

    /** A field of the store by name, for the timers that the store arms (or must not arm). */
    private fun privateField(s: BeamioConetChatHistoryStore, name: String): Any? {
        val f = BeamioConetChatHistoryStore::class.java.getDeclaredField(name)
        f.isAccessible = true
        return f.get(s)
    }

    private fun appendRecord(s: BeamioConetChatHistoryStore, dir: String, ts: Long, body: String, sendId: String?) {
        val latch = CountDownLatch(1)
        val o = JSONObject().put("peer", peer).put("dir", dir).put("ts", ts).put("body", body)
        if (sendId != null) o.put("sendId", sendId)
        s.append(o) { latch.countDown() }
        assertTrue(latch.await(30, TimeUnit.SECONDS))
    }

    /** Runs prepare and returns its completion value, or null when it did not finish in time. */
    private fun prepareWait(s: BeamioConetChatHistoryStore): Boolean? {
        val latch = CountDownLatch(1)
        var ok: Boolean? = null
        s.prepare {
            ok = it
            latch.countDown()
        }
        return if (latch.await(30, TimeUnit.SECONDS)) ok else null
    }

    private fun warm(s: BeamioConetChatHistoryStore, budgetMs: Long = 30_000L, nowMs: () -> Long = { 0L }): BeamioConetChatHistoryStore.WarmResult {
        val latch = CountDownLatch(1)
        var result: BeamioConetChatHistoryStore.WarmResult? = null
        s.warmSync(budgetMs, nowMs) {
            result = it
            latch.countDown()
        }
        assertTrue("warmSync reports a result", latch.await(30, TimeUnit.SECONDS))
        return result!!
    }

    private fun tempDir(): File = tmp.newFolder()

    @Test
    fun destroyWaitsForAPrepareThatIsWritingTheQueueFile() {
        // M1: destroy() must not zeroize the queue key while prepare() writes the queue file under it.
        val dir = tempDir()
        val inReplace = CountDownLatch(1)
        val release = CountDownLatch(1)
        val replaces = AtomicInteger(0)
        val s = store(dir, StubNet(null), replace = { from, to ->
            if (replaces.getAndIncrement() == 0) {
                inReplace.countDown()
                release.await(10, TimeUnit.SECONDS)
            }
            from.renameTo(to)
        })
        var prepareOk: Boolean? = null
        val prepareDone = CountDownLatch(1)
        s.prepare {
            prepareOk = it
            prepareDone.countDown()
        }
        assertTrue(inReplace.await(10, TimeUnit.SECONDS))
        val destroyed = CountDownLatch(1)
        Thread {
            s.destroy()
            destroyed.countDown()
        }.start()
        assertFalse("destroy waits while the queue file is being written", destroyed.await(300, TimeUnit.MILLISECONDS))
        release.countDown()
        assertTrue(destroyed.await(10, TimeUnit.SECONDS))
        assertTrue(prepareDone.await(10, TimeUnit.SECONDS))
        assertEquals(true, prepareOk)
        // The queue written under the lock still decrypts: a later store on the same directory reads it and prepares.
        val later = store(dir, StubNet(null))
        assertEquals("the queue file written during destroy still decrypts", true, prepareWait(later))
        later.destroy()
    }

    @Test
    fun aStoreDestroyedWhileItsSignatureIsPendingOpensNothing() {
        // M1: prepare() checks destroyed before it opens the local store, and writes no queue file.
        val dir = tempDir()
        val inSign = CountDownLatch(1)
        val release = CountDownLatch(1)
        val signer = object : HistorySigner {
            override fun eip191(message: String): String {
                inSign.countDown()
                release.await(10, TimeUnit.SECONDS)
                return TestSigner.eip191(message)
            }

            override fun eip712(typedData: JSONObject): String = TestSigner.eip712(typedData)
        }
        val opens = AtomicInteger(0)
        val s = store(dir, StubNet(null), signer = signer, sql = {
            opens.incrementAndGet()
            JdbcSqlDb.open(it)
        })
        var ok: Boolean? = null
        val done = CountDownLatch(1)
        s.prepare {
            ok = it
            done.countDown()
        }
        assertTrue(inSign.await(10, TimeUnit.SECONDS))
        s.destroy()
        release.countDown()
        assertTrue(done.await(10, TimeUnit.SECONDS))
        assertEquals(false, ok)
        assertEquals("no local store is opened after destroy", 0, opens.get())
        assertFalse("no queue file is written after destroy", File(dir, ChatHistoryFileNames.pendingName(eoa)).exists())
    }

    @Test
    fun destroyWaitsForALocalOpenThatIsInProgress() {
        // M1: a page store opened after destroy() never shares the local file with a prewarm store still opening it.
        val dir = tempDir()
        val inOpen = CountDownLatch(1)
        val release = CountDownLatch(1)
        val s = store(dir, StubNet(null), sql = { file ->
            if (file != null) {
                inOpen.countDown()
                release.await(10, TimeUnit.SECONDS)
            }
            JdbcSqlDb.open(file)
        })
        var ok: Boolean? = null
        val prepareDone = CountDownLatch(1)
        s.prepare {
            ok = it
            prepareDone.countDown()
        }
        assertTrue(inOpen.await(10, TimeUnit.SECONDS))
        val destroyed = CountDownLatch(1)
        Thread {
            s.destroy()
            destroyed.countDown()
        }.start()
        assertFalse("destroy waits for the local open", destroyed.await(300, TimeUnit.MILLISECONDS))
        release.countDown()
        assertTrue(destroyed.await(10, TimeUnit.SECONDS))
        assertTrue(prepareDone.await(10, TimeUnit.SECONDS))
        assertEquals(true, ok)
        assertNull("the store is closed once destroy returns", s.localStore())
        assertFalse(s.isReady())
    }

    @Test
    fun anEmptyPointerConfirmedByTheNetIsEmptyConfirmed() {
        val s = store(tempDir(), StubNet(HistorySnapshot(indexHash = null, ts = "0", seq = "0", nonce = "0")))
        assertEquals(true, prepareWait(s))
        assertEquals(BeamioConetChatHistoryStore.WarmResult.EMPTY_CONFIRMED, warm(s))
        s.destroy()
    }

    @Test
    fun aPointerThatCannotBeReadIsFailedNotEmpty() {
        // A read that could not be made is never "no history": the result is FAILED.
        val s = store(tempDir(), StubNet(null))
        assertEquals(true, prepareWait(s))
        assertEquals(BeamioConetChatHistoryStore.WarmResult.FAILED, warm(s))
        s.destroy()
    }

    @Test
    fun theBudgetStopsTheTakingOfRecordsAndTheResultIsIncomplete() {
        // T6: the budget is spent during the pointer read, so no record is taken and the pass is not complete.
        var now = 0L
        val net = StubNet(HistorySnapshot(indexHash = null, ts = "0", seq = "0", nonce = "0"))
        net.onRead = { now = 31_000L }
        val s = store(tempDir(), net)
        assertEquals(true, prepareWait(s))
        assertEquals(BeamioConetChatHistoryStore.WarmResult.INCOMPLETE, warm(s, budgetMs = 30_000L, nowMs = { now }))
        s.destroy()
    }

    @Test
    fun aWarmPassAfterPrepareFailedIsFailed() {
        // A signer that refuses: prepare fails, so the warm pass reports FAILED (not CANCELLED: the store was not destroyed).
        val refusing = object : HistorySigner {
            override fun eip191(message: String): String = throw IllegalStateException("sign_failed")
            override fun eip712(typedData: JSONObject): String = throw IllegalStateException("sign_failed")
        }
        val s = store(tempDir(), StubNet(null), signer = refusing)
        assertEquals(false, prepareWait(s))
        assertEquals(BeamioConetChatHistoryStore.WarmResult.FAILED, warm(s))
        s.destroy()
    }

    @Test
    fun aWarmPassAfterDestroyIsCancelled() {
        // A destroyed store's queue is shut down: the pass reports CANCELLED and does not throw to the caller.
        val s = store(tempDir(), StubNet(HistorySnapshot(indexHash = null, ts = "0", seq = "0", nonce = "0")))
        assertEquals(true, prepareWait(s))
        s.destroy()
        assertEquals(BeamioConetChatHistoryStore.WarmResult.CANCELLED, warm(s))
    }

    @Test
    fun aPrewarmStoreFromTheFactoryArmsNoWriteTimerAndNoHeadPoll() {
        // F-1: the factory builds the store with autoFlush = false. With the constructor default (true), prepare would call schedulePoll and
        // the pollTimer field would be set, so this test fails on that defect.
        val s = store(tempDir(), StubNet(null))
        assertEquals(false, privateField(s, "autoFlush"))
        assertEquals(true, prepareWait(s))
        assertNull("no head poll is scheduled after prepare", privateField(s, "pollTimer"))
        assertNull("no write timer is armed after prepare", privateField(s, "flushTimer"))
        s.destroy()
    }

    @Test
    fun prepareAfterDestroyCompletesFalseAndDoesNotThrow() {
        // S-1: destroy() shut the queue down; prepare() reports false through its completion and does not throw RejectedExecutionException.
        val s = store(tempDir(), StubNet(null))
        s.destroy()
        val done = CountDownLatch(1)
        var ok: Boolean? = null
        s.prepare { ok = it; done.countDown() }
        assertTrue(done.await(10, TimeUnit.SECONDS))
        assertEquals(false, ok)
        assertFalse(s.isReady())
    }

    @Test
    fun aWarmPassWithAChainRecordTakesItIntoTheLocalStore() {
        // Warm OK with real records: a writer store seeds an in-memory chain, then a prewarm store (built by the factory, no page) takes the
        // records in one pass: the result is OK and both records are readable from its local store, with no timer armed.
        val chain = Chain()
        val writer = writer(null, ChainNet(chain))
        assertEquals(true, prepareWait(writer))
        appendRecord(writer, "in", 1000L, "WARM-OK one", "sid-1")
        appendRecord(writer, "out", 1001L, "WARM-OK two", null)
        assertEquals(BeamioConetChatHistoryStore.FlushResult.OK, writer.flushNowBlocking())
        writer.destroy()

        val prewarm = store(null, ChainNet(chain))
        assertEquals(true, prepareWait(prewarm))
        assertEquals(BeamioConetChatHistoryStore.WarmResult.OK, warm(prewarm))
        val page = prewarm.localStore()!!.openConversation(peer, LocalViewport(390.0, 844.0, "portrait", 1.0, 1))
        assertEquals(2, page.items.size)
        assertEquals("WARM-OK one", page.items[0].body)
        assertEquals("WARM-OK two", page.items[1].body)
        assertNull(privateField(prewarm, "pollTimer"))
        prewarm.destroy()
    }

    /** R-4: replaceStore 返回时旧库已关闭. */
    @Test
    fun replaceStoreReturnsWithTheOldLibraryClosed() {
        // F-2: a retry replaces the session's prewarm store through HistoryWarm.replaceStore. The old store is destroyed (its handle closed)
        // before the new one is built on the same file, so two handles are never open at once, and the old store is no longer usable.
        val chain = Chain()
        val handles = Handles()
        val old = store(null, ChainNet(chain), sql = handles::open)
        assertEquals(true, prepareWait(old))
        assertEquals(1, handles.live.get())
        val fresh = HistoryWarm.replaceStore(old) { store(null, ChainNet(chain), sql = handles::open) }
        assertEquals("the old handle is closed by the replacement", 0, handles.live.get())
        assertFalse(old.isReady())
        assertNull(old.localStore())
        assertEquals(BeamioConetChatHistoryStore.WarmResult.CANCELLED, warm(old))
        assertEquals(true, prepareWait(fresh))
        assertEquals(BeamioConetChatHistoryStore.WarmResult.EMPTY_CONFIRMED, warm(fresh))
        assertEquals("one handle is live after the replacement", 1, handles.live.get())
        assertEquals("two handles were never open at once", 1, handles.peak.get())
        fresh.destroy()
        assertEquals(0, handles.live.get())
    }
    private fun readWait(s: BeamioConetChatHistoryStore): BeamioConetChatHistoryStore.ReadOutcome? {
        val latch = CountDownLatch(1)
        var out: BeamioConetChatHistoryStore.ReadOutcome? = null
        s.readLocalThenRestore(null) {
            out = it
            latch.countDown()
        }
        return if (latch.await(30, TimeUnit.SECONDS)) out else null
    }

    @Test
    fun aFailedRestoreWithNothingHeldIsAFailedReadNotAnEmptyHistory() {
        // J70: nothing is held and the restore failed, so the page gets a real failure, not an empty list.
        val s = store(null, StubNet(null))
        assertEquals(true, prepareWait(s))
        assertEquals(BeamioConetChatHistoryStore.ReadOutcome.Failed, readWait(s))
    }

    @Test
    fun aCompletedRestoreWithNothingHeldIsGenuinelyEmpty() {
        // J70: the restore answered with a zero head, so an empty list is the true answer.
        val s = store(null, StubNet(HistorySnapshot(indexHash = null, ts = "0", seq = "0", nonce = "0")))
        assertEquals(true, prepareWait(s))
        val out = readWait(s)
        assertTrue(out is BeamioConetChatHistoryStore.ReadOutcome.Available)
        assertTrue((out as BeamioConetChatHistoryStore.ReadOutcome.Available).entries.isEmpty())
    }

    @Test
    fun aReadBeforePrepareIsNotReadyAndTheModuleWaits() {
        // J67: a store that is not ready answers NotReady, which the module parks; it is never an empty list or a failure here.
        val s = store(null, StubNet(null))
        assertEquals(BeamioConetChatHistoryStore.ReadOutcome.NotReady, readWait(s))
    }
}
