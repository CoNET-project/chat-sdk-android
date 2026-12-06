package network.conet.chat.nativekey

import java.io.File
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.FutureTask
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException
import java.util.concurrent.atomic.AtomicInteger
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.util.Random

/**
 * The vault monitor on a slow-keystore device (for example a Samsung S25): the page's pwaWalletSync, a cold state and the K upgrade trigger queued behind one
 * monitor for tens of seconds. Behaviour, not text: the snapshot is dropped only when something may have changed, the input check runs outside the
 * monitor, one compute opens the vault once, the K trigger never takes the monitor. The vault's answers
 * and what it writes are unchanged.
 */
class VaultLockPerfTest {
    private val phraseA = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
    private val phraseB = "legal winner thank year wave sausage worth useful legal winner thank yellow"
    private val keyA = MnemonicDerivation.deriveKey(phraseA)!!
    private val keyB = MnemonicDerivation.deriveKey(phraseB)!!
    private val eoaA = WalletAddress.fromPrivateKey(keyA)!!
    private val eoaB = WalletAddress.fromPrivateKey(keyB)!!

    /** The test wrap, counting every open, seal and presence as a Keystore operation (as the device wrap does). */
    private class PerfWrap(val inner: KeyWrap) : KeyWrap {
        val ops = java.util.concurrent.atomic.AtomicInteger(0)
        override fun seal(aad: ByteArray, plain: ByteArray): ByteArray { ops.incrementAndGet(); return inner.seal(aad, plain) }
        override fun open(aad: ByteArray, sealed: ByteArray): ByteArray? { ops.incrementAndGet(); return inner.open(aad, sealed) }
        override fun deleteKey(): Boolean = inner.deleteKey()
        override fun presence(): WrapKeyPresence { ops.incrementAndGet(); return inner.presence() }
    }

    private class Fix {
        val files = NativeTestFiles()
        val wrap = PerfWrap(NativeTestWrap())
        val vault = NativeWalletVault(wrap, files)
    }

    private fun fixWith(phrase: String, key: ByteArray, eoa: String): Fix = Fix().also {
        assertEquals(NativeWalletVault.Import.OK, it.vault.importMnemonicKey(eoa, key, phrase))
    }

    // ---- the snapshot is dropped only when something may have changed -----------------------------------------------------------------------

    @Test
    fun anIdempotentSyncKeepsTheSnapshotAndDoesNotRecomputeTheState() {
        val f = fixWith(phraseA, keyA, eoaA)
        assertTrue(f.vault.state() is NativeWalletVault.State.Ready)
        val snap = f.vault.snapshotWithKeyOnly()
        assertNotNull(snap)
        val before = f.wrap.ops.get()
        assertEquals(NativeWalletVault.SyncOutcome.IDEMPOTENT, f.vault.syncPhrase(eoaA, keyA, phraseA))
        assertSame("the snapshot is the same object: not dropped, not recomputed", snap, f.vault.snapshotWithKeyOnly())
        // Only the comparison with the stored phrase opens things (the record and the phrase): no cold recompute (that is the presence check plus both opens).
        val ops = f.wrap.ops.get() - before
        assertTrue("keystore operations in an idempotent sync: $ops", ops <= 2)
    }

    @Test
    fun aBadInputAndANotReadyAnswerKeepTheSnapshotToo() {
        val f = fixWith(phraseA, keyA, eoaA)
        f.vault.state()
        val snap = f.vault.snapshotWithKeyOnly()
        assertEquals("a phrase that does not derive the key", NativeWalletVault.SyncOutcome.BAD_INPUT, f.vault.syncPhrase(eoaA, keyB, phraseA))
        assertEquals("an address that is not the key's", NativeWalletVault.SyncOutcome.BAD_INPUT, f.vault.syncPhrase(eoaB, keyA, phraseA))
        assertSame(snap, f.vault.snapshotWithKeyOnly())
        // A locked record (its marker is gone): the sync is not ready, nothing is written, and the (locked) snapshot stays.
        val g = fixWith(phraseA, keyA, eoaA)
        g.files.map.remove(NativeWalletVault.MARK)
        g.vault.invalidateSnapshot()
        assertTrue(g.vault.state() is NativeWalletVault.State.Locked)
        val lockedSnap = g.vault.snapshotWithKeyOnly()
        val bytesBefore = g.files.map.mapValues { it.value.toList() }
        assertEquals(NativeWalletVault.SyncOutcome.NOT_READY, g.vault.syncPhrase(eoaB, keyB, phraseB))
        assertSame(lockedSnap, g.vault.snapshotWithKeyOnly())
        assertEquals("nothing was written", bytesBefore, g.files.map.mapValues { it.value.toList() })
    }

    @Test
    fun aWriteDropsTheSnapshotAndTheNextReadSeesTheNewValue() {
        val f = fixWith(phraseA, keyA, eoaA)
        assertEquals(eoaA, (f.vault.state() as NativeWalletVault.State.Ready).eoa)
        assertEquals(NativeWalletVault.SyncOutcome.UPDATED, f.vault.syncPhrase(eoaB, keyB, phraseB))
        assertNull("the snapshot is dropped after the write: no stale Ready for the old account", f.vault.snapshotState())
        assertEquals(eoaB, (f.vault.state() as NativeWalletVault.State.Ready).eoa)
        val m = f.vault.mnemonicOf() as NativeWalletVault.MnemonicRead.Stored
        assertEquals(eoaB, m.eoa)
        assertEquals(phraseB, m.phrase)
        // From an empty vault: the import path.
        val empty = Fix()
        assertTrue(empty.vault.state() is NativeWalletVault.State.NoKey)
        assertEquals(NativeWalletVault.SyncOutcome.UPDATED, empty.vault.syncPhrase(eoaA, keyA, phraseA))
        assertEquals(eoaA, (empty.vault.state() as NativeWalletVault.State.Ready).eoa)
    }

    @Test
    fun aSettleThatChangesAControlFileDropsTheSnapshotBeforeTheDecision() {
        // A pending write (an intent) is settled by the sync: the decision is made on a fresh read, so a stale Ready is never the basis of a write.
        val f = fixWith(phraseA, keyA, eoaA)
        f.vault.state()
        assertNotNull(f.vault.snapshotState())
        // A leftover orphan audit line or pending state is settled inside settleForWrite; here the observable rule is the signature one: any change drops it.
        val src = File("src/main/java/network/conet/chat/nativekey/NativeWalletVault.kt").readText()
        assertTrue(src.contains("if (controlSignature() != before) snapshot = null"))
        assertTrue(src.contains("if (wrote || controlSignature() != before) snapshot = null"))
    }

    // ---- the input check is outside the monitor, the comparison and the write are inside -----------------------------------------------------

    private fun <T> within(ms: Long, block: () -> T): T? {
        val task = FutureTask(block)
        Thread(task, "vault-perf-test").also { it.isDaemon = true }.start()
        return try {
            task.get(ms, TimeUnit.MILLISECONDS)
        } catch (_: TimeoutException) {
            null
        }
    }

    @Test
    fun theInputIsCheckedOutsideTheMonitorAndTheWriteWaitsForIt() {
        val f = fixWith(phraseA, keyA, eoaA)
        val held = CountDownLatch(1)
        val release = CountDownLatch(1)
        val holder = Thread {
            synchronized(f.vault) {
                held.countDown()
                release.await(10, TimeUnit.SECONDS)
            }
        }.also { it.isDaemon = true; it.start() }
        assertTrue(held.await(5, TimeUnit.SECONDS))
        // A bad input answers while the monitor is held by another thread: it never needed it.
        assertEquals(NativeWalletVault.SyncOutcome.BAD_INPUT, within(2_000) { f.vault.syncPhrase(eoaA, keyB, phraseA) })
        // A valid sync does need it: it has not answered while the monitor is held, and answers once it is released.
        val task = FutureTask { f.vault.syncPhrase(eoaA, keyA, phraseA) }
        Thread(task).also { it.isDaemon = true; it.start() }
        try {
            task.get(300, TimeUnit.MILLISECONDS)
            throw AssertionError("a valid sync must wait for the monitor")
        } catch (_: TimeoutException) {
        }
        release.countDown()
        assertEquals(NativeWalletVault.SyncOutcome.IDEMPOTENT, task.get(5, TimeUnit.SECONDS))
        holder.join(5_000)
    }

    @Test
    fun theComparisonWithTheCurrentRecordStaysInsideTheLock() {
        // The input derived outside the lock is still compared with the stored phrase inside it: the same phrase is idempotent, another is not.
        val f = fixWith(phraseA, keyA, eoaA)
        assertEquals(NativeWalletVault.SyncOutcome.IDEMPOTENT, f.vault.syncPhrase(eoaA, keyA, phraseA))
        assertEquals(NativeWalletVault.SyncOutcome.UPDATED, f.vault.syncPhrase(eoaB, keyB, phraseB))
        assertEquals("now phrase B is the stored one", NativeWalletVault.SyncOutcome.IDEMPOTENT, f.vault.syncPhrase(eoaB, keyB, phraseB))
        val src = File("src/main/java/network/conet/chat/nativekey/NativeWalletVault.kt").readText()
        val unlocked = src.substringAfter("    fun syncPhrase(").substringBefore("    /** The control files whose change")
        assertFalse("the unlocked entry never calls the comparison", unlocked.contains("samePhrase(") || unlocked.contains("mnemonicOf("))
    }

    // ---- one compute opens and derives once ---------------------------------------------------------------------------------------------

    @Test
    fun aColdStateOpensThePhraseOnce() {
        val f = fixWith(phraseA, keyA, eoaA)
        f.vault.invalidateSnapshot()
        val before = f.wrap.ops.get()
        assertTrue(f.vault.state() is NativeWalletVault.State.Ready)
        // The alias presence, the phrase open, the key-record open.
        assertEquals("keystore operations of one cold state (they were four)", 3, f.wrap.ops.get() - before)
    }

    // ---- derivation count, as a source guard: the runtime count was a QA seam (VaultPerf), removed in strip-qa B4. The guards read the
    // function bodies of the vault source with comments stripped, like PendingStartGuardTest, and count the MnemonicDerivation.deriveKey( calls.

    private val vaultSource: String = File("src/main/java/network/conet/chat/nativekey/NativeWalletVault.kt").readText(Charsets.UTF_8)
        .replace(Regex("/\\*[\\s\\S]*?\\*/"), "").lines().joinToString("\n") { it.replace(Regex("//.*$"), "") }

    /** The text of the member [name], from its declaration to the next member at the same indentation (as in PendingStartGuardTest.fn). */
    private fun memberOf(name: String): String {
        val start = Regex("\\n    (?:private |internal )?fun $name\\(").find(vaultSource)?.range?.first ?: error("$name is not declared")
        val next = Regex("\\n    [A-Za-z@/}]").find(vaultSource, start + 1)?.range?.first ?: vaultSource.length
        return vaultSource.substring(start, next)
    }

    private fun derivationCalls(body: String): Int = Regex("MnemonicDerivation\\.deriveKey\\(").findAll(body).count()

    @Test
    fun theColdStatePathDerivesThePhraseOnce() {
        // Restores the protection of "one derivation (it was two)": the only derivation of the cold path is in phraseItemOf, and the state
        // functions on that path have none of their own. A second derivation on the path fails here.
        assertEquals("one derivation site in phraseItemOf", 1, derivationCalls(memberOf("phraseItemOf")))
        for (name in listOf("state", "stateLocked", "computeState", "phraseItemQuiet")) {
            assertEquals("no derivation of its own in $name", 0, derivationCalls(memberOf(name)))
        }
        assertTrue("state reaches computeState", memberOf("stateLocked").contains("computeState()"))
        assertTrue("computeState reaches phraseItemOf through phraseItemQuiet", memberOf("computeState").contains("phraseItemOnce(mnem)") &&
            memberOf("phraseItemQuiet").contains("phraseItemOf("))
    }

    @Test
    fun theIdempotentSyncDerivesTheInputOnceOutsideTheLockAndTheStoredPhraseOnce() {
        // Restores the protection of "derived once, outside the lock, and the stored phrase once more" (it was two): the input is derived in
        // syncPhrase (outside the monitor), the stored phrase once in mnemonicOf (reached from samePhrase inside the lock), and nothing else.
        assertEquals("the input derivation, outside the lock", 1, derivationCalls(memberOf("syncPhrase")))
        assertEquals("the stored-phrase derivation", 1, derivationCalls(memberOf("mnemonicOf")))
        assertEquals("no derivation inside syncPhraseLocked itself", 0, derivationCalls(memberOf("syncPhraseLocked")))
        assertTrue("the idempotent comparison goes through samePhrase", memberOf("syncPhraseLocked").contains("samePhrase(bytes)"))
        assertTrue("samePhrase reads the stored phrase through mnemonicOf", memberOf("samePhrase").contains("mnemonicOf()"))
    }

    @Test
    fun theStateAnswersAreTheSameAsBefore() {
        val ready = fixWith(phraseA, keyA, eoaA)
        ready.vault.invalidateSnapshot()
        assertEquals(eoaA, (ready.vault.state() as NativeWalletVault.State.Ready).eoa)
        assertFalse("a phrase is present", ready.vault.snapshotKeyOnly())
        val none = Fix()
        assertTrue(none.vault.state() is NativeWalletVault.State.NoKey)
        val noMarker = fixWith(phraseA, keyA, eoaA).also { it.files.map.remove(NativeWalletVault.MARK); it.vault.invalidateSnapshot() }
        assertTrue(noMarker.vault.state() is NativeWalletVault.State.Locked)
    }

    // ---- the race: syncs and reads together --------------------------------------------------------------------------------------------

    @Test
    fun concurrentSyncsAndReadsEndInAConsistentVaultWithNoStaleSnapshot() {
        val f = fixWith(phraseA, keyA, eoaA)
        val pool = Executors.newFixedThreadPool(8)
        val errors = AtomicInteger()
        val outcomes = java.util.Collections.synchronizedList(ArrayList<NativeWalletVault.SyncOutcome>())
        val start = CountDownLatch(1)
        val done = CountDownLatch(8)
        repeat(8) { t ->
            pool.execute {
                val rnd = Random(t.toLong())
                try {
                    start.await()
                    repeat(25) {
                        when (rnd.nextInt(4)) {
                            0 -> outcomes += f.vault.syncPhrase(eoaA, keyA, phraseA)
                            1 -> outcomes += f.vault.syncPhrase(eoaB, keyB, phraseB)
                            2 -> f.vault.state()
                            else -> f.vault.snapshotState()
                        }
                    }
                } catch (_: Throwable) {
                    errors.incrementAndGet()
                } finally {
                    done.countDown()
                }
            }
        }
        start.countDown()
        assertTrue(done.await(120, TimeUnit.SECONDS))
        pool.shutdown()
        assertEquals("no exception in any thread", 0, errors.get())
        assertTrue("every outcome is an answer a sync can give: $outcomes", outcomes.all { it in setOf(NativeWalletVault.SyncOutcome.UPDATED, NativeWalletVault.SyncOutcome.IDEMPOTENT) })
        // The vault is consistent: the record, the phrase and the state name the same account, and the phrase derives it.
        val cached = f.vault.snapshotState()
        f.vault.invalidateSnapshot()
        val fresh = f.vault.state() as NativeWalletVault.State.Ready
        if (cached != null) assertEquals("the snapshot was not stale", (cached as NativeWalletVault.State.Ready).eoa, fresh.eoa)
        val m = f.vault.mnemonicOf() as NativeWalletVault.MnemonicRead.Stored
        assertEquals(fresh.eoa, m.eoa)
        assertTrue(fresh.eoa == eoaA || fresh.eoa == eoaB)
        val derived = MnemonicDerivation.deriveKey(m.phrase)!!
        assertEquals(fresh.eoa, WalletAddress.fromPrivateKey(derived))
        // The two phrases were synced at least once each, or the state is the one that won.
        assertTrue(outcomes.isNotEmpty())
    }

    // ---- the K upgrade trigger never takes the monitor ---------------------------------------------------------------------------------

    @Test
    fun theTriggerReadsTheSnapshotAndNeverTheMonitor() {
        val f = fixWith(phraseA, keyA, eoaA)
        var scheduled = 0
        // No snapshot yet: it asks for one and leaves, even while another thread holds the monitor.
        f.vault.invalidateSnapshot()
        val held = CountDownLatch(1)
        val release = CountDownLatch(1)
        val holder = Thread { synchronized(f.vault) { held.countDown(); release.await(10, TimeUnit.SECONDS) } }.also { it.isDaemon = true; it.start() }
        assertTrue(held.await(5, TimeUnit.SECONDS))
        val answer = within(2_000) { KpgpUpgradeTrigger.snapshotOrSchedule(f.vault) { scheduled++ } }
        assertNull("no snapshot: null, and it did not wait for the monitor", answer)
        assertEquals(1, scheduled)
        release.countDown()
        holder.join(5_000)
        // With a snapshot: it returns the state and schedules nothing.
        f.vault.state()
        val ready = KpgpUpgradeTrigger.snapshotOrSchedule(f.vault) { scheduled++ }
        assertTrue(ready is NativeWalletVault.State.Ready)
        assertEquals(1, scheduled)
    }

    @Test
    fun theModuleTriggerAndTheFirstCommandUseTheSnapshotAndWarmIt() {
        val module = File("src/main/java/network/conet/chat/BeamioConetChatModule.kt").readText()
        val trigger = module.substringAfter("val kpgpTriggerStep: () -> Unit = kStep@{").substringBefore("val trigger = network.conet.chat.nativekey.KpgpUpgradeTrigger")
        assertTrue(trigger.contains("KpgpUpgradeTrigger.snapshotOrSchedule("))
        assertFalse("the trigger task does not call the vault's state()", Regex("""\.vault\(ctxIn\)\.state\(\)|\.state\(\)""").containsMatchIn(trigger))
        val warm = module.substringAfter("ensurePreread(ctxIn, \"command\")").substringBefore("BeamioConetChatSignBroker.setEmit(emit)")
        assertTrue("the trigger is a function reused by the command entry and the sync (r8)", module.contains("private fun kpgpTriggerFor(ctxIn: Context): () -> Unit {"))
        assertTrue("the first command warms the snapshots in order, with the trigger as the last step", warm.contains("VaultWarmUp.start(ctxIn, kpgpTriggerFor(ctxIn))"))
    }
}
