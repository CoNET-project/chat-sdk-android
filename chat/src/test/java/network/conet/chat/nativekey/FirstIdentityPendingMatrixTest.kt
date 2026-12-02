package network.conet.chat.nativekey

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

/**
 * The S0 matrix of 0.2.34 (decision: a local key that cannot be used is never a reason to wait forever). Every dead state of the pending slot
 * (record_missing, marker_missing, marker_mismatch, account_mismatch) is judged against the chain before anything is erased:
 *  - the chain says "not registered" (trusted): the dead slot is erased and a key is generated and registered;
 *  - the chain holds a registration: the dead slot is erased and the registration is recovered (AutoRecovery), never generated over;
 *  - the chain cannot answer: retry, the dead slot is kept, nothing is generated.
 * An unreadable slot may be transient: it is retried across runs, and is judged dead only when the wrapping key is confirmed gone.
 */
class FirstIdentityPendingMatrixTest {
    private enum class Dead { RECORD_MISSING, MARKER_MISSING, MARKER_MISMATCH, ACCOUNT_MISMATCH }
    private enum class Chain { ABSENT, OTHER_KEY, UNKNOWN }

    @Before
    fun reset() = FirstIdentityCoordinator.resetAttemptsForTests()

    private fun plant(w: FiWorld, dead: Dead) {
        val key = RecKeys.generate(w.account, w.random)
        when (dead) {
            Dead.RECORD_MISSING -> {
                check(w.dev.pending.put(w.account, key.privateArmor, "") == NativePgpVault.Put.OK)
                w.files.map.remove(w.pendingRec())
            }
            Dead.MARKER_MISSING -> {
                check(w.dev.pending.put(w.account, key.privateArmor, "") == NativePgpVault.Put.OK)
                w.files.map.remove(w.pendingMark())
            }
            Dead.MARKER_MISMATCH -> {
                check(w.dev.pending.put(w.account, key.privateArmor, "") == NativePgpVault.Put.OK)
                w.files.map[w.pendingMark()] = "00".toByteArray(Charsets.US_ASCII)
            }
            Dead.ACCOUNT_MISMATCH -> {
                // A record of another account is placed under this account's names, with its own marker: it parses, and the account does not match.
                val other = "0x" + "cd".repeat(20)
                val otherKey = RecKeys.generate(other, w.random)
                val vault = NativePgpVault(w.wrap, w.files, other, NativePgpVault.Slot.PENDING)
                check(vault.put(other, otherKey.privateArmor, "") == NativePgpVault.Put.OK)
                w.files.map[w.pendingRec()] = w.files.map.getValue(NativePgpVault.recName(other, NativePgpVault.Slot.PENDING))
                w.files.map[w.pendingMark()] = w.files.map.getValue(NativePgpVault.markName(other, NativePgpVault.Slot.PENDING))
            }
        }
    }

    private fun setChain(w: FiWorld, chain: Chain, other: RecPgp) {
        when (chain) {
            Chain.ABSENT -> {
                w.keyRead = RegisteredKeyRead.Absent
                // The readback shows the submitted key once the poster has been called.
                w.identity = { if (w.posts.isEmpty()) ChainIdentityRead.Absent else w.registeredOn(w.pendingIdentity()) }
            }
            Chain.OTHER_KEY -> {
                w.keyRead = w.registeredKeyOf(other)
                w.identity = { w.registeredOn(other.identity) }
            }
            Chain.UNKNOWN -> {
                w.keyRead = RegisteredKeyRead.Unknown
                w.identity = { ChainIdentityRead.Unknown }
            }
        }
    }

    private fun assertNoPendingFiles(w: FiWorld, label: String) {
        assertFalse("$label: pending record erased or moved", w.files.map.containsKey(w.pendingRec()))
        assertFalse("$label: pending marker erased or moved", w.files.map.containsKey(w.pendingMark()))
        assertFalse("$label: pending metadata erased", w.files.map.containsKey(NativePgpVault.pendingMetaName(w.account)))
    }

    @Test
    fun everyDeadPendingSlotAgainstEveryChainAnswer() {
        for (dead in Dead.values()) for (chain in Chain.values()) {
            val w = FiWorld()
            val other = w.otherKey()
            plant(w, dead)
            setChain(w, chain, other)
            val r = w.coordinator().run()
            val label = "$dead x $chain"
            val quarantined = w.files.map.keys.any { it.startsWith("quarantine.") }
            when (chain) {
                Chain.ABSENT -> {
                    assertEquals("$label: a trusted no-record generates and registers", "registered", r.code)
                    assertEquals("$label: one key generated", 1, w.generated)
                    assertEquals("$label: one submission", 1, w.posts.size)
                    assertTrue("$label: the key is active", w.dev.active.state() is NativePgpVault.State.Ready)
                    assertTrue("$label: nothing pending", w.dev.pending.state() is NativePgpVault.State.NoKey)
                }
                Chain.OTHER_KEY -> {
                    assertTrue("$label: a registration is the recovery, not a generation (got ${r.code})", r is FirstIdentityCoordinator.Result.Recovery)
                    assertEquals("$label: nothing generated", 0, w.generated)
                    assertEquals("$label: nothing submitted", 0, w.posts.size)
                    assertNoPendingFiles(w, label)
                }
                Chain.UNKNOWN -> {
                    assertEquals("$label: an unknown chain retries", "retry_later:dead_slot_chain_unknown", r.code)
                    assertEquals("$label: nothing generated", 0, w.generated)
                    assertEquals("$label: nothing submitted", 0, w.posts.size)
                    assertFalse("$label: the dead slot is kept while the chain is unknown", quarantined)
                    assertTrue("$label: the dead slot is still there", w.files.map.containsKey(w.pendingRec()) || w.files.map.containsKey(w.pendingMark()))
                }
            }
            if (dead == Dead.ACCOUNT_MISMATCH && chain != Chain.UNKNOWN) {
                assertTrue("$label: an account mismatch is isolated by a rename, not deleted", quarantined)
            }
        }
    }

    @Test
    fun anUnreadablePendingSlotIsRetriedAcrossRunsAndIsDeadOnlyWhenTheWrapIsGone() {
        val w = FiWorld()
        val junk = "not a record".toByteArray(Charsets.UTF_8)
        w.files.map[w.pendingRec()] = junk
        w.files.map[w.pendingMark()] = sha256HexOf(junk)
        w.keyRead = RegisteredKeyRead.Absent
        w.identity = { if (w.posts.isEmpty()) ChainIdentityRead.Absent else w.registeredOn(w.pendingIdentity()) }
        w.wrap.keyPresentAnswer = true
        repeat(3) { assertEquals("run ${it + 1}: transient, retried", "retry_later:local_key_unreadable", w.coordinator().run().code) }
        assertEquals("nothing generated while the wrap is present", 0, w.generated)
        assertTrue("the slot is kept", w.files.map.containsKey(w.pendingRec()))
        w.wrap.keyPresentAnswer = false
        assertEquals("registered", w.coordinator().run().code)
        assertEquals("one key generated once the wrap is confirmed gone", 1, w.generated)
    }

    @Test
    fun anUnreadableSlotWhoseWrapCannotBeAskedIsNeverJudgedDead() {
        val w = FiWorld()
        val junk = "not a record".toByteArray(Charsets.UTF_8)
        w.files.map[w.pendingRec()] = junk
        w.files.map[w.pendingMark()] = sha256HexOf(junk)
        w.keyRead = RegisteredKeyRead.Absent
        w.wrap.keyPresentAnswer = null
        repeat(6) { w.coordinator().run() }
        assertEquals("an unknown wrap state is not a confirmed absence", 0, w.generated)
    }

    @Test
    fun anOrphanPendingKeyIsReadAgainstTheChainBeforeItIsErased() {
        val w = FiWorld()
        val key = RecKeys.generate(w.account, w.random)
        check(w.dev.pending.put(w.account, key.privateArmor, "") == NativePgpVault.Put.OK)
        // No metadata: the orphan was never submitted. The chain still decides before it is erased.
        w.keyRead = RegisteredKeyRead.Unknown
        assertEquals("retry_later:dead_slot_chain_unknown", w.coordinator().run().code)
        assertTrue("the orphan is kept while the chain is unknown", w.dev.pending.state() is NativePgpVault.State.Ready)
        w.keyRead = RegisteredKeyRead.Absent
        w.identity = { if (w.posts.isEmpty()) ChainIdentityRead.Absent else w.registeredOn(w.pendingIdentity()) }
        assertEquals("registered", w.coordinator().run().code)
        assertEquals("the new key is generated, the orphan is replaced", 1, w.generated)
    }
}
