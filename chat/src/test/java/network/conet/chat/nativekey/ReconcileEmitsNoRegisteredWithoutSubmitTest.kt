package network.conet.chat.nativekey

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

/**
 * 0.2.34: an account that already holds an active key is reconciled with the same key. When the chain already shows the registration, nothing is
 * submitted and no `registered` event is sent (the page re-initialising an existing account must not see a first-identity success). A
 * `registered` is sent only when this run did first-identity work: a submission (after `registering`) or an activation.
 */
class ReconcileEmitsNoRegisteredWithoutSubmitTest {
    private fun activeWorld(): Pair<FiWorld, RecPgp> {
        val w = FiWorld()
        val key = RecKeys.generate(w.account, w.random)
        check(w.dev.active.put(w.account, key.privateArmor, "") == NativePgpVault.Put.OK)
        return w to key
    }

    @Before
    fun reset() = FirstIdentityCoordinator.resetAttemptsForTests()

    @Test
    fun aRegistrationAlreadyOnTheChainIsRegisteredWithoutAnyEvent() {
        val (w, key) = activeWorld()
        w.identity = { w.registeredOn(key.identity) }
        assertEquals("registered", w.coordinator().run().code)
        assertTrue("no submission", w.posts.isEmpty())
        assertTrue("no registered event for an already registered account", w.statuses.none { it.state == "registered" })
        assertTrue("and no registering event either", w.statuses.isEmpty())
    }

    @Test
    fun aMissingRouteIsSubmittedOnceAndThenRegisteredWithItsRegisteringFirst() {
        val (w, key) = activeWorld()
        w.identity = { if (w.posts.isEmpty()) ChainIdentityRead.Present(ChainIdentityView(key.identity.fingerprint, key.identity.subkeyKeyId, null)) else w.registeredOn(key.identity) }
        assertEquals("registered", w.coordinator().run().code)
        assertEquals("one submission of the same key", 1, w.posts.size)
        assertEquals(listOf("registering", "registered"), w.statuses.map { it.state })
    }

    @Test
    fun aKeyTheChainDoesNotHoldIsRegisteredAsItIsWithoutAGenerationOrANewKey() {
        val (w, key) = activeWorld()
        w.identity = { if (w.posts.isEmpty()) ChainIdentityRead.Absent else w.registeredOn(key.identity) }
        w.failOnGenerate = true
        assertEquals("registered", w.coordinator().run().code)
        assertEquals(1, w.posts.size)
        assertEquals("the active key is the same key", key.identity.fingerprint, w.activeIdentity()!!.fingerprint)
    }

    @Test
    fun aReconcileWithAFailedReadIsACountingRetryAndNeverARegistered() {
        val (w, _) = activeWorld()
        w.identity = { ChainIdentityRead.Unknown }
        assertEquals("retry_later:chain_unreadable", w.coordinator().run().code)
        assertEquals("the failure is a counting retry, not a registered", listOf("retry_later"), w.statuses.map { it.state })
    }
}
