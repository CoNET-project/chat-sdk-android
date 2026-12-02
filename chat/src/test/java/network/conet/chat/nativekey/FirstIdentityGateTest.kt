package network.conet.chat.nativekey

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/**
 * The orchestration of the first identity (0.2.34): the machine runs in every build (FIRST_IDENTITY, no switch). An account with no vault key
 * runs it first; an active key is reconciled with the same key; a registration the device can recover is the recovery (the base answer).
 */
class FirstIdentityGateTest {
    private val ready = NativePgpVault.State.Ready("FP")
    private val noKey = NativePgpVault.State.NoKey

    private class Spy(val firstAnswer: FirstIdentityCoordinator.Result = FirstIdentityCoordinator.Result.NotApplicable()) {
        val modes = ArrayList<FirstIdentityCoordinator.Mode>()
        var baseCalls = 0
        var base: KpgpPolicy.Expect = KpgpPolicy.Expect("pgp_migration_retry", emptyList(), emptyList(), "pgp_migration_retry")
        fun run(mode: FirstIdentityCoordinator.Mode): FirstIdentityCoordinator.Result { modes += mode; return firstAnswer }
        fun base(): KpgpPolicy.Expect { baseCalls++; return base }
    }

    private fun expect(action: String) = KpgpPolicy.Expect(action, emptyList(), emptyList(), action)

    private fun go(state: NativePgpVault.State?, spy: Spy) = KpgpUpgrade.orchestrate(vaultNow = { state }, runFirst = { spy.run(it) }, base = { spy.base() })

    // ---- an account with no vault key -----------------------------------------------------------------------------------------------------

    @Test
    fun aNoKeyAccountRunsTheFullMachineFirstAndARegistrationEndsTheRun() {
        val registered = Spy(FirstIdentityCoordinator.Result.Registered)
        assertEquals(KpgpUpgrade.FIRST_IDENTITY_REGISTERED, go(noKey, registered).action)
        assertEquals(listOf(FirstIdentityCoordinator.Mode.FULL), registered.modes)
        assertEquals("the base is not asked after a registration", 0, registered.baseCalls)
    }

    @Test
    fun aNoKeyAccountRetriesOrFailsWithoutTheBase() {
        for (answer in listOf(FirstIdentityCoordinator.Result.RetryLater("x"), FirstIdentityCoordinator.Result.Failed("x"), FirstIdentityCoordinator.Result.Conflict)) {
            val s = Spy(answer)
            val r = go(noKey, s)
            assertEquals(KpgpUpgrade.FIRST_IDENTITY_RETRY, r.action)
            assertTrue(r.rollback)
            assertEquals(listOf(FirstIdentityCoordinator.Mode.FULL), s.modes)
            assertEquals(0, s.baseCalls)
        }
    }

    @Test
    fun aRecoverableRegistrationOrANotApplicableRunGoesOnToTheRecovery() {
        for (answer in listOf(FirstIdentityCoordinator.Result.Recovery("registered"), FirstIdentityCoordinator.Result.NotApplicable())) {
            val s = Spy(answer).also { it.base = expect("upgraded_from_chain") }
            assertEquals("upgraded_from_chain", go(noKey, s).action)
            assertEquals(1, s.baseCalls)
        }
    }

    // ---- an account with an active key --------------------------------------------------------------------------------------------------

    @Test
    fun anActiveKeyIsReconciledWithTheFullMachineForASettledBaseAnswer() {
        for (action in listOf("keep_existing", "upgraded_from_L", "upgraded_from_chain")) {
            val spy = Spy().also { it.base = expect(action) }
            assertEquals(action, go(ready, spy).action)
            assertEquals("$action: one run, the full machine (a snapshot path inside it)", listOf(FirstIdentityCoordinator.Mode.FULL), spy.modes)
        }
        val retry = Spy(FirstIdentityCoordinator.Result.RetryLater("network_unavailable")).also { it.base = expect("keep_existing") }
        assertEquals(KpgpUpgrade.FIRST_IDENTITY_RETRY, go(ready, retry).action)
        val failed = Spy(FirstIdentityCoordinator.Result.Failed("x")).also { it.base = expect("keep_existing") }
        assertEquals(KpgpUpgrade.FIRST_IDENTITY_RETRY, go(ready, failed).action)
        for (answer in listOf(FirstIdentityCoordinator.Result.Registered, FirstIdentityCoordinator.Result.Conflict, FirstIdentityCoordinator.Result.NotApplicable())) {
            val s = Spy(answer).also { it.base = expect("keep_existing") }
            assertEquals("keep_existing", go(ready, s).action)
        }
    }

    @Test
    fun noReconcileWhenTheBaseAnswerIsNotSettledOrTheStateIsNotReady() {
        val unsettled = Spy().also { it.base = expect("pgp_migration_retry") }
        go(ready, unsettled)
        assertTrue(unsettled.modes.isEmpty())
        for (st in listOf(null, NativePgpVault.State.Locked("x"))) {
            val s = Spy().also { it.base = expect("keep_existing") }
            go(st, s)
            assertTrue(s.modes.isEmpty())
        }
    }

    // ---- the wiring ----------------------------------------------------------------------------------------------------------------------

    @Test
    fun theOrchestrationHasNoSwitchAndEveryCoordinatorRunGoesThroughIt() {
        val src = File("src/main/java/network/conet/chat/nativekey/KpgpUpgrade.kt").readText()
        assertFalse("no switch parameter any more", src.contains("firstIdentityEnabled"))
        assertFalse("the QA flag is not read", src.contains("IDENTITY_STATE_EVENTS_QA"))
        // The only call of the production coordinator is the one inside the orchestration's runFirst.
        assertEquals(1, Regex("""firstIdentity\(app, eoa, store, storeAccount, nowSec, mode\)""").findAll(src).count())
        val orchestrate = src.substringAfter("internal fun orchestrate(").substringBefore("private val SETTLED_ACTIONS")
        assertTrue(orchestrate.contains("if (FIRST_IDENTITY && state is NativePgpVault.State.NoKey)"))
        assertTrue(orchestrate.contains("runFirst(FirstIdentityCoordinator.Mode.FULL)"))
        // Nothing else constructs the coordinator.
        val users = File("src/main/java/network/conet/chat").walkTopDown().filter { it.extension == "kt" && it.readText().contains("FirstIdentityCoordinator(") }.map { it.name }.toSet()
        assertEquals(setOf("FirstIdentityCoordinator.kt", "KpgpUpgrade.kt"), users)
        // The account-create command keeps its own switch and does not read the first-identity flag.
        val module = File("src/main/java/network/conet/chat/BeamioConetChatModule.kt").readText()
        assertTrue(module.contains("if (!BuildConfig.ACCOUNT_CREATE_REGISTER) return fail(\"not_available\")"))
        assertFalse(module.contains("IDENTITY_STATE_EVENTS_QA"))
        val gradle = File("build.gradle.kts").readText()
        assertFalse(gradle.contains("IDENTITY_STATE_EVENTS_QA"))
    }
}
