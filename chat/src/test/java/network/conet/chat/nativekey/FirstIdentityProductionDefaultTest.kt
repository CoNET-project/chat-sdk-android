package network.conet.chat.nativekey

import network.conet.chat.BeamioConetChatProtocol
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/**
 * 0.2.34 production default (decision of 2026-12-02): the first identity runs in every build, is declared as identity.first.status.v1 in the formal
 * hello, and has no build switch and no quiet period. This test pins the default; a change to it is a change of the decision.
 */
class FirstIdentityProductionDefaultTest {
    @Test
    fun theFirstIdentityIsOnByDefaultWithNoSwitch() {
        assertTrue("FIRST_IDENTITY is on", FIRST_IDENTITY)
        val gradle = File("build.gradle.kts").readText(Charsets.UTF_8)
        assertFalse("the QA switch is gone from the build", gradle.contains("IDENTITY_STATE_EVENTS_QA"))
        assertFalse("and so is its property", gradle.contains("chatIdentityStateEventsQa"))
        val module = File("src/main/java/network/conet/chat/BeamioConetChatProtocol.kt").readText(Charsets.UTF_8)
        assertFalse("the hello is not gated by a build flag any more", module.contains("IDENTITY_STATE_EVENTS_QA"))
    }

    @Test
    fun theStatusCapabilityIsDeclaredInTheFormalHello() {
        assertEquals("identity.first.status.v1", FirstIdentityEvents.CAPABILITY)
        val hello = BeamioConetChatProtocol.helloResult().getJSONArray("capabilities")
        assertTrue("declared in every build", (0 until hello.length()).any { hello.getString(it) == FirstIdentityEvents.CAPABILITY })
        assertTrue(BeamioConetChatProtocol.CAPABILITIES.contains(FirstIdentityEvents.CAPABILITY))
    }

    @Test
    fun theVersionIsTheNewRelease() {
        assertEquals("0.2.40", BeamioConetChatProtocol.SDK_VERSION)
        val gradle = File("build.gradle.kts").readText(Charsets.UTF_8)
        assertTrue(gradle.contains("\"0.2.40\""))
    }

    @Test
    fun withoutAnyFlagAnAccountWithNoKeyRunsTheFirstIdentityBeforeTheRecovery() {
        val calls = mutableListOf<String>()
        val e = KpgpUpgrade.orchestrate(
            vaultNow = { NativePgpVault.State.NoKey },
            runFirst = { m ->
                calls += "first:$m"
                FirstIdentityCoordinator.Result.Registered
            },
            base = {
                calls += "base"
                KpgpPolicy.decide(KpgpPolicy.Input(kind = "upgrade"))
            },
        )
        assertEquals("the first identity runs in the full mode, and a registration ends the run", listOf("first:FULL"), calls)
        assertEquals(KpgpUpgrade.FIRST_IDENTITY_REGISTERED, e.action)
    }

    @Test
    fun aRecoveryAnswerFallsThroughToTheBaseRecovery() {
        val calls = mutableListOf<String>()
        KpgpUpgrade.orchestrate(
            vaultNow = { NativePgpVault.State.NoKey },
            runFirst = { calls += "first"; FirstIdentityCoordinator.Result.Recovery("registered") },
            base = { calls += "base"; KpgpPolicy.decide(KpgpPolicy.Input(kind = "upgrade")) },
        )
        assertEquals(listOf("first", "base"), calls)
    }

    @Test
    fun aRetryOfTheFirstIdentityIsAFirstIdentityRetryAndTheBaseIsNotRun() {
        val calls = mutableListOf<String>()
        val e = KpgpUpgrade.orchestrate(
            vaultNow = { NativePgpVault.State.NoKey },
            runFirst = { calls += "first"; FirstIdentityCoordinator.Result.RetryLater("chain_unreadable") },
            base = { calls += "base"; KpgpPolicy.decide(KpgpPolicy.Input(kind = "upgrade")) },
        )
        assertEquals(listOf("first"), calls)
        assertEquals(KpgpUpgrade.FIRST_IDENTITY_RETRY, e.action)
    }
}
