package network.conet.chat.nativekey

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

/**
 * The `firstIdentityStatus` event of 0.2.34: the reason whitelist (the five reasons added for the production build, and the six before), the body
 * keys (no key material ever), and the terminal latch (registered and failed are not overwritten later in the same process).
 */
class FirstIdentityEventsReasonsTest {
    private val sent = mutableListOf<JSONObject>()

    @Before
    fun reset() {
        FirstIdentityEvents.resetForTests()
        sent.clear()
        FirstIdentityEvents.sink = { sent += it }
    }

    @Test
    fun theReasonWhitelistHoldsTheNewProductionReasonsAndTheOldOnes() {
        for (r in listOf("local_key_missing", "local_key_unreadable", "recovery_required", "awaiting_unlock", "rotated")) {
            assertTrue("$r is a whitelisted reason", r in FirstIdentityEvents.REASONS)
        }
        for (r in listOf("no_record_confirmed", "read_unavailable", "submit_5xx", "submit_4xx", "conflict_other_key", "readback_timeout")) {
            assertTrue("$r is still whitelisted", r in FirstIdentityEvents.REASONS)
        }
    }

    @Test
    fun aReasonOutsideTheWhitelistIsNotSentAndTheBodyHasOnlyItsKeys() {
        val body = FirstIdentityEvents.body(FirstIdentityStatus("retry_later", "some_other_reason", 2, 5_000L))
        assertFalse(body.has("reason"))
        assertEquals(setOf("type", "state", "attempt", "retryAfterMs"), body.keys().asSequence().toSet())
        assertEquals("firstIdentityStatus", body.getString("type"))
        val rotated = FirstIdentityEvents.body(FirstIdentityStatus("registered", "rotated"))
        assertEquals("rotated", rotated.getString("reason"))
        assertFalse("a registered event has no retry delay", rotated.has("retryAfterMs"))
    }

    @Test
    fun noBodyCarriesAKeyFingerprintOrArmor() {
        for (s in listOf(FirstIdentityStatus("registered", "rotated"), FirstIdentityStatus("identity_pending", "awaiting_unlock"))) {
            val text = FirstIdentityEvents.body(s).toString()
            assertFalse(text.contains("PGP"))
            assertFalse(text.contains("fingerprint"))
        }
    }

    @Test
    fun registeredAndFailedAreTerminalInTheProcess() {
        FirstIdentityEvents.emit("0xAB", FirstIdentityStatus("registered"))
        FirstIdentityEvents.emit("0xab", FirstIdentityStatus("registering"))
        FirstIdentityEvents.emit("0xab", FirstIdentityStatus("retry_later", "read_unavailable", 1, 1_000L))
        assertEquals("only the registered event reaches the page", listOf("registered"), sent.map { it.getString("state") })
    }

    @Test
    fun aStateOutsideTheListIsNotSent() {
        FirstIdentityEvents.emit("0xab", FirstIdentityStatus("something_else"))
        assertTrue(sent.isEmpty())
    }

    @Test
    fun theEventIsSentWithoutAnyBuildSwitch() {
        // 0.2.34: there is no switch. The sink receives the events in every build.
        FirstIdentityEvents.emit("0xab", FirstIdentityStatus("identity_pending", "awaiting_unlock"))
        assertEquals(1, sent.size)
    }
}
