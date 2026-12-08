package network.conet.chat

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Test

/**
 * The shared busy code is spelled `busy`, in lower case. A reject whose `reason` is "busy" carries the code `busy`, the spelling the page and the
 * other clients read. Mirrors the iOS `CallBusyCodeTests`. Synthetic identifiers only.
 */
class BusyCodeSpellingTest {
    @Test
    fun theBusyCodeIsSpelledBusyInLowerCase() {
        val text = "{\"type\":\"voice_call_reject_v1\",\"callId\":\"a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1\"," +
            "\"sessionId\":\"b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2\",\"reason\":\"busy\"}"
        val signal = BeamioConetChatCallSignal.classify(text)
        assertNotNull("the reject is classified", signal)
        assertEquals("busy", signal!!.rejectReason)
    }
}
