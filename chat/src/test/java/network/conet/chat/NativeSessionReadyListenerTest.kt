package network.conet.chat

import network.conet.chat.nativekey.NativeSessionState
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

/**
 * Every unlock path marks the session ready through NativeSessionState (markReady, and unlockWith, which marks ready too). The listener fires on each,
 * so the waiting history requests are drained (protocol item 4, commit 6, F2).
 */
class NativeSessionReadyListenerTest {
    private val eoa = "0x1111111111111111111111111111111111111111"
    private var fired = 0

    @Before
    fun before() {
        NativeSessionState.reset()
        fired = 0
        NativeSessionState.onReadyChanged = { fired++ }
    }

    @After
    fun after() {
        NativeSessionState.onReadyChanged = null
        NativeSessionState.reset()
    }

    @Test
    fun markReadyFiresTheListenerOnceAndMarksTheSessionReady() {
        NativeSessionState.markReady(eoa)
        assertEquals(1, fired)
        assertTrue(NativeSessionState.isReadyFor(eoa))
    }

    @Test
    fun unlockWithFiresTheListenerOnceAfterTheAccountIsReady() {
        NativeSessionState.unlockWith(eoa, ByteArray(32) { 1 })
        assertEquals(1, fired)
        assertTrue(NativeSessionState.isReadyFor(eoa))
    }

    @Test
    fun aSessionThatIsNotMarkedReadyFiresNothing() {
        assertEquals(0, fired)
        assertTrue(!NativeSessionState.isReady())
    }
}
