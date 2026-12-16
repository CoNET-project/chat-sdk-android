package network.conet.chat.opus

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Assume
import org.junit.Before
import org.junit.Test

/**
 * Real libopus 1.6.1 fixed-point path through the host-only JNI library.
 * Runs only when the host library directory is supplied (Gradle property beamio.opus.hostlib);
 * otherwise the tests are reported as skipped and nothing is claimed as verified.
 */
class BeamioOpusCodecTest {

    @Before
    fun requireHostNativeLibrary() {
        try {
            BeamioOpusNative.ensureLoaded()
        } catch (e: UnsatisfiedLinkError) {
            Assume.assumeNoException("host libopus not available: ${e.message}", e)
        }
    }

    private fun sineFrame(seed: Int): ShortArray = ShortArray(BeamioOpusCodec.FRAME_SAMPLES) { i ->
        (8000.0 * kotlin.math.sin((i + seed) * 0.05)).toInt().toShort()
    }

    @Test
    fun cbr20kbpsPacketIs150BytesAndAtMost200() {
        BeamioOpusCodec(bitrateBps = 20_000).use { codec ->
            repeat(20) { n ->
                val p = codec.encode(sineFrame(n))
                assertEquals(BeamioOpusCodec.expectedCbrPacketBytes(20_000), p.size)
                assertTrue(p.size <= BopuV1.PRODUCTION_MAX_PACKET_BYTES)
            }
        }
    }

    @Test
    fun cbr24kbpsPacketIs180Bytes() {
        BeamioOpusCodec(bitrateBps = 24_000).use { codec ->
            repeat(20) { n ->
                assertEquals(180, codec.encode(sineFrame(n)).size)
            }
        }
    }

    @Test
    fun encodeThenDecodeReturnsFullFrameAndPlcWorks() {
        BeamioOpusCodec(bitrateBps = 20_000).use { enc ->
            BeamioOpusCodec(bitrateBps = 20_000).use { dec ->
                var last: ShortArray? = null
                repeat(5) { n -> last = dec.decode(enc.encode(sineFrame(n))) }
                assertEquals(BeamioOpusCodec.FRAME_SAMPLES, last!!.size)
                val plc = dec.decode(null)
                assertEquals(BeamioOpusCodec.FRAME_SAMPLES, plc.size)
            }
        }
    }

    @Test
    fun closedCodecRejectsUse() {
        val codec = BeamioOpusCodec(bitrateBps = 20_000)
        codec.close()
        try {
            codec.encode(sineFrame(0))
            fail("encode after close must throw")
        } catch (_: OpusCodecException) {
        }
    }

    @Test
    fun bitrateOutsidePolicyIsRejected() {
        try {
            BeamioOpusCodec(bitrateBps = 32_000)
            fail("32 kbps is outside 16..24 kbps")
        } catch (_: IllegalArgumentException) {
        }
    }
}
