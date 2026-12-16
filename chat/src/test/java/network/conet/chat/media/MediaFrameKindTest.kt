package network.conet.chat.media

import org.junit.Assert.assertEquals
import org.junit.Test

class MediaFrameKindTest {
    private fun b(s: String) = s.toByteArray(Charsets.US_ASCII)

    @Test fun magicsAreMediaAndNeverJsonControl() {
        assertEquals(MediaKind.BOPU, MediaFrameKind.classify(b("BOPU") + ByteArray(20)))
        assertEquals(MediaKind.BV01, MediaFrameKind.classify(b("BV01") + ByteArray(20)))
        assertEquals(MediaKind.BJP2, MediaFrameKind.classify(b("BJP2") + byteArrayOf(1, 0)))
        // The 10-byte silence heartbeat is exactly BPCM plus six zero bytes.
        assertEquals(MediaKind.BPCM, MediaFrameKind.classify(b("BPCM") + ByteArray(6)))
    }

    @Test fun jsonObjectIsControlAndUnknownBytesAreDropped() {
        assertEquals(MediaKind.CONTROL_JSON, MediaFrameKind.classify(b("{\"type\":\"voice_media_caps_v1\"}")))
        assertEquals(MediaKind.UNKNOWN, MediaFrameKind.classify(byteArrayOf(0, 1, 0)))
        assertEquals(MediaKind.UNKNOWN, MediaFrameKind.classify(ByteArray(0)))
    }
}
