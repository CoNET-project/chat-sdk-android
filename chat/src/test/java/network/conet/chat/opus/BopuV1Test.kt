package network.conet.chat.opus

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

class BopuV1Test {

    private fun packet(n: Int, fill: Int = 0x11): ByteArray = ByteArray(n) { fill.toByte() }

    private fun assertRejected(data: ByteArray) {
        try {
            BopuV1.parse(data)
            fail("expected BopuFormatException")
        } catch (_: BopuFormatException) {
        }
    }

    @Test
    fun roundTripOneFrame() {
        val p = packet(150, 0x7B) // 0x7b inside payload must still be media
        val c = BopuV1.build(60, fec = false, packets = listOf(p))
        assertEquals(12 + 2 + 150, c.size)
        val f = BopuV1.parse(c)
        assertEquals(60, f.frameMs)
        assertFalse(f.fec)
        assertEquals(1, f.packets.size)
        assertArrayEquals(p, f.packets[0])
    }

    @Test
    fun headerBytesAreLittleEndianAndExact() {
        val c = BopuV1.build(60, fec = true, packets = listOf(packet(1)))
        assertEquals(0x42, c[0].toInt()) // B
        assertEquals(0x4F, c[1].toInt()) // O
        assertEquals(0x50, c[2].toInt()) // P
        assertEquals(0x55, c[3].toInt()) // U
        assertEquals(1, c[4].toInt())    // version
        assertEquals(1, c[5].toInt())    // flags: FEC
        assertEquals(60, c[6].toInt())   // frameMs
        assertEquals(1, c[7].toInt())    // frameCount
        // 48000 = 0xBB80 little-endian
        assertEquals(0x80, c[8].toInt() and 0xFF)
        assertEquals(0xBB, c[9].toInt() and 0xFF)
        assertEquals(0x00, c[10].toInt())
        assertEquals(0x00, c[11].toInt())
        // pktLen u16 LE = 1
        assertEquals(1, c[12].toInt())
        assertEquals(0, c[13].toInt())
    }

    @Test
    fun minimumAndMaximumPacketLengths() {
        val one = BopuV1.build(60, false, listOf(packet(1)))
        assertEquals(1, BopuV1.parse(one).packets[0].size)
        val max = BopuV1.build(60, false, listOf(packet(1275)))
        assertEquals(12 + 2 + 1275, max.size)
        assertEquals(1275, BopuV1.parse(max).packets[0].size)
    }

    @Test
    fun rejectsEmptyAndOversizedPacketOnBuild() {
        try {
            BopuV1.build(60, false, listOf(ByteArray(0)))
            fail("empty packet must be rejected")
        } catch (_: BopuFormatException) {
        }
        try {
            BopuV1.build(60, false, listOf(packet(1276)))
            fail("1276-byte packet must be rejected")
        } catch (_: BopuFormatException) {
        }
    }

    @Test
    fun rejectsContainerAboveFifteenHundredBytes() {
        // Three frames of 1275 bytes plus headers exceed 1500 in total.
        try {
            BopuV1.build(20, false, listOf(packet(1275), packet(1275)))
            fail("container above 1500 bytes must be rejected")
        } catch (_: BopuFormatException) {
        }
    }

    @Test
    fun parseRejectsOversizedContainer() {
        val big = ByteArray(1501)
        big.fill(0)
        assertRejected(big)
    }

    @Test
    fun parseRejectsBadMagicVersionFlagsFrameMsCountAndRate() {
        val good = BopuV1.build(60, false, listOf(packet(10)))
        fun mutate(index: Int, value: Int): ByteArray = good.copyOf().also { it[index] = value.toByte() }
        assertRejected(mutate(0, 0x58))   // magic
        assertRejected(mutate(4, 2))      // version
        assertRejected(mutate(5, 0x02))   // reserved flag bit
        assertRejected(mutate(6, 30))     // frameMs not in 20/40/60
        assertRejected(mutate(7, 0))      // frameCount 0
        assertRejected(mutate(7, 4))      // frameCount > 3
        val rate = good.copyOf().also { it[8] = 0x00; it[9] = 0x7D } // 32000
        assertRejected(rate)
    }

    @Test
    fun parseRejectsSpanAboveSixtyMilliseconds() {
        // frameMs 40 x frameCount 2 = 80 ms > 60
        val two = BopuV1.build(20, false, listOf(packet(5), packet(5)))
        val bad = two.copyOf().also { it[6] = 40 }
        assertRejected(bad)
    }

    @Test
    fun parseRejectsTruncatedAndTrailingAndZeroLength() {
        val good = BopuV1.build(60, false, listOf(packet(20)))
        assertRejected(good.copyOf(good.size - 1))           // truncated packet
        assertRejected(good + byteArrayOf(0))                // trailing byte
        val zeroLen = good.copyOf().also { it[12] = 0; it[13] = 0 }
        assertRejected(zeroLen)                              // pktLen 0
        val over = good.copyOf().also { it[12] = 0xFC.toByte(); it[13] = 0x04 } // 1276
        assertRejected(over)
    }

    @Test
    fun parseRejectsFullBodyPacketOfOneThousandTwoHundredSeventySixBytes() {
        // Complete bytes present, so only the container length rule (pktLen <= 1275) can reject it.
        val head = BopuV1.build(60, false, listOf(packet(1))).copyOf(12)
        val body = packet(1276)
        val data = head + byteArrayOf(0xFC.toByte(), 0x04) + body
        assertEquals(12 + 2 + 1276, data.size)
        assertRejected(data)
    }

    @Test
    fun productionLimitIsSeparateFromContainerLimit() {
        val at200 = BopuV1.parse(BopuV1.build(60, false, listOf(packet(200))))
        val at201 = BopuV1.parse(BopuV1.build(60, false, listOf(packet(201))))
        assertTrue(BopuV1.isProductionPacketSize(at200))
        assertFalse(BopuV1.isProductionPacketSize(at201))
    }

    @Test
    fun mediaSniffDoesNotTreatJsonLikeFirstByteAsControl() {
        val jsonLike = byteArrayOf(0x7B, 0x22) + ByteArray(20)
        val rejection = try {
            BopuV1.parse(jsonLike)
            null
        } catch (e: BopuFormatException) {
            e.message
        }
        assertEquals("bad magic", rejection)
        assertEquals(1, BopuV1.parse(BopuV1.build(60, false, listOf(packet(1)))).packets.size)
    }
}
